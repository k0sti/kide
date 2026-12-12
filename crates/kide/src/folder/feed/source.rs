//! Serving the feed (§5.9): snapshots and commits as pinned, multipart
//! pages, objects of the pinned closure, typed refusals, and finite quotas.
//! Read-only: nothing here writes the folder.

use super::Shared;
use super::bounded::Bounded;
use super::closure::{add_record, walk};
use super::cursor::Cursor;
use super::ledger::{Closure, Ledger, View};
use super::log::{Epoch, Log};
use super::notify::{Refused, Subscription};
use super::page::{
    Header, MAX_PART_BYTES, MAX_PART_EFFECTS, Page, PinId, check_name, header_len, move_len,
    patch_len,
};
use super::patch::{Patch, WitnessedMove, commit};
use crate::error::{Error, Result, invalid};
use crate::folder::Folder;
use crate::hash::Hash;
use crate::iface::ObjectStore;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

/// Milliseconds on the embedding application's clock.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The contract's ceiling on a subscriber's notices.
pub const MAX_NOTICES: usize = 128;
/// A page must hold its header and any one patch with its move.
const MIN_PART_BYTES: usize = 16 << 10;

/// Finite bounds on what followers may hold. Every one is required and
/// none has a default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Pins held at once, in all and per peer; distinct generations they
    /// hold; acquisitions in progress at once.
    pub pins: usize,
    pub pins_per_peer: usize,
    pub generations: usize,
    pub pending: usize,
    /// Bytes of the objects and page metadata all pins hold, each object
    /// once; bytes of backing storage their views hold.
    pub pin_bytes: u64,
    pub segment_bytes: u64,
    /// Objects one pin's closure may hold.
    pub closure_ids: usize,
    /// Patches of one commit or snapshot, and its pages.
    pub commit_effects: usize,
    pub commit_parts: usize,
    /// Per page: at most 256 patches and moves, and 1 MiB encoded.
    pub part_effects: usize,
    pub part_bytes: usize,
    /// The largest object served or read; the bytes one acquisition may
    /// read, diffing and walking its generation.
    pub object_bytes: u64,
    pub read_bytes: u64,
    /// Bytes one acquisition may hold while it works: the versions it
    /// walks and what it keeps to witness moves.
    pub scratch_bytes: u64,
    /// A pin's lifetime from its acquisition; it is never renewed.
    pub ttl_ms: u64,
    /// Open subscriptions, in all and per peer, and notices each may hold
    /// (at most 128).
    pub subscribers: usize,
    pub subscribers_per_peer: usize,
    pub notices: usize,
}

impl Limits {
    fn check(&self) -> Result<()> {
        let counts = [
            self.pins,
            self.pins_per_peer,
            self.generations,
            self.pending,
            self.closure_ids,
            self.commit_effects,
            self.commit_parts,
            self.part_effects,
            self.part_bytes,
            self.subscribers,
            self.subscribers_per_peer,
            self.notices,
        ];
        let bytes = [
            self.pin_bytes,
            self.segment_bytes,
            self.object_bytes,
            self.read_bytes,
            self.scratch_bytes,
            self.ttl_ms,
        ];
        if counts.contains(&0) || bytes.contains(&0) {
            return invalid("feed limits must be finite and non-zero");
        }
        if self.part_effects > MAX_PART_EFFECTS
            || !(MIN_PART_BYTES..=MAX_PART_BYTES).contains(&self.part_bytes)
            || self.notices > MAX_NOTICES
        {
            return invalid("feed page or notice limits out of range");
        }
        Ok(())
    }
}

fn behind(why: &str) -> FeedError {
    Error::Unavailable(format!("the feed is behind HEAD: {why}")).into()
}

/// Why records after a cursor cannot be served: bootstrap from a snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GapReason {
    /// The cursor's record is no longer retained.
    Retention { oldest_seq: u64, requested_seq: u64 },
    /// The cursor is past the last record.
    FutureSeq { latest_seq: u64, requested_seq: u64 },
    /// The cursor's root is not the one recorded at its number.
    RootMismatch {
        seq: u64,
        expected_root: Hash,
        actual_root: Hash,
    },
}

/// Why the feed did not serve a request. The refusals are typed; a
/// storage error keeps its own class (§4.4) in `Failed`.
#[derive(Debug)]
pub enum FeedError {
    /// The cursor names another source or volume.
    WrongScope,
    /// The cursor's epoch has ended: bootstrap from a new snapshot.
    EpochChanged {
        expected: Epoch,
        actual: Epoch,
    },
    Gap(GapReason),
    /// The pin expired, was released or belongs to another peer. Nothing
    /// newer is ever served under it.
    Expired,
    /// The object is not in the pin's closure.
    NotInPin,
    /// A quota is full: retry later; nothing was pinned.
    Busy(String),
    /// The request exceeds a limit on its own.
    TooLarge(String),
    Failed(Error),
}

impl From<Error> for FeedError {
    fn from(e: Error) -> Self {
        FeedError::Failed(e)
    }
}

pub type FeedResult<T> = std::result::Result<T, FeedError>;

#[derive(Debug)]
pub enum Changes {
    /// The cursor is at the last record.
    UpToDate,
    /// The next commit's first page.
    Commit(Box<Page>),
}

struct Pin {
    peer: String,
    view: Arc<View>,
    closure: Arc<Closure>,
    pages: Vec<Page>,
}

/// Serves one folder's feed to followers.
pub struct Feed {
    shared: Shared,
    store: Arc<dyn ObjectStore>,
    source: String,
    volume: String,
    limits: Limits,
    clock: Clock,
    ledger: Arc<Ledger>,
    pending: AtomicUsize,
    pins: Mutex<HashMap<PinId, Pin>>,
    /// The last captured view and the last record it holds; pins own it.
    view: Mutex<Option<(u64, Weak<View>)>>,
}

/// One acquisition in progress, counted until it ends either way.
struct Pending<'a>(&'a AtomicUsize);

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Feed {
    /// The feed of a writable folder, as `source` and `volume` name it to
    /// followers. These only scope cursors; they reset nothing.
    pub fn new(
        folder: &Folder,
        source: &str,
        volume: &str,
        limits: Limits,
        clock: Clock,
    ) -> Result<Feed> {
        let Some(shared) = folder.feed().cloned() else {
            return match folder.feed_problem() {
                Some(why) => Err(Error::Refused(format!(
                    "the change feed is not in use: {why}"
                ))),
                None => invalid("the folder has no change feed: enable it on a writable folder"),
            };
        };
        limits.check()?;
        check_name(source)?;
        check_name(volume)?;
        Ok(Feed {
            shared,
            store: folder.store.clone(),
            source: source.into(),
            volume: volume.into(),
            ledger: Ledger::new(limits.pin_bytes, limits.segment_bytes, limits.closure_ids),
            limits,
            clock,
            pending: AtomicUsize::new(0),
            pins: Mutex::new(HashMap::new()),
            view: Mutex::new(None),
        })
    }

    /// The last record, pinned, as a snapshot: every entry a patch from no
    /// entries, and the cursor to follow it from.
    pub fn snapshot(&self, peer: &str) -> FeedResult<Page> {
        let page = self.acquire(peer, |log| {
            // A writable folder is settled when opened: it has a record.
            let Some((seq, root)) = log.last() else {
                return Err(Error::Invalid("the feed has no record".into()).into());
            };
            Ok(Some((seq, None, root)))
        })?;
        page.ok_or_else(|| Error::Invalid("the feed has no record".into()).into())
    }

    /// The commit after `cursor`, pinned, or `UpToDate`.
    pub fn changes(&self, peer: &str, cursor: &Cursor) -> FeedResult<Changes> {
        if cursor.source != self.source || cursor.volume != self.volume {
            return Err(FeedError::WrongScope);
        }
        let page = self.acquire(peer, |log| {
            let requested_seq = cursor.seq;
            if cursor.epoch != log.epoch {
                let (expected, actual) = (cursor.epoch, log.epoch);
                return Err(FeedError::EpochChanged { expected, actual });
            }
            if requested_seq < log.first {
                let oldest_seq = log.first;
                return Err(FeedError::Gap(GapReason::Retention {
                    oldest_seq,
                    requested_seq,
                }));
            }
            let Some(actual_root) = log.root(requested_seq) else {
                let latest_seq = log.last().map_or(0, |l| l.0);
                return Err(FeedError::Gap(GapReason::FutureSeq {
                    latest_seq,
                    requested_seq,
                }));
            };
            if actual_root != cursor.root {
                let (seq, expected_root) = (requested_seq, cursor.root);
                let r = GapReason::RootMismatch {
                    seq,
                    expected_root,
                    actual_root,
                };
                return Err(FeedError::Gap(r));
            }
            let next = requested_seq + 1;
            Ok(log.root(next).map(|r| (next, Some(cursor.root), r)))
        })?;
        Ok(page.map_or(Changes::UpToDate, |p| Changes::Commit(Box::new(p))))
    }

    /// Page `n` of a pin. Expiry is checked again once it is copied.
    pub fn part(&self, peer: &str, pin: &PinId, n: u32) -> FeedResult<Page> {
        let page = {
            let mut pins = self.live_pins();
            let p = owned(&mut pins, peer, pin)?;
            let Some(page) = p.pages.get(n as usize) else {
                return Err(Error::Invalid(format!("no part {n}")).into());
            };
            page.clone()
        };
        super::fault::at("feed-page")?;
        owned(&mut self.live_pins(), peer, pin)?;
        Ok(page)
    }

    /// An object of the pin's closure, its stored size checked against the
    /// one admitted and its hash against its id. Expiry is checked again
    /// once it is read.
    pub fn object(&self, peer: &str, pin: &PinId, id: &Hash) -> FeedResult<Vec<u8>> {
        let (view, closure) = {
            let mut pins = self.live_pins();
            let p = owned(&mut pins, peer, pin)?;
            (p.view.clone(), p.closure.clone())
        };
        let Some(&admitted) = closure.ids.get(id) else {
            return Err(FeedError::NotInPin);
        };
        let size = view.store().size(id)?;
        if size != admitted {
            return Err(Error::Corrupt(*id).into());
        }
        if size > self.limits.object_bytes {
            return Err(FeedError::TooLarge(format!("object of {size} bytes")));
        }
        let bytes = view.store().get(id)?;
        if bytes.len() as u64 != size {
            return Err(Error::Corrupt(*id).into());
        }
        super::fault::at("feed-object")?;
        owned(&mut self.live_pins(), peer, pin)?;
        Ok(bytes)
    }

    /// Releases a pin; releasing one that is gone does nothing. Its bytes
    /// are released once no read holds it either.
    pub fn release(&self, peer: &str, pin: &PinId) {
        let mut pins = self.live_pins();
        if pins.get(pin).is_some_and(|p| p.peer == peer) {
            pins.remove(pin);
        }
    }

    /// Hints of new records; subscribe before replaying from a cursor.
    /// Refused while the feed is fenced; a fence after it ends it (§5.9).
    pub fn subscribe(&self, peer: &str) -> FeedResult<Subscription> {
        super::fault::at("feed-subscribe")?;
        let l = &self.limits;
        let caps = (l.subscribers, l.subscribers_per_peer);
        let s = match self.shared.subscribers().subscribe(peer, l.notices, caps) {
            Ok(s) => s,
            Err(Refused::Behind(why)) => return Err(behind(&why)),
            Err(Refused::Full) => return Err(FeedError::Busy("subscriptions".into())),
        };
        super::fault::at("feed-subscribed")?;
        Ok(s)
    }

    /// `Unavailable` while the log may be behind `HEAD` (§5.9).
    fn serving(&self) -> FeedResult<()> {
        self.shared.behind().map_or(Ok(()), |why| Err(behind(&why)))
    }

    /// Pins the generation `select` picks under the log, its view captured
    /// there too: garbage collection drops records under the same lock
    /// before it collects, so the view holds every object the pin needs.
    /// Every quota is checked before the pin is admitted, and whatever was
    /// charged is released if it is not.
    fn acquire(
        &self,
        peer: &str,
        select: impl FnOnce(&Log) -> FeedResult<Option<(u64, Option<Hash>, Hash)>>,
    ) -> FeedResult<Option<Page>> {
        let _pending = self.begin()?;
        super::fault::at("feed-acquire")?;
        drop(self.admit(peer)?);
        let log = self.shared.log();
        self.serving()?;
        let Some((seq, prior, resulting)) = select(&log)? else {
            return Ok(None);
        };
        let epoch = log.epoch;
        let view = self.view(seq, log.last().map_or(seq, |l| l.0))?;
        drop(log);
        let l = &self.limits;
        let store = Bounded::new(view.store(), l.object_bytes, l.read_bytes, l.scratch_bytes);
        let mut closure = self.ledger.closure();
        walk(&store, &resulting, &mut closure, l.closure_ids)?;
        let c = commit(
            &store,
            prior.as_ref(),
            &resulting,
            l.commit_effects,
            &mut closure,
        )?;
        let mut moves = HashMap::new();
        for (m, witness) in c.moves {
            if let Some(w) = witness {
                match add_record(&store, &w, &mut closure) {
                    Ok(()) => {}
                    // A witness that does not fit leaves plain patches.
                    Err(FeedError::Busy(_) | FeedError::TooLarge(_)) => continue,
                    Err(e) => return Err(e),
                }
            }
            moves.insert(m.to.clone(), m);
        }
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|e| Error::Io(std::io::Error::other(e)))?;
        let cursor = Cursor {
            source: self.source.clone(),
            volume: self.volume.clone(),
            epoch,
            seq,
            root: resulting,
        };
        let expires_ms = (self.clock)().saturating_add(l.ttl_ms);
        let header = Header {
            source: self.source.clone(),
            volume: self.volume.clone(),
            epoch,
            seq,
            prior,
            resulting,
            cursor: cursor.encode(),
            parts: 0,
            pin: id,
            expires_ms,
        };
        let pages = self.split(header, c.patches, moves, &mut closure)?;
        let first = pages[0].clone();
        let pin = Pin {
            peer: peer.into(),
            view,
            closure: Arc::new(closure),
            pages,
        };
        super::fault::at("feed-pin")?;
        let mut pins = self.admit(peer)?;
        if (self.clock)() >= expires_ms {
            return Err(FeedError::Expired);
        }
        pins.insert(id, pin);
        Ok(Some(first))
    }

    fn begin(&self) -> FeedResult<Pending<'_>> {
        let n = self.pending.fetch_add(1, Ordering::SeqCst);
        let p = Pending(&self.pending);
        if n >= self.limits.pending {
            return Err(FeedError::Busy("acquisitions".into()));
        }
        Ok(p)
    }

    /// The pins, once the count quotas admit one more for `peer`.
    fn admit(&self, peer: &str) -> FeedResult<MutexGuard<'_, HashMap<PinId, Pin>>> {
        let pins = self.live_pins();
        let l = &self.limits;
        if pins.len() >= l.pins {
            return Err(FeedError::Busy("pins".into()));
        }
        if pins.values().filter(|p| p.peer == peer).count() >= l.pins_per_peer {
            return Err(FeedError::Busy("pins of this peer".into()));
        }
        Ok(pins)
    }

    /// A view holding record `seq`: the last captured one if it holds it
    /// and something still owns it, else a new one, which holds `last`,
    /// captured within the ledger's bytes.
    fn view(&self, seq: u64, last: u64) -> FeedResult<Arc<View>> {
        let mut cached = self.view.lock().unwrap_or_else(|e| e.into_inner());
        let reuse = cached
            .as_ref()
            .filter(|c| c.0 >= seq)
            .and_then(|c| c.1.upgrade());
        if let Some(view) = reuse {
            return Ok(view);
        }
        let Some(view) = self.ledger.capture(&*self.store, self.limits.generations)? else {
            return Err(FeedError::Busy(
                "retained segment bytes or generations".into(),
            ));
        };
        *cached = Some((last, Arc::downgrade(&view)));
        Ok(view)
    }

    /// Splits a commit into pages of at most `part_effects` patches and
    /// moves and `part_bytes` encoded, charging each page's header and moves
    /// as it is made; a move goes with its destination, or is left out if
    /// the two cannot share a page. At least one page, each with at least
    /// one patch unless it is the only one.
    fn split(
        &self,
        mut header: Header,
        patches: Vec<Patch>,
        mut moves: HashMap<String, WitnessedMove>,
        charge: &mut Closure,
    ) -> FeedResult<Vec<Page>> {
        let l = &self.limits;
        let fixed = header_len(&header);
        let page = |header: &Header, part| Page {
            header: header.clone(),
            part,
            patches: Vec::new(),
            moves: Vec::new(),
        };
        charge.charge(fixed as u64)?;
        let (mut pages, mut bytes) = (vec![page(&header, 0)], fixed);
        for p in patches {
            let own = patch_len(&p);
            if fixed + own > l.part_bytes {
                return Err(FeedError::TooLarge(format!(
                    "patch of {} for one page",
                    p.path()
                )));
            }
            let m = moves
                .remove(p.path())
                .filter(|m| l.part_effects >= 2 && fixed + own + move_len(m) <= l.part_bytes);
            let add = own + m.as_ref().map_or(0, move_len);
            let count = 1 + m.is_some() as usize;
            // There is always a last page: it was made above or below.
            let Some(last) = pages.last() else { break };
            let used = last.patches.len() + last.moves.len();
            if !last.patches.is_empty()
                && (used + count > l.part_effects || bytes + add > l.part_bytes)
            {
                if pages.len() == l.commit_parts {
                    return Err(FeedError::TooLarge(format!(
                        "more than {} pages",
                        l.commit_parts
                    )));
                }
                charge.charge(fixed as u64)?;
                pages.push(page(&header, pages.len() as u32));
                bytes = fixed;
            }
            if let Some(m) = &m {
                charge.charge(move_len(m) as u64)?;
            }
            if let Some(last) = pages.last_mut() {
                last.patches.push(p);
                last.moves.extend(m);
            }
            bytes += add;
        }
        header.parts = pages.len() as u32;
        for p in &mut pages {
            p.header.parts = header.parts;
        }
        Ok(pages)
    }

    /// The pins, without those expired.
    fn live_pins(&self) -> MutexGuard<'_, HashMap<PinId, Pin>> {
        let now = (self.clock)();
        let mut pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
        pins.retain(|_, p| p.pages[0].header.expires_ms > now);
        pins
    }

    #[cfg(test)]
    fn charged(&self) -> (u64, u64, usize) {
        self.ledger.charged()
    }
}

/// `peer`'s live pin `id`; `Expired` for any other.
fn owned<'a>(pins: &'a mut HashMap<PinId, Pin>, peer: &str, id: &PinId) -> FeedResult<&'a mut Pin> {
    pins.get_mut(id)
        .filter(|p| p.peer == peer)
        .ok_or(FeedError::Expired)
}

#[cfg(test)]
mod tests;
