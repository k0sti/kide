//! Serving the feed (§5.9): snapshots and commits as pinned, multipart
//! pages, objects from the same pinned generation, typed refusals, and
//! finite quotas. Read-only: nothing here writes the folder.

use super::Shared;
use super::cursor::Cursor;
use super::effects::{Effect, effects};
use super::log::{Epoch, Log};
use super::notify::Subscription;
use crate::error::{Error, Result, invalid};
use crate::folder::Folder;
use crate::hash::Hash;
use crate::iface::ObjectStore;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

/// Milliseconds on the embedding application's clock.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// A pin's opaque handle; it names one immutable generation for one peer.
pub type PinId = [u8; 16];

/// The contract's ceilings on a page.
pub const MAX_PART_EFFECTS: usize = 256;
pub const MAX_PART_BYTES: usize = 1 << 20;
pub const MAX_NOTICES: usize = 128;
/// A page must hold any one effect: two longest paths and the fixed part.
const MIN_PART_BYTES: usize = 16 << 10;

/// Finite bounds on what followers may hold. Every one is required.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Pins held at once, in all and per peer.
    pub pins: usize,
    pub pins_per_peer: usize,
    /// Distinct captured object generations the pins hold.
    pub views: usize,
    /// Effect metadata bytes (`Effect::size`) all pins hold.
    pub pinned_bytes: usize,
    /// Effects of one commit or snapshot; more is `TooLarge`.
    pub commit_effects: usize,
    /// Per page: at most 256 effects and 1 MiB of effect metadata.
    pub part_effects: usize,
    pub part_bytes: usize,
    /// A pin's lifetime from its acquisition or renewal, and its total.
    pub ttl_ms: u64,
    pub lifetime_ms: u64,
    /// Open subscriptions, and notices each may hold (at most 128).
    pub subscribers: usize,
    pub notices: usize,
}

impl Limits {
    fn check(&self) -> Result<()> {
        let counts = [
            self.pins,
            self.pins_per_peer,
            self.views,
            self.pinned_bytes,
            self.commit_effects,
            self.part_effects,
            self.part_bytes,
            self.subscribers,
            self.notices,
        ];
        if counts.contains(&0) || self.ttl_ms == 0 || self.lifetime_ms < self.ttl_ms {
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

/// Why the feed did not serve a request. The refusals are typed; a
/// storage error keeps its own class (§4.4) in `Failed`.
#[derive(Debug)]
pub enum FeedError {
    /// The cursor names another source or volume.
    WrongScope,
    /// The cursor's epoch has ended: bootstrap from a new snapshot.
    EpochChanged,
    /// Records after the cursor are no longer retained: bootstrap.
    Gap,
    /// The cursor's number or root is not this feed's: bootstrap.
    Mismatch,
    /// The pin expired, was released or belongs to another peer. Nothing
    /// newer is ever served under it.
    Expired,
    /// A quota is full: retry later; nothing was pinned.
    Busy(String),
    /// The commit exceeds `commit_effects`.
    TooLarge(String),
    Failed(Error),
}

impl From<Error> for FeedError {
    fn from(e: Error) -> Self {
        FeedError::Failed(e)
    }
}

pub type FeedResult<T> = std::result::Result<T, FeedError>;

/// What a page belongs to. `seq` and `resulting` are the commit's; `prior`
/// is the root before it, `None` for a snapshot. `cursor` is the position
/// once every part is applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub source: String,
    pub volume: String,
    pub epoch: Epoch,
    pub seq: u64,
    pub prior: Option<Hash>,
    pub resulting: Hash,
    pub parts: u32,
    pub pin: PinId,
    pub expires_ms: u64,
    pub cursor: Cursor,
}

/// One part of a commit or snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    pub header: Header,
    pub part: u32,
    pub effects: Vec<Effect>,
}

#[derive(Debug)]
pub enum Changes {
    /// The cursor is at the last record.
    UpToDate,
    /// The next commit's first part.
    Commit(Box<Page>),
}

struct Pin {
    peer: String,
    view: Arc<dyn ObjectStore>,
    header: Header,
    effects: Vec<Effect>,
    parts: Vec<Range<usize>>,
    bytes: usize,
    deadline: u64,
}

/// Serves one folder's feed to followers.
pub struct Feed {
    shared: Shared,
    store: Arc<dyn ObjectStore>,
    source: String,
    volume: String,
    limits: Limits,
    clock: Clock,
    pins: Mutex<HashMap<PinId, Pin>>,
    /// The last captured view and the last record it holds; pins own it.
    view: Mutex<Option<(u64, Weak<dyn ObjectStore>)>>,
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
            return invalid("a read-only folder has no feed");
        };
        limits.check()?;
        if [source, volume]
            .iter()
            .any(|n| n.is_empty() || n.len() > 255)
        {
            return invalid("feed source and volume are 1 to 255 bytes");
        }
        Ok(Feed {
            shared,
            store: folder.store.clone(),
            source: source.into(),
            volume: volume.into(),
            limits,
            clock,
            pins: Mutex::new(HashMap::new()),
            view: Mutex::new(None),
        })
    }

    /// The last record, pinned, as a snapshot: every entry an effect from
    /// no entries, and the cursor to follow it from.
    pub fn snapshot(&self, peer: &str) -> FeedResult<Page> {
        let page = self.acquire(peer, |log| {
            // A writable folder is settled when opened: it has a record.
            let (seq, root) = log.last().ok_or(FeedError::Mismatch)?;
            Ok(Some((seq, None, root)))
        })?;
        page.ok_or(FeedError::Mismatch)
    }

    /// The commit after `cursor`, pinned, or `UpToDate`.
    pub fn changes(&self, peer: &str, cursor: &Cursor) -> FeedResult<Changes> {
        if cursor.source != self.source || cursor.volume != self.volume {
            return Err(FeedError::WrongScope);
        }
        let page = self.acquire(peer, |log| {
            if cursor.epoch != log.epoch {
                return Err(FeedError::EpochChanged);
            }
            if cursor.seq < log.first {
                return Err(FeedError::Gap);
            }
            if log.root(cursor.seq) != Some(cursor.root) {
                return Err(FeedError::Mismatch);
            }
            let next = cursor.seq + 1;
            Ok(log.root(next).map(|r| (next, Some(cursor.root), r)))
        })?;
        Ok(page.map_or(Changes::UpToDate, |p| Changes::Commit(Box::new(p))))
    }

    /// Part `n` of a pinned commit.
    pub fn part(&self, peer: &str, pin: &PinId, n: u32) -> FeedResult<Page> {
        let mut pins = self.live_pins();
        let p = owned(&mut pins, peer, pin)?;
        let Some(range) = p.parts.get(n as usize) else {
            return Err(Error::Invalid(format!("no part {n}")).into());
        };
        Ok(Page {
            header: p.header.clone(),
            part: n,
            effects: p.effects[range.clone()].to_vec(),
        })
    }

    /// An object of the pinned generation, its hash checked. Expiry is
    /// checked again once it is read.
    pub fn object(&self, peer: &str, pin: &PinId, id: &Hash) -> FeedResult<Vec<u8>> {
        let view = owned(&mut self.live_pins(), peer, pin)?.view.clone();
        let bytes = view.get(id)?;
        super::fault::at("feed-object")?;
        owned(&mut self.live_pins(), peer, pin)?;
        Ok(bytes)
    }

    /// Extends a pin by `ttl_ms`, within `lifetime_ms` of its acquisition;
    /// returns its new expiry.
    pub fn renew(&self, peer: &str, pin: &PinId) -> FeedResult<u64> {
        let now = (self.clock)();
        let mut pins = self.live_pins();
        let p = owned(&mut pins, peer, pin)?;
        let expires = (now + self.limits.ttl_ms).min(p.deadline);
        p.header.expires_ms = p.header.expires_ms.max(expires);
        Ok(p.header.expires_ms)
    }

    /// Releases a pin; releasing one that is gone does nothing.
    pub fn release(&self, peer: &str, pin: &PinId) {
        let mut pins = self.live_pins();
        if pins.get(pin).is_some_and(|p| p.peer == peer) {
            pins.remove(pin);
        }
    }

    /// Hints of new records; subscribe before replaying from a cursor.
    pub fn subscribe(&self) -> FeedResult<Subscription> {
        let (n, max) = (self.limits.notices, self.limits.subscribers);
        let s = self.shared.subscribers().subscribe(n, max);
        s.ok_or_else(|| FeedError::Busy("subscriptions".into()))
    }

    /// Pins the generation `select` picks under the log, its view captured
    /// there too: garbage collection drops records under the same lock
    /// before it collects, so the view holds every object the pin needs.
    fn acquire(
        &self,
        peer: &str,
        select: impl FnOnce(&Log) -> FeedResult<Option<(u64, Option<Hash>, Hash)>>,
    ) -> FeedResult<Option<Page>> {
        drop(self.admit(peer, None)?);
        let log = self.shared.log();
        let Some((seq, prior, resulting)) = select(&log)? else {
            return Ok(None);
        };
        let epoch = log.epoch;
        let view = self.view(seq, log.last().map_or(seq, |l| l.0))?;
        drop(log);
        let max = self.limits.commit_effects;
        let Some(effects) = effects(&*view, prior.as_ref(), &resulting, max)? else {
            return Err(FeedError::TooLarge(format!("more than {max} effects")));
        };
        let parts = self.split(&effects);
        let bytes = effects.iter().map(Effect::size).sum();
        let now = (self.clock)();
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|e| Error::Io(std::io::Error::other(e)))?;
        let header = Header {
            source: self.source.clone(),
            volume: self.volume.clone(),
            epoch,
            seq,
            prior,
            resulting,
            parts: parts.len() as u32,
            pin: id,
            expires_ms: now + self.limits.ttl_ms,
            cursor: Cursor {
                source: self.source.clone(),
                volume: self.volume.clone(),
                epoch,
                seq,
                root: resulting,
            },
        };
        let page = Page {
            header: header.clone(),
            part: 0,
            effects: effects[parts[0].clone()].to_vec(),
        };
        let pin = Pin {
            peer: peer.into(),
            view,
            header,
            effects,
            parts,
            bytes,
            deadline: now + self.limits.lifetime_ms,
        };
        let mut pins = self.admit(peer, Some(&pin))?;
        pins.insert(id, pin);
        Ok(Some(page))
    }

    /// The pins, after the quotas admit one more for `peer` (and `pin`'s
    /// bytes and view, once it is built).
    fn admit(
        &self,
        peer: &str,
        pin: Option<&Pin>,
    ) -> FeedResult<MutexGuard<'_, HashMap<PinId, Pin>>> {
        let pins = self.live_pins();
        let l = &self.limits;
        let busy = |what: &str| Err(FeedError::Busy(what.into()));
        if pins.len() >= l.pins {
            return busy("pins");
        }
        if pins.values().filter(|p| p.peer == peer).count() >= l.pins_per_peer {
            return busy("pins of this peer");
        }
        let Some(pin) = pin else {
            return Ok(pins);
        };
        if pins.values().map(|p| p.bytes).sum::<usize>() + pin.bytes > l.pinned_bytes {
            return busy("pinned bytes");
        }
        let views: HashSet<*const ()> = pins
            .values()
            .chain([pin])
            .map(|p| Arc::as_ptr(&p.view) as *const ())
            .collect();
        if views.len() > l.views {
            return busy("pinned generations");
        }
        Ok(pins)
    }

    /// A view holding record `seq`: the last captured one if it holds it
    /// and a pin still owns it, else a new one, which holds `last`.
    fn view(&self, seq: u64, last: u64) -> Result<Arc<dyn ObjectStore>> {
        let mut cached = self.view.lock().unwrap_or_else(|e| e.into_inner());
        let reuse = cached
            .as_ref()
            .filter(|c| c.0 >= seq)
            .and_then(|c| c.1.upgrade());
        if let Some(view) = reuse {
            return Ok(view);
        }
        let view = self.store.read_view()?;
        *cached = Some((last, Arc::downgrade(&view)));
        Ok(view)
    }

    /// Splits effects into parts within the page bounds; at least one.
    fn split(&self, effects: &[Effect]) -> Vec<Range<usize>> {
        let (mut parts, mut start, mut bytes) = (Vec::new(), 0, 0);
        for (i, e) in effects.iter().enumerate() {
            let full =
                i - start == self.limits.part_effects || bytes + e.size() > self.limits.part_bytes;
            if full {
                parts.push(start..i);
                (start, bytes) = (i, 0);
            }
            bytes += e.size();
        }
        parts.push(start..effects.len());
        parts
    }

    /// The pins, without those expired.
    fn live_pins(&self) -> MutexGuard<'_, HashMap<PinId, Pin>> {
        let now = (self.clock)();
        let mut pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
        pins.retain(|_, p| p.header.expires_ms > now);
        pins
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
