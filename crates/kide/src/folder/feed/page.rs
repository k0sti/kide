//! A page of the feed (§5.9): one part of a pinned commit or snapshot, in a
//! canonical binary frame that is served unchanged and decoded strictly.

use super::cursor::Cursor;
use super::log::Epoch;
use super::patch::{Patch, WitnessedMove};
use crate::error::{Error, Result, invalid};
use crate::format::FORMAT;
use crate::format::manifest::PathEntry;
use crate::format::path::{check_entry_path, check_path};
use crate::hash::Hash;

/// The version of the page frame and of the `k1` cursor.
pub const FEED_VERSION: u32 = 1;

/// The ceilings on any page: encoded bytes, and patches and moves.
pub const MAX_PART_BYTES: usize = 1 << 20;
pub const MAX_PART_EFFECTS: usize = 256;

/// A pin's opaque handle; it names one immutable generation for one peer.
pub type PinId = [u8; 16];

/// What every part of a pin repeats. `prior` is `None` for a snapshot,
/// applied to no entries; `cursor` is the position once every part is
/// applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub source: String,
    pub volume: String,
    pub epoch: Epoch,
    pub seq: u64,
    pub prior: Option<Hash>,
    pub resulting: Hash,
    pub cursor: String,
    pub parts: u32,
    pub pin: PinId,
    pub expires_ms: u64,
}

/// Part `part` of a pin: its patches in path order, and the moves whose
/// destination is among them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    pub header: Header,
    pub part: u32,
    pub patches: Vec<Patch>,
    pub moves: Vec<WitnessedMove>,
}

/// A source or volume name: 1 to 128 of `[A-Za-z0-9._-]`, not `.` or `..`.
pub fn check_name(n: &str) -> Result<()> {
    let ok = |c: u8| c.is_ascii_alphanumeric() || b"._-".contains(&c);
    if n.is_empty() || n.len() > 128 || !n.bytes().all(ok) || n == "." || n == ".." {
        return invalid(format!("feed name {n:?}"));
    }
    Ok(())
}

/// Encoded lengths, to split a commit into pages of an exact size.
pub(super) fn header_len(h: &Header) -> usize {
    // version, format, names, epoch, seq, prior, resulting, cursor, parts,
    // pin, expiry, part index, and the two counts.
    let prior = 1 + h.prior.map_or(0, |_| 32);
    4 + 2
        + str_len(&h.source)
        + str_len(&h.volume)
        + 16
        + 8
        + prior
        + 32
        + str_len(&h.cursor)
        + 4
        + 16
        + 8
        + 4
        + 4
        + 4
}

pub(super) fn patch_len(p: &Patch) -> usize {
    match p {
        Patch::Upsert { entry, prior } | Patch::Tombstone { entry, prior } => {
            1 + str_len(&entry.path) + 32 + 8 + 8 + 1 + prior.map_or(0, |_| 32)
        }
        Patch::Remove { path, .. } => 1 + str_len(path) + 32,
    }
}

pub(super) fn move_len(m: &WitnessedMove) -> usize {
    str_len(&m.from) + str_len(&m.to) + 64
}

fn str_len(s: &str) -> usize {
    2 + s.len()
}

impl Page {
    pub fn encode(&self) -> Vec<u8> {
        let h = &self.header;
        let mut o = Vec::new();
        o.extend(FEED_VERSION.to_le_bytes());
        o.extend(FORMAT.to_le_bytes());
        put_str(&mut o, &h.source);
        put_str(&mut o, &h.volume);
        o.extend(h.epoch);
        o.extend(h.seq.to_le_bytes());
        put_opt(&mut o, h.prior);
        o.extend(h.resulting.0);
        put_str(&mut o, &h.cursor);
        o.extend(h.parts.to_le_bytes());
        o.extend(h.pin);
        o.extend(h.expires_ms.to_le_bytes());
        o.extend(self.part.to_le_bytes());
        o.extend((self.patches.len() as u32).to_le_bytes());
        for p in &self.patches {
            match p {
                Patch::Upsert { entry, prior } | Patch::Tombstone { entry, prior } => {
                    o.push(if matches!(p, Patch::Upsert { .. }) {
                        0
                    } else {
                        1
                    });
                    put_str(&mut o, &entry.path);
                    o.extend(entry.version.0);
                    o.extend(entry.size.to_le_bytes());
                    o.extend(entry.mtime.to_le_bytes());
                    put_opt(&mut o, *prior);
                }
                Patch::Remove { path, prior } => {
                    o.push(2);
                    put_str(&mut o, path);
                    o.extend(prior.0);
                }
            }
        }
        o.extend((self.moves.len() as u32).to_le_bytes());
        for m in &self.moves {
            put_str(&mut o, &m.from);
            put_str(&mut o, &m.to);
            o.extend(m.from_version.0);
            o.extend(m.to_version.0);
        }
        o
    }

    /// A page `encode` made: `Incompatible` for another frame version or
    /// folder format, `Invalid` for anything else that breaks a rule.
    pub fn decode(b: &[u8]) -> Result<Page> {
        Page::decode_within(b, MAX_PART_BYTES, MAX_PART_EFFECTS)
    }

    /// `decode`, refusing more than `bytes` or more than `effects` patches
    /// and moves before reading any.
    pub fn decode_within(b: &[u8], bytes: usize, effects: usize) -> Result<Page> {
        let (bytes, effects) = (bytes.min(MAX_PART_BYTES), effects.min(MAX_PART_EFFECTS));
        if b.len() > bytes {
            return invalid(format!("a feed page of {} bytes", b.len()));
        }
        let mut r = Reader(b);
        let (version, format) = (r.u32()?, u16::from_le_bytes(r.array()?));
        if version != FEED_VERSION || format != FORMAT {
            return Err(Error::Incompatible(format!(
                "feed page version {version} of format {format}"
            )));
        }
        let header = Header {
            source: r.str()?,
            volume: r.str()?,
            epoch: r.array()?,
            seq: r.u64()?,
            prior: r.opt()?,
            resulting: r.hash()?,
            cursor: r.str()?,
            parts: r.u32()?,
            pin: r.array()?,
            expires_ms: r.u64()?,
        };
        let part = r.u32()?;
        let n = r.u32()? as usize;
        if n > effects {
            return invalid(format!("{n} patches on a feed page"));
        }
        let mut patches = Vec::with_capacity(n);
        for _ in 0..n {
            patches.push(match r.array::<1>()?[0] {
                tag @ (0 | 1) => {
                    let entry = PathEntry {
                        path: r.str()?,
                        version: r.hash()?,
                        size: r.u64()?,
                        mtime: i64::from_le_bytes(r.array()?),
                    };
                    let prior = r.opt()?;
                    match tag {
                        0 => Patch::Upsert { entry, prior },
                        _ => Patch::Tombstone { entry, prior },
                    }
                }
                2 => Patch::Remove {
                    path: r.str()?,
                    prior: r.hash()?,
                },
                t => return invalid(format!("feed patch tag {t}")),
            });
        }
        let m = r.u32()? as usize;
        if n + m > effects {
            return invalid(format!("{m} moves on a feed page of {n} patches"));
        }
        let mut moves = Vec::with_capacity(m);
        for _ in 0..m {
            moves.push(WitnessedMove {
                from: r.str()?,
                to: r.str()?,
                from_version: r.hash()?,
                to_version: r.hash()?,
            });
        }
        if !r.0.is_empty() {
            return invalid("bytes after a feed page");
        }
        let page = Page {
            header,
            part,
            patches,
            moves,
        };
        page.check()?;
        Ok(page)
    }

    /// The rules a page keeps on its own.
    fn check(&self) -> Result<()> {
        let h = &self.header;
        check_name(&h.source)?;
        check_name(&h.volume)?;
        let c = Cursor::decode(&h.cursor)?;
        let scope = (&c.source, &c.volume, c.epoch, c.seq, c.root);
        if scope != (&h.source, &h.volume, h.epoch, h.seq, h.resulting) {
            return invalid("a feed page's cursor is not its own");
        }
        if self.part >= h.parts {
            return invalid(format!("feed page {} of {}", self.part, h.parts));
        }
        if h.parts > 1 && self.patches.is_empty() {
            return invalid("an empty page of several");
        }
        let snapshot = h.prior.is_none();
        let mut last: Option<&str> = None;
        for p in &self.patches {
            check_entry_path(p.path())?;
            if last.is_some_and(|l| l >= p.path()) {
                return invalid("feed patches out of order");
            }
            last = Some(p.path());
            let bad = match p {
                Patch::Tombstone { entry, prior } => {
                    (entry.size, entry.mtime) != (0, 0) || (snapshot && prior.is_some())
                }
                Patch::Upsert { prior, .. } => snapshot && prior.is_some(),
                Patch::Remove { .. } => snapshot,
            };
            if bad {
                return invalid(format!("feed patch of {}", p.path()));
            }
        }
        if snapshot && !self.moves.is_empty() {
            return invalid("moves in a snapshot");
        }
        let mut ends = std::collections::HashSet::new();
        for m in &self.moves {
            check_path(&m.from)?;
            let upsert = self.patches.iter().any(|p| match p {
                Patch::Upsert { entry, .. } => entry.path == m.to && entry.version == m.to_version,
                _ => false,
            });
            if !upsert || !ends.insert(&m.from) || !ends.insert(&m.to) {
                return invalid(format!("feed move to {}", m.to));
            }
        }
        Ok(())
    }
}

fn put_str(o: &mut Vec<u8>, s: &str) {
    // Names, paths and cursors are checked far shorter than 64 KiB.
    o.extend((s.len() as u16).to_le_bytes());
    o.extend(s.as_bytes());
}

fn put_opt(o: &mut Vec<u8>, h: Option<Hash>) {
    match h {
        None => o.push(0),
        Some(h) => {
            o.push(1);
            o.extend(h.0);
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        if self.0.len() < n {
            return invalid("a feed page cut short");
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut a = [0; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn hash(&mut self) -> Result<Hash> {
        Ok(Hash(self.array()?))
    }

    fn opt(&mut self) -> Result<Option<Hash>> {
        match self.array::<1>()?[0] {
            0 => Ok(None),
            1 => Ok(Some(self.hash()?)),
            t => invalid(format!("feed option tag {t}")),
        }
    }

    fn str(&mut self) -> Result<String> {
        let n = u16::from_le_bytes(self.array()?) as usize;
        String::from_utf8(self.take(n)?.to_vec()).or_else(|_| invalid("feed text not UTF-8"))
    }
}
