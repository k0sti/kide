//! `.kide/feed` (§5.4, §5.9): the folder's published roots in order. A
//! header line `kide-feed <epoch hex> <first number>`, then one line per
//! publication: its sequence number, its root and a check of both under
//! the epoch. A torn last line is ignored and cut off before the next
//! append. Opening a missing feed starts a new epoch; a malformed one is
//! `Refused` until it is reset (`reset`), which keeps it as evidence. The
//! file is read within `MAX_BYTES`, and holds at most `MAX_RECORDS`.

use super::fault;
use crate::error::{Error, Result};
use crate::file::{sync_dir, write_atomic};
use crate::hash::{Hash, from_hex, h, to_hex};
use crate::time::now_secs;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

const MAGIC: &str = "kide-feed";
/// Longer than any line: 20 digits, 64 and 8 hex digits, spaces, newline.
const TAIL: u64 = 128;
/// Records kept: past this, the older half is dropped.
pub(crate) const MAX_RECORDS: usize = if cfg!(test) { 64 } else { 1 << 16 };
/// A feed larger than this is malformed: `MAX_RECORDS` lines and a header
/// are far smaller.
const MAX_BYTES: u64 = 8 << 20;

/// An epoch: random, so two histories of one folder never share one.
pub type Epoch = [u8; 16];

/// The feed's records in memory: `roots[i]` was published as `first + i`.
/// Only records known to be durable are held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Log {
    path: PathBuf,
    pub(crate) epoch: Epoch,
    pub(crate) first: u64,
    pub(crate) roots: Vec<Hash>,
    fsync: bool,
    /// A write failed with an uncertain outcome: the file may differ from
    /// memory, so it is read again and made durable before the next write.
    fenced: bool,
}

impl Log {
    /// Reads the feed at `path`, made durable with its directory entry
    /// before it is believed, or starts a new epoch with no records if
    /// there is no file. `Refused` if it is malformed, empty included: see
    /// `reset`.
    pub(crate) fn open(path: &Path, fsync: bool) -> Result<Log> {
        let bytes = match read_within(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            r => Some(r?),
        };
        if bytes.is_some() {
            // A complete line of a failed append may not be durable yet.
            fault::at("feed-open-sync")?;
            if fsync {
                File::open(path)?.sync_all()?;
                sync_parent(path)?;
            }
        }
        let parsed = bytes.as_deref().map_or(Parsed::Missing, parse);
        let (epoch, first, roots) = match parsed {
            Parsed::Feed(epoch, first, roots) => (epoch, first, roots),
            Parsed::Malformed(why) => {
                return Err(Error::Refused(format!(
                    "{}: {why}; reset the feed to start a new epoch",
                    path.display()
                )));
            }
            Parsed::Missing => {
                let mut epoch = [0; 16];
                getrandom::fill(&mut epoch).map_err(std::io::Error::other)?;
                crate::log!("feed {}: new epoch {}", path.display(), to_hex(&epoch));
                let log = Log::new(path, fsync, epoch, 0, Vec::new());
                log.write(&log.text())?;
                return Ok(log);
            }
        };
        Ok(Log::new(path, fsync, epoch, first, roots))
    }

    fn new(path: &Path, fsync: bool, epoch: Epoch, first: u64, roots: Vec<Hash>) -> Log {
        Log {
            path: path.into(),
            epoch,
            first,
            roots,
            fsync,
            fenced: false,
        }
    }

    /// The sequence number and root of the last record, if any.
    pub(crate) fn last(&self) -> Option<(u64, Hash)> {
        let root = *self.roots.last()?;
        Some((self.first + self.roots.len() as u64 - 1, root))
    }

    /// The root published as `seq`, if still retained.
    pub(crate) fn root(&self, seq: u64) -> Option<Hash> {
        let i = seq.checked_sub(self.first)?;
        self.roots.get(usize::try_from(i).ok()?).copied()
    }

    /// Appends `root` unless it is already the last record; durable on
    /// return. Returns the sequence number of the last record.
    pub(crate) fn record(&mut self, root: Hash) -> Result<u64> {
        if self.fenced {
            self.unfence()?;
        }
        if let Some((seq, _)) = self.last().filter(|l| l.1 == root) {
            return Ok(seq);
        }
        let seq = self.last().map_or(self.first, |(s, _)| s + 1);
        let line = format!("{seq} {root} {}\n", check(&self.epoch, seq, &root));
        if let Err(e) = append(&self.path, &line, self.fsync) {
            self.fenced = true;
            return Err(e);
        }
        self.roots.push(root);
        if self.roots.len() > MAX_RECORDS {
            self.trim();
        }
        Ok(seq)
    }

    /// Drops the older half of the records, rewriting the file whole. The
    /// record just appended is durable either way; a failed rewrite only
    /// fences the log.
    fn trim(&mut self) {
        let mut next = self.clone();
        let dropped = next.roots.len() - MAX_RECORDS / 2;
        next.roots.drain(..dropped);
        next.first += dropped as u64;
        match next.write(&next.text()) {
            Ok(()) => *self = next,
            Err(e) => {
                crate::log!("feed {}: trimming failed: {e}", self.path.display());
                self.fenced = true;
            }
        }
    }

    /// Drops the oldest records up to the first of the longest run at the
    /// end whose roots `keep` holds; returns how many were dropped. Memory
    /// changes only once the file has.
    pub(crate) fn retain(&mut self, keep: &dyn Fn(&Hash) -> bool) -> Result<usize> {
        if self.fenced {
            self.unfence()?;
        }
        let run = self.roots.iter().rev().take_while(|r| keep(r)).count();
        let dropped = self.roots.len() - run;
        if dropped == 0 {
            return Ok(0);
        }
        let mut next = self.clone();
        next.roots.drain(..dropped);
        next.first += dropped as u64;
        if let Err(e) = next.write(&next.text()) {
            self.fenced = true;
            return Err(e);
        }
        *self = next;
        Ok(dropped)
    }

    /// Whatever a failed write left is read again, made durable, and only
    /// then believed; until that succeeds the fence stays.
    fn unfence(&mut self) -> Result<()> {
        *self = Log::open(&self.path, self.fsync)?;
        Ok(())
    }

    fn text(&self) -> String {
        let mut text = format!("{MAGIC} {} {}\n", to_hex(&self.epoch), self.first);
        for (i, r) in self.roots.iter().enumerate() {
            let seq = self.first + i as u64;
            text.push_str(&format!("{seq} {r} {}\n", check(&self.epoch, seq, r)));
        }
        text
    }

    /// Writes the file whole, made durable with its directory entry.
    fn write(&self, text: &str) -> Result<()> {
        fault::at("feed-write")?;
        write_atomic(&self.path, text.as_bytes(), self.fsync)?;
        fault::at("feed-write-dir")?;
        match self.fsync {
            true => sync_parent(&self.path),
            false => Ok(()),
        }
    }
}

/// Moves a malformed or unwanted feed at `path` aside as evidence, under a
/// name no earlier evidence has, so the next opening starts a new epoch.
/// Returns the evidence's path, or `None` if there was no feed.
pub(crate) fn reset(path: &Path) -> Result<Option<PathBuf>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    let secs = now_secs();
    let mut n = 0u32;
    let aside = loop {
        let name = format!("feed.bad-{secs}-{n}");
        let aside = path.with_file_name(name);
        if !aside.try_exists()? {
            break aside;
        }
        n += 1;
    };
    fs::rename(path, &aside)?;
    sync_parent(path)?;
    crate::log!(
        "feed {}: reset, kept as {}",
        path.display(),
        aside.display()
    );
    Ok(Some(aside))
}

/// Eight hex digits binding a record to its epoch, number and root.
fn check(epoch: &Epoch, seq: u64, root: &Hash) -> String {
    let mut b = epoch.to_vec();
    b.extend(seq.to_le_bytes());
    b.extend(root.0);
    to_hex(&h(&b).0[..4])
}

enum Parsed {
    Feed(Epoch, u64, Vec<Hash>),
    Missing,
    Malformed(String),
}

/// The bytes of the file at `path`, or more than `MAX_BYTES` of them, never
/// all of a larger one.
fn read_within(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Makes the directory entry of `path` durable.
fn sync_parent(path: &Path) -> Result<()> {
    match path.parent() {
        Some(dir) => sync_dir(dir),
        None => Ok(()),
    }
}

/// The whole lines of an existing feed; an empty one is malformed.
fn parse(bytes: &[u8]) -> Parsed {
    if bytes.is_empty() {
        return Parsed::Malformed("empty".into());
    }
    if bytes.len() as u64 > MAX_BYTES {
        return Parsed::Malformed(format!("larger than {MAX_BYTES} bytes"));
    }
    let whole = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let bad = |why: &str| Parsed::Malformed(why.into());
    let Ok(text) = std::str::from_utf8(&bytes[..whole]) else {
        return bad("not UTF-8");
    };
    let mut lines = text.lines();
    let header = |l: &str| {
        let (epoch, first) = l.strip_prefix(MAGIC)?.strip_prefix(' ')?.split_once(' ')?;
        let epoch: Epoch = from_hex(epoch).ok()?.try_into().ok()?;
        Some((epoch, first.parse::<u64>().ok()?))
    };
    let Some((epoch, first)) = lines.next().and_then(header) else {
        return bad("no header");
    };
    let mut roots = Vec::new();
    for l in lines {
        let record = || {
            let mut parts = l.split(' ');
            let seq: u64 = parts.next()?.parse().ok()?;
            let root = Hash::from_hex(parts.next()?).ok()?;
            let ok = parts.next()? == check(&epoch, seq, &root) && parts.next().is_none();
            ok.then_some((seq, root))
        };
        let Some((seq, root)) = record() else {
            return bad("a malformed record");
        };
        if first.checked_add(roots.len() as u64) != Some(seq) {
            return bad("records out of order");
        }
        roots.push(root);
    }
    Parsed::Feed(epoch, first, roots)
}

/// Appends a line, first cutting off a torn last line.
fn append(path: &Path, line: &str, fsync: bool) -> Result<()> {
    let f = File::options().read(true).write(true).open(path)?;
    let len = f.metadata()?.len();
    let start = len.saturating_sub(TAIL);
    let mut tail = vec![0; (len - start) as usize];
    crate::os::read_exact_at(&f, &mut tail, start)?;
    let Some(i) = tail.iter().rposition(|b| *b == b'\n') else {
        // `open` wrote a whole header; a longer torn line is corruption.
        return Err(Error::Invalid(format!(
            "{}: no whole last line",
            path.display()
        )));
    };
    let end = start + i as u64 + 1;
    if end < len {
        f.set_len(end)?;
    }
    crate::os::write_all_at(&f, line.as_bytes(), end)?;
    fault::at("feed-append")?;
    if fsync {
        f.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
