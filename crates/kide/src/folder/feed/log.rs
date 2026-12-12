//! `.kide/feed` (§5.4, §5.9): the folder's published roots in order. A
//! header line `kide-feed <epoch hex> <first number>`, then one line per publication: its
//! sequence number, its root and a check of both under the epoch. A torn
//! last line is ignored and cut off before the next append. A missing feed
//! starts a new epoch; a malformed one is kept aside as evidence and a new
//! epoch starts, since its continuity cannot be proven.

use crate::error::{Error, Result};
use crate::file::{read_or_empty, sync_dir, write_atomic};
use crate::hash::{Hash, from_hex, h, to_hex};
use crate::time::now_secs;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

const MAGIC: &str = "kide-feed";
/// Longer than any line: 20 digits, 64 and 8 hex digits, spaces, newline.
const TAIL: u64 = 128;

/// An epoch: random, so two histories of one folder never share one.
pub type Epoch = [u8; 16];

/// The feed's records in memory: `roots[i]` was published as `first + i`.
/// Only records known to be durable are held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    path: PathBuf,
    pub epoch: Epoch,
    pub first: u64,
    pub roots: Vec<Hash>,
    fsync: bool,
    /// An append failed: the file may hold more than memory, so it is
    /// read again before the next append.
    fenced: bool,
}

impl Log {
    /// Reads the feed at `path`, or starts a new epoch with no records.
    pub fn open(path: &Path, fsync: bool) -> Result<Log> {
        let read = match parse(&read_or_empty(path)?) {
            Parsed::Feed(epoch, first, roots) => Some((epoch, first, roots)),
            Parsed::Missing => None,
            Parsed::Malformed(why) => {
                let aside = path.with_extension(format!("bad-{}", now_secs()));
                fs::rename(path, &aside)?;
                eprintln!(
                    "kide: {}: {why}; kept as {}",
                    path.display(),
                    aside.display()
                );
                None
            }
        };
        let fresh = read.is_none();
        let (epoch, first, roots) = match read {
            Some(r) => r,
            None => {
                let mut epoch = [0; 16];
                getrandom::fill(&mut epoch).map_err(std::io::Error::other)?;
                crate::log!("feed {}: new epoch {}", path.display(), to_hex(&epoch));
                (epoch, 0, Vec::new())
            }
        };
        let log = Log {
            path: path.into(),
            epoch,
            first,
            roots,
            fsync,
            fenced: false,
        };
        if fresh {
            log.rewrite()?;
        }
        Ok(log)
    }

    /// The sequence number and root of the last record, if any.
    pub fn last(&self) -> Option<(u64, Hash)> {
        let root = *self.roots.last()?;
        Some((self.first + self.roots.len() as u64 - 1, root))
    }

    /// The root published as `seq`, if still retained.
    pub fn root(&self, seq: u64) -> Option<Hash> {
        let i = seq.checked_sub(self.first)?;
        self.roots.get(usize::try_from(i).ok()?).copied()
    }

    /// Appends `root` unless it is already the last record; durable on
    /// return. Returns the sequence number of the last record.
    pub fn record(&mut self, root: Hash) -> Result<u64> {
        if self.fenced {
            // Whatever the failed append left is read, then made durable.
            *self = Log::open(&self.path, self.fsync)?;
            if self.fsync {
                File::open(&self.path)?.sync_all()?;
            }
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
        Ok(seq)
    }

    /// Drops the oldest records up to the first of the longest run at the
    /// end whose roots `keep` holds; returns how many were dropped.
    pub fn retain(&mut self, keep: &dyn Fn(&Hash) -> bool) -> Result<usize> {
        let run = self.roots.iter().rev().take_while(|r| keep(r)).count();
        let dropped = self.roots.len() - run;
        if dropped > 0 {
            self.roots.drain(..dropped);
            self.first += dropped as u64;
            self.rewrite()?;
        }
        Ok(dropped)
    }

    /// Writes the file whole: header and records, made durable with its
    /// directory entry.
    fn rewrite(&self) -> Result<()> {
        let mut text = format!("{MAGIC} {} {}\n", to_hex(&self.epoch), self.first);
        for (i, r) in self.roots.iter().enumerate() {
            let seq = self.first + i as u64;
            text.push_str(&format!("{seq} {r} {}\n", check(&self.epoch, seq, r)));
        }
        write_atomic(&self.path, text.as_bytes(), self.fsync)?;
        match (self.fsync, self.path.parent()) {
            (true, Some(dir)) => sync_dir(dir),
            _ => Ok(()),
        }
    }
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

/// The whole lines of a feed. A torn last line is no part of it.
fn parse(bytes: &[u8]) -> Parsed {
    if bytes.is_empty() {
        return Parsed::Missing;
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
    if fsync {
        f.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
