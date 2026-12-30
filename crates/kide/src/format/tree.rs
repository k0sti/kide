//! The tree of a snapshot (§5.10): its files with kind, content and size,
//! without history or times, so equal files give equal roots on every
//! device. It is stored like a manifest: content cut where entries end.

use super::manifest::{Kind, MAX_MANIFEST_CHUNK, build_entries, check_nesting};
use super::node::Root;
use super::path::{check_path, is_dir_path};
use super::{Params, Sink};
use crate::error::{Result, invalid};
use crate::hash::Hash;
use std::collections::HashSet;

/// The bytes of an entry after its path: `0x00`, kind, root, size.
const TAIL: usize = 1 + 1 + 32 + 8;

/// One file, link or empty directory of a tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeEntry {
    pub path: String,
    pub kind: Kind,
    /// The content root.
    pub root: Hash,
    pub size: u64,
}

impl TreeEntry {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(0);
        out.extend(self.path.as_bytes());
        out.extend([0, self.kind as u8]);
        out.extend(self.root.0);
        out.extend(self.size.to_le_bytes());
    }

    /// Decodes the entry at the start of `b`; returns it and its length.
    fn decode(b: &[u8]) -> Result<(TreeEntry, usize)> {
        let Some((0, rest)) = b.split_first() else {
            return invalid("a tree entry starts with a zero byte");
        };
        let Some(z) = rest.iter().position(|&c| c == 0) else {
            return invalid("partial tree entry");
        };
        let Some(tail) = rest[z..].first_chunk::<TAIL>() else {
            return invalid("partial tree entry");
        };
        let Ok(path) = String::from_utf8(rest[..z].to_vec()) else {
            return invalid("path is not UTF-8");
        };
        let mut size = [0; 8];
        size.copy_from_slice(&tail[34..]);
        let e = TreeEntry {
            path,
            kind: match tail[1] {
                0 => Kind::Regular,
                1 => Kind::Executable,
                2 => Kind::Symlink,
                3 => Kind::Directory,
                k => return invalid(format!("a tree entry of kind {k}")),
            },
            root: Hash::at(&tail[2..]),
            size: u64::from_le_bytes(size),
        };
        e.check()?;
        Ok((e, 1 + z + TAIL))
    }

    fn check(&self) -> Result<()> {
        check_path(&self.path)?;
        let dir = self.kind == Kind::Directory;
        if self.kind == Kind::Snapshot || dir != is_dir_path(&self.path) {
            return invalid(format!("{:?} disagrees with its kind", self.path));
        }
        if dir && self.size != 0 {
            return invalid(format!("directory {:?} has a size", self.path));
        }
        Ok(())
    }
}

/// Decodes and validates one chunk of a tree on its own: complete entries
/// with valid, strictly ascending paths.
pub fn decode_chunk(b: &[u8]) -> Result<Vec<TreeEntry>> {
    if b.len() > MAX_MANIFEST_CHUNK {
        return invalid(format!("tree chunk of {} bytes", b.len()));
    }
    let (mut entries, mut rest) = (Vec::new(), b);
    while !rest.is_empty() {
        let (e, n) = TreeEntry::decode(rest)?;
        entries.push(e);
        rest = &rest[n..];
    }
    check_ascending(&entries)?;
    Ok(entries)
}

fn check_ascending(entries: &[TreeEntry]) -> Result<()> {
    match entries.windows(2).find(|w| w[0].path >= w[1].path) {
        Some(w) => invalid(format!("{:?} does not precede {:?}", w[0].path, w[1].path)),
        None => Ok(()),
    }
}

/// Validates a whole tree: every entry, their order, and that no path lies
/// below a file, a link or an empty directory.
pub fn validate(entries: &[TreeEntry]) -> Result<()> {
    entries.iter().try_for_each(TreeEntry::check)?;
    check_ascending(entries)?;
    let paths = |dir: bool| {
        let kind = entries
            .iter()
            .filter(move |e| (e.kind == Kind::Directory) == dir);
        kind.map(|e| e.path.as_str()).collect::<HashSet<_>>()
    };
    check_nesting(&paths(false), &paths(true))
}

/// Stores a tree, whose entries must be sorted by path.
pub fn build_tree(entries: &[TreeEntry], sink: &mut Sink) -> Result<Root> {
    validate(entries)?;
    let (mut data, mut ends) = (Vec::new(), Vec::with_capacity(entries.len()));
    for e in entries {
        e.encode_into(&mut data);
        ends.push(data.len());
    }
    build_entries(&data, &ends, &Params::SPEC, sink)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, kind: Kind) -> TreeEntry {
        TreeEntry {
            path: path.into(),
            kind,
            root: Hash([7; 32]),
            size: if kind == Kind::Directory { 0 } else { 9 },
        }
    }

    fn encode(entries: &[TreeEntry]) -> Vec<u8> {
        let mut out = Vec::new();
        entries.iter().for_each(|e| e.encode_into(&mut out));
        out
    }

    #[test]
    fn entries_round_trip() {
        let all = [
            entry("a", Kind::Regular),
            entry("b/run", Kind::Executable),
            entry("b/to", Kind::Symlink),
            entry("d/", Kind::Directory),
        ];
        assert_eq!(decode_chunk(&encode(&all)).unwrap(), all);
        assert!(validate(&all).is_ok());
        assert!(decode_chunk(b"").unwrap().is_empty());
    }

    #[test]
    fn broken_entries_are_invalid() {
        let good = encode(&[entry("a", Kind::Regular)]);
        assert!(decode_chunk(&good[1..]).is_err(), "no zero byte");
        assert!(decode_chunk(&good[..good.len() - 1]).is_err(), "partial");
        let mut kind = good.clone();
        kind[3] = 4;
        assert!(decode_chunk(&kind).is_err(), "a snapshot in a tree");
        for e in [
            entry("../a", Kind::Regular),
            entry("/a", Kind::Regular),
            entry(".kide/HEAD", Kind::Regular),
            entry("d", Kind::Directory),
            entry("d/", Kind::Regular),
        ] {
            assert!(
                decode_chunk(&encode(std::slice::from_ref(&e))).is_err(),
                "{e:?}"
            );
        }
        let (a, b) = (entry("a", Kind::Regular), entry("b", Kind::Regular));
        assert!(decode_chunk(&encode(&[b, a])).is_err(), "order");
    }

    #[test]
    fn nothing_lies_below_a_file_or_a_link() {
        for kind in [Kind::Regular, Kind::Symlink] {
            let r = validate(&[entry("a", kind), entry("a/x", Kind::Regular)]);
            assert!(r.is_err(), "{kind:?}");
        }
        let r = validate(&[entry("d/", Kind::Directory), entry("d/x", Kind::Regular)]);
        assert!(r.is_err());
    }
}
