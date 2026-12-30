//! The snapshots of a folder (§5.10): which it has, what a label names,
//! their history, their trees, merging and comparing them, and taking them
//! into the folder.

mod incoming;
mod merge;
mod set;
mod trees;
mod whole;

pub use incoming::{Expect, Reply, Request, poll, prune, submit};
pub use merge::{Change, Conflict, Merged, diff, merge};
pub use set::Snapshots;
pub use trees::{checkout, read_tree, tree_of_dir};
pub use whole::Whole;

use super::Folder;
use super::index::Entry;
use super::scan::write_manifest;
use crate::error::Result;
use crate::format::content::write_content;
use crate::format::manifest::Kind;
use crate::format::node::{build, chunk_entry};
use crate::format::path::snapshot_path;
use crate::format::record::Record;
use crate::format::snapshot::Snapshot;
use crate::hash::Hash;

/// Records `add` and drops `drop` in one new `HEAD`. Every tree must be
/// stored whole. A snapshot the folder has, or lacks, stays so.
fn record(folder: &mut Folder, add: &[Snapshot], drop: &[Hash]) -> Result<Hash> {
    let store = folder.store.clone();
    let mut put = |id: &Hash, b: &[u8]| store.put_known(id, b);
    for s in add {
        let bytes = s.encode()?;
        let chunk = chunk_entry(&bytes);
        put(&chunk.id, &bytes)?;
        let root = build(vec![chunk], &mut put)?;
        let path = snapshot_path(&chunk.id);
        let old = folder.index.0.get(&path);
        if old.is_some_and(Entry::is_live) {
            continue;
        }
        let r = Record {
            change: Vec::new(),
            parents: old.map(|e| e.version).into_iter().collect(),
            root: root.id,
            state: Kind::Snapshot.state(),
        };
        let e = Entry {
            kind: Some(Kind::Snapshot),
            size: bytes.len() as u64,
            ..Entry::tombstone(store.put(&r.encode()?)?)
        };
        folder.index.0.insert(path, e);
    }
    for id in drop {
        let live = |e: &&mut Entry| e.is_live();
        if let Some(e) = folder.index.0.get_mut(&snapshot_path(id)).filter(live) {
            let r = Record::tombstone(vec![e.version]);
            *e = Entry::tombstone(store.put(&r.encode()?)?);
        }
    }
    // The root of no content, which an empty tree is.
    write_content(b"", &mut put)?;
    write_manifest(folder, true)
}

#[cfg(test)]
mod hostile_tests;
#[cfg(test)]
mod tests;
