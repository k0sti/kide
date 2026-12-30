//! Whether snapshots are stored whole (§5.10). A store tells no kinds
//! apart: it may hold the bytes of a node or a snapshot as some file's
//! content, without what they link to. So before `HEAD` names a snapshot,
//! everything below it is looked for, each object once.

use super::set::read_snapshot;
use super::trees::{check_size, read_tree};
use crate::error::{Result, invalid};
use crate::folder::net::Manifests;
use crate::hash::Hash;
use crate::iface::{ObjectStore, Want};
use crate::load;
use crate::walk::{Kind, children};
use std::collections::HashSet;

/// Checks snapshots, and remembers what it has seen.
pub struct Whole<'a> {
    store: &'a dyn ObjectStore,
    trees: HashSet<Hash>,
    files: HashSet<(Hash, u64)>,
    seen: HashSet<(Hash, Kind)>,
}

impl<'a> Whole<'a> {
    pub fn new(store: &'a dyn ObjectStore) -> Whole<'a> {
        Whole {
            store,
            trees: HashSet::new(),
            files: HashSet::new(),
            seen: HashSet::new(),
        }
    }

    /// The snapshots of the record `id`: its own, and a merge's leaves'.
    pub fn record(&mut self, id: &Hash) -> Result<()> {
        let r = load::record(self.store, id)?;
        let mut all = vec![r.clone()];
        if r.is_merge() {
            for p in &r.parents {
                all.push(load::record(self.store, p)?);
            }
        }
        for r in all.iter().filter(|r| !r.is_tombstone()) {
            self.tree(&read_snapshot(self.store, &r.root)?.tree)?;
        }
        Ok(())
    }

    /// The tree `root`: every file is there, and as long as the tree says.
    pub fn tree(&mut self, root: &Hash) -> Result<()> {
        if self.trees.contains(root) {
            return Ok(());
        }
        for e in read_tree(self.store, root)? {
            if !self.files.contains(&(e.root, e.size)) {
                check_size(self.store, &e)?;
                self.content(&e.root)?;
                self.files.insert((e.root, e.size));
            }
        }
        self.trees.insert(*root);
        Ok(())
    }

    fn content(&mut self, root: &Hash) -> Result<()> {
        let mut todo = vec![(*root, Kind::from(Want::Content))];
        while let Some((id, kind)) = todo.pop() {
            if !self.seen.insert((id, kind)) {
                continue;
            }
            if kind.is_leaf() {
                let size = self.store.size(&id)?; // fails if it is not there
                if let Kind::Chunk { len, .. } = kind
                    && len != size
                {
                    return invalid(format!("chunk {id} of {size} bytes, not {len}"));
                }
                continue;
            }
            let below = children(&Manifests, &id, kind, &self.store.get(&id)?)?;
            todo.extend(below.into_iter().map(|c| (c.id, c.kind)));
        }
        Ok(())
    }
}
