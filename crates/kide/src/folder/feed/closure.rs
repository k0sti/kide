//! The objects a pinned generation needs (§5.9): its manifest tree, every
//! entry's record, and each live record's content tree. Each object is
//! charged by its stored size before it is read, and each is expanded once;
//! content chunks are charged and never read, manifest chunks are read for
//! their entries.

use super::bounded::Bounded;
use super::ledger::Closure;
use super::source::{FeedError, FeedResult};
use crate::error::{Error, Result};
use crate::format::manifest::{Kind, decode_chunk};
use crate::format::node::Node;
use crate::format::record::Record;
use crate::hash::Hash;
use crate::iface::ObjectStore;
use std::collections::HashMap;

/// What reads a manifest chunk.
type ChunkFn<'a> = dyn FnMut(&[u8]) -> Result<()> + 'a;

/// Nodes verified so far, with their level and content length: each is
/// expanded once, and every reference to it is checked against them.
type Nodes = HashMap<Hash, (u8, u64)>;

/// Adds the closure of the manifest `root` to `c`.
pub(super) fn walk(
    store: &Bounded,
    root: &Hash,
    c: &mut Closure,
    max_ids: usize,
) -> FeedResult<()> {
    let (mut versions, mut refused) = (Vec::new(), None);
    let mut read = |chunk: &[u8]| -> Result<()> {
        for e in decode_chunk(chunk)? {
            // Each entry's record is an object of the closure.
            let over = (versions.len() == max_ids)
                .then(|| FeedError::TooLarge(format!("more than {max_ids} entries")));
            if let Some(e) = over.map_or_else(|| store.scratch(VERSION_COST).err(), Some) {
                refused = Some(e);
                return Err(Error::Invalid("refused".into()));
            }
            versions.push(e.version);
        }
        Ok(())
    };
    let mut nodes = Nodes::new();
    let r = tree(store, root, c, &mut nodes, Some(&mut read));
    if let Some(e) = refused {
        return Err(e);
    }
    r?;
    for v in versions {
        if c.ids.contains_key(&v) {
            continue;
        }
        let record = Record::decode(&object(store, &v, c)?).map_err(|e| store.error(e))?;
        if Kind::of(&record).map_err(|e| store.error(e))?.is_some() {
            tree(store, &record.root, c, &mut nodes, None)?;
        }
    }
    Ok(())
}

/// What collecting one entry's version holds while the walk works.
const VERSION_COST: u64 = 32;

/// Adds a record outside the manifest's closure, such as a move's witness.
pub(super) fn add_record(store: &Bounded, id: &Hash, c: &mut Closure) -> FeedResult<()> {
    if c.ids.contains_key(id) {
        return Ok(());
    }
    object(store, id, c).map(drop)
}

/// The tree below `root`. Every reference to a node is checked against
/// the node's level and content length, read and verified once, and each
/// node is expanded once; every reference to a chunk is checked against
/// its stored size. Chunks are charged and read only for `chunks`. A
/// manifest never repeats an object: its paths are strictly ordered.
fn tree(
    store: &Bounded,
    root: &Hash,
    c: &mut Closure,
    nodes: &mut Nodes,
    mut chunks: Option<&mut ChunkFn>,
) -> FeedResult<()> {
    let manifest = chunks.is_some();
    let invalid = |why: String| Err(FeedError::Failed(Error::Invalid(why)));
    let mut stack = vec![(*root, None)];
    while let Some((id, declared)) = stack.pop() {
        if let Some(&(level, bytes)) = nodes.get(&id) {
            if manifest {
                return invalid(format!("a manifest repeats {id}"));
            }
            if declared.is_some_and(|d| d != (level, bytes)) {
                return invalid(format!("node {id} is not what a parent declares"));
            }
            continue;
        }
        let node = Node::decode(&object(store, &id, c)?).map_err(|e| store.error(e))?;
        let found = (node.level, node.bytes());
        if declared.is_some_and(|d| d != found) {
            return invalid(format!("node {id} is not what its parent declares"));
        }
        nodes.insert(id, found);
        for child in &node.children {
            if node.level > 1 {
                stack.push((child.id, Some((node.level - 1, child.bytes))));
                continue;
            }
            let bytes = store.size(&child.id).map_err(|e| store.error(e))?;
            if bytes != child.bytes {
                return invalid(format!("chunk {} of the wrong length", child.id));
            }
            if manifest && c.ids.contains_key(&child.id) {
                return invalid(format!("a manifest repeats {}", child.id));
            }
            match chunks.as_mut() {
                Some(f) => f(&object(store, &child.id, c)?).map_err(|e| store.error(e))?,
                None => charge(store, &child.id, c)?,
            }
        }
    }
    Ok(())
}

/// Charges one object by its stored size, then reads it.
fn object(store: &Bounded, id: &Hash, c: &mut Closure) -> FeedResult<Vec<u8>> {
    charge(store, id, c)?;
    store.get(id).map_err(|e| store.error(e))
}

fn charge(store: &Bounded, id: &Hash, c: &mut Closure) -> FeedResult<()> {
    let size = store.size(id).map_err(|e| store.error(e))?;
    store.check(id, size).map_err(|e| store.error(e))?;
    c.add(*id, size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folder::feed::ledger::Ledger;
    use crate::format::node::{Entry, chunk_entry, encode_node};
    use crate::hash::h;
    use crate::store::MemStore;

    /// A node of `level` whose `n` children are all `child`.
    fn repeat(store: &MemStore, level: u8, child: Entry, n: usize) -> Entry {
        let bytes = encode_node(level, &vec![child; n]);
        let id = store.put(&bytes).unwrap();
        Entry {
            id,
            height: child.height,
            bytes: child.bytes * n as u64,
        }
    }

    fn content(store: &MemStore, depth: u8) -> Entry {
        let chunk = b"repeated chunk".to_vec();
        store.put(&chunk).unwrap();
        let mut e = repeat(store, 1, chunk_entry(&chunk), 30);
        for level in 2..=depth {
            e = repeat(store, level, e, 30);
        }
        e
    }

    fn run(store: &MemStore, root: &Hash, manifest: bool) -> (FeedResult<()>, usize) {
        let ledger = Ledger::new(1 << 30, 1 << 30, 1000);
        let mut c = ledger.closure();
        let bounded = Bounded::new(store, 1 << 20, 1 << 30, 1 << 20);
        let mut read = |_: &[u8]| Ok(());
        let chunks: Option<&mut ChunkFn> = if manifest { Some(&mut read) } else { None };
        let r = tree(&bounded, root, &mut c, &mut Nodes::new(), chunks);
        (r, c.ids.len())
    }

    #[test]
    fn a_repeated_subtree_is_expanded_once() {
        let store = MemStore::new();
        let root = content(&store, 4);
        // 30^4 paths to the chunk; one node per level and the chunk.
        let (r, ids) = run(&store, &root.id, false);
        r.unwrap();
        assert_eq!(ids, 5);
        let (r, _) = run(&store, &root.id, true);
        assert!(
            matches!(r, Err(FeedError::Failed(Error::Invalid(_)))),
            "{r:?}"
        );
    }

    #[test]
    fn every_reference_to_a_shared_node_is_checked() {
        let store = MemStore::new();
        let inner = content(&store, 2);
        let lying = Entry {
            bytes: inner.bytes + 1,
            ..inner
        };
        // The true reference is expanded first (the last child is popped
        // first), the lie comes second and finds the node verified.
        for children in [[lying, inner], [inner, lying]] {
            let top = store.put(&encode_node(3, &children)).unwrap();
            let (r, _) = run(&store, &top, false);
            assert!(
                matches!(r, Err(FeedError::Failed(Error::Invalid(_)))),
                "{r:?}"
            );
        }
        // A level-2 node, verified below a level-3 one, referenced again
        // from level 4 as a level-3 one.
        let mid = repeat(&store, 3, inner, 2);
        let top = store.put(&encode_node(4, &[inner, mid])).unwrap();
        let (r, _) = run(&store, &top, false);
        assert!(
            matches!(r, Err(FeedError::Failed(Error::Invalid(_)))),
            "{r:?}"
        );
        // A chunk's id where a node is expected: decoded, and refused.
        let chunk = chunk_entry(b"repeated chunk");
        let level1 = repeat(&store, 1, chunk, 1);
        let as_node = Entry {
            bytes: chunk.bytes,
            ..chunk
        };
        let top = store.put(&encode_node(2, &[level1, as_node])).unwrap();
        let (r, _) = run(&store, &top, false);
        assert!(
            matches!(r, Err(FeedError::Failed(Error::Invalid(_)))),
            "{r:?}"
        );
    }

    #[test]
    fn a_node_must_be_what_its_parent_declares() {
        let store = MemStore::new();
        let inner = content(&store, 2);
        let wrong_level = Entry { ..inner };
        let bad = store
            .put(&encode_node(3, &[wrong_level, wrong_level]))
            .unwrap();
        let top = store
            .put(&encode_node(4, &[Entry { id: bad, ..inner }]))
            .unwrap();
        assert!(matches!(
            run(&store, &top, false).0,
            Err(FeedError::Failed(Error::Invalid(_)))
        ));
        let lying = Entry {
            bytes: inner.bytes + 1,
            ..inner
        };
        let top = store.put(&encode_node(3, &[lying])).unwrap();
        assert!(matches!(
            run(&store, &top, false).0,
            Err(FeedError::Failed(Error::Invalid(_)))
        ));
        let chunk = Entry {
            id: h(b"repeated chunk"),
            height: 0,
            bytes: 99,
        };
        let top = store.put(&encode_node(1, &[chunk])).unwrap();
        assert!(matches!(
            run(&store, &top, false).0,
            Err(FeedError::Failed(Error::Invalid(_)))
        ));
    }
}
