//! The objects a pinned generation needs (§5.9): its manifest tree, every
//! entry's record, and each live record's content tree, each charged as it
//! is reached. Content chunks are charged by the size their node gives and
//! never read; only manifest chunks are, for their entries.

use super::ledger::Closure;
use super::source::{FeedError, FeedResult};
use crate::error::{Error, Result};
use crate::format::manifest::{Kind, decode_chunk};
use crate::format::node::Node;
use crate::format::record::Record;
use crate::hash::Hash;
use crate::iface::ObjectStore;

/// What reads a manifest chunk.
type ChunkFn<'a> = dyn FnMut(&[u8]) -> Result<()> + 'a;

/// Adds the closure of the manifest `root` in `store` to `c`; no object
/// may be larger than `max`.
pub(super) fn walk(
    store: &dyn ObjectStore,
    root: &Hash,
    c: &mut Closure,
    max: u64,
) -> FeedResult<()> {
    let mut versions = Vec::new();
    let mut read = |chunk: &[u8]| -> Result<()> {
        versions.extend(decode_chunk(chunk)?.into_iter().map(|e| e.version));
        Ok(())
    };
    tree(store, root, c, max, Some(&mut read))?;
    for v in versions {
        let record = Record::decode(&object(store, &v, c, max)?)?;
        if Kind::of(&record)?.is_some() {
            tree(store, &record.root, c, max, None)?;
        }
    }
    Ok(())
}

/// Adds a record outside the manifest's closure, such as a move's witness.
pub(super) fn add_record(
    store: &dyn ObjectStore,
    id: &Hash,
    c: &mut Closure,
    max: u64,
) -> FeedResult<()> {
    object(store, id, c, max).map(drop)
}

/// The tree below `root`: nodes read and charged, chunks charged by the
/// size their node gives, and read only for `chunks`.
fn tree(
    store: &dyn ObjectStore,
    root: &Hash,
    c: &mut Closure,
    max: u64,
    mut chunks: Option<&mut ChunkFn>,
) -> FeedResult<()> {
    let mut stack = vec![*root];
    while let Some(id) = stack.pop() {
        let node = Node::decode(&object(store, &id, c, max)?)?;
        if node.level > 1 {
            stack.extend(node.children.iter().map(|ch| ch.id));
            continue;
        }
        for child in &node.children {
            if child.bytes > max {
                return Err(FeedError::TooLarge(format!(
                    "chunk of {} bytes",
                    child.bytes
                )));
            }
            c.add(child.id, child.bytes)?;
            if let Some(f) = chunks.as_mut() {
                let bytes = store.get(&child.id)?;
                if bytes.len() as u64 != child.bytes {
                    return Err(
                        Error::Invalid(format!("chunk {} of the wrong length", child.id)).into(),
                    );
                }
                f(&bytes)?;
            }
        }
    }
    Ok(())
}

/// Reads one object, charging it.
fn object(store: &dyn ObjectStore, id: &Hash, c: &mut Closure, max: u64) -> FeedResult<Vec<u8>> {
    let bytes = store.get(id)?;
    if bytes.len() as u64 > max {
        return Err(FeedError::TooLarge(format!(
            "object of {} bytes",
            bytes.len()
        )));
    }
    c.add(*id, bytes.len() as u64)?;
    Ok(bytes)
}
