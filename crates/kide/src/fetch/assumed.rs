//! Whether what a whole walk took for stored with all it needs is so
//! (§4.1). A store does not know why it holds an object: the bytes of a
//! node or a record may be there as a file's content only, without what
//! they link to.

use crate::error::{Result, invalid};
use crate::hash::Hash;
use crate::iface::{ObjectStore, Profile};
use crate::walk::{Kind, children};
use std::collections::{BTreeMap, HashMap, HashSet};

/// The stored objects at which a whole walk stopped, by their depth.
pub(super) type Assumed = BTreeMap<usize, HashSet<(Hash, Kind)>>;

/// Objects stored with all they need, as each kind.
#[derive(Default)]
struct Known(HashMap<Hash, Vec<Kind>>);

impl Known {
    fn covers(&self, id: &Hash, kind: Kind) -> bool {
        let kinds = self.0.get(id).into_iter().flatten();
        kinds.copied().any(|k| k.covers(kind))
    }

    /// Whether this is new.
    fn add(&mut self, id: Hash, kind: Kind) -> bool {
        let kinds = self.0.entry(id).or_default();
        let new = !kinds.contains(&kind);
        if new {
            kinds.push(kind);
        }
        new
    }
}

/// Checks that everything below `assumed` is stored: `NotFound` if not.
/// What the roots in `have` need counts as stored. The first of them is
/// followed side by side with `assumed`, a depth at a time, only where the
/// two differ; so this costs about as much as the difference.
pub(super) fn check(
    store: &dyn ObjectStore,
    profile: &dyn Profile,
    assumed: &Assumed,
    have: &[Hash],
) -> Result<()> {
    let root = Kind::from(profile.root());
    let mut known = Known::default();
    for h in have {
        // One that is not stored proves nothing.
        if store.has(h)? {
            known.add(*h, root);
        }
    }
    let first = have.first().filter(|h| known.covers(h, root));
    let mut ours: Vec<(Hash, Kind)> = first.map(|h| (*h, root)).into_iter().collect();
    let mut todo: Vec<(Hash, Kind)> = Vec::new();
    let mut seen = HashSet::new();
    let last = assumed.keys().next_back().copied().unwrap_or(0);
    let mut depth = 0;
    while depth <= last || !todo.is_empty() {
        todo.extend(assumed.get(&depth).into_iter().flatten());
        todo.retain(|x| seen.insert(*x));
        let mut met = HashSet::new();
        let mut next = Vec::new();
        for (id, kind) in std::mem::take(&mut todo) {
            met.insert((id, kind));
            if let Kind::Chunk { len, .. } = kind
                && kind.is_leaf()
            {
                let size = store.size(&id)?; // its bytes were checked when stored
                if size != len {
                    return invalid(format!("chunk {id} of {size} bytes, not {len}"));
                }
                continue;
            }
            if known.0.get(&id).is_some_and(|k| k.contains(&kind)) && store.has(&id)? {
                continue;
            }
            // Read also if covered: its referrer may state it otherwise.
            let below = children(profile, &id, kind, &store.get(&id)?)?;
            if !known.covers(&id, kind) {
                next.extend(below.into_iter().map(|c| (c.id, c.kind)));
            }
        }
        todo = next;
        depth += 1;
        if depth > last && todo.is_empty() {
            break;
        }
        let mut deeper = Vec::new();
        for (id, kind) in ours {
            // Below what both have, there is nothing to compare.
            if kind.is_leaf() || met.contains(&(id, kind)) {
                continue;
            }
            let Some(bytes) = found(store.get(&id))? else {
                continue;
            };
            for c in children(profile, &id, kind, &bytes)? {
                if known.add(c.id, c.kind) {
                    deeper.push((c.id, c.kind));
                }
            }
        }
        ours = deeper;
    }
    Ok(())
}

/// `None` for an object that is not there.
fn found(r: Result<Vec<u8>>) -> Result<Option<Vec<u8>>> {
    match r {
        Err(crate::error::Error::NotFound(_)) => Ok(None),
        r => r.map(Some),
    }
}
