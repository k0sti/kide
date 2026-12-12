//! The answer to a Fetch (§4.3): what `want` reaches and the `have`s do
//! not. Both are walked side by side, layer by layer, along the profile's
//! links, within the scope and the session's grants; neither side descends
//! into an id both reach. Objects come one per call, up to `MAX_PUSH` bytes,
//! so a push never sits in memory.

use super::ScopeRule;
use super::grants::Grants;
use crate::format::node::Node;
use crate::hash::Hash;
use crate::iface::Profile;
use crate::iface::{MAX_FRAME, MAX_PUSH, ObjectStore};
use crate::walk::{Child, Data, Kind, children, join};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

/// An object to walk: its id, its kind and its path.
type Item = (Hash, Kind, String);

pub(super) struct Push {
    profile: Arc<dyn Profile>,
    rule: Option<Arc<ScopeRule>>,
    scope: Vec<u8>,
    want: Hash,
    /// This layer of the want side, and the next.
    todo: VecDeque<Item>,
    next: Vec<Item>,
    /// The have side's layer not yet marked.
    have: Vec<Item>,
    /// Every id the have side reached.
    had: HashSet<Hash>,
    /// Every id the want side reached.
    wanted: HashSet<Hash>,
    /// Every id the want side walked: read, and its children queued.
    walked: HashSet<Hash>,
    seen: HashSet<Item>,
    sent: HashSet<Hash>,
    bytes: u64,
}

impl Push {
    pub(super) fn new(
        profile: Arc<dyn Profile>,
        rule: Option<Arc<ScopeRule>>,
        want: Hash,
        have: Vec<Hash>,
        scope: Vec<u8>,
    ) -> Push {
        let root = Kind::from(profile.root());
        let item = |id| (id, root, String::new());
        Push {
            profile,
            rule,
            scope,
            want,
            todo: VecDeque::new(),
            next: vec![item(want)],
            have: have.into_iter().map(item).collect(),
            had: HashSet::new(),
            wanted: HashSet::from([want]),
            walked: HashSet::new(),
            seen: HashSet::from([item(want)]),
            sent: HashSet::new(),
            bytes: 0,
        }
    }

    /// The next object to push, or `None` when the push is over. Objects
    /// the server lacks, cannot read or that do not validate are skipped.
    pub(super) fn next(
        &mut self,
        store: &dyn ObjectStore,
        mut grants: Option<&mut Grants>,
    ) -> Option<(Hash, Vec<u8>)> {
        loop {
            let Some((id, kind, path)) = self.todo.pop_front() else {
                if self.next.is_empty() {
                    return None;
                }
                self.advance(store);
                continue;
            };
            if self.had.contains(&id) {
                continue;
            }
            if let Some(g) = grants.as_deref_mut() {
                // Below `want`, every readable object was granted when its
                // parent was walked.
                let readable = match id == self.want {
                    true => g.allows(store, &id),
                    false => g.has(&id),
                };
                if !readable {
                    continue;
                }
            }
            let Ok(bytes) = store.get(&id) else {
                continue;
            };
            let Ok(below) = children(&*self.profile, &id, kind, &bytes) else {
                continue;
            };
            self.walked.insert(id);
            for item in self.within(&path, below) {
                if self.seen.insert(item.clone()) {
                    self.wanted.insert(item.0);
                    self.next.push(item);
                }
            }
            if let Some(g) = grants.as_deref_mut() {
                g.served(&id, &bytes);
            }
            if 1 + 32 + bytes.len() > MAX_FRAME || !self.sent.insert(id) {
                continue;
            }
            self.bytes += bytes.len() as u64;
            if self.bytes > MAX_PUSH && self.bytes > bytes.len() as u64 {
                self.todo.clear(); // over: at least one object, at most the limit
                self.next.clear();
                return None;
            }
            return Some((id, bytes));
        }
    }

    /// Marks the have side's layer and walks it one layer down, except into
    /// ids the want side reached; then starts the want side's next layer.
    /// An id the want side already walked, the have side reached deeper:
    /// it marks what the want side walked below it at once, down to the
    /// want side's next layer, so that layer is not pushed.
    fn advance(&mut self, store: &dyn ObjectStore) {
        self.align(store);
        for (id, kind, path) in std::mem::take(&mut self.have) {
            if !self.had.insert(id) {
                continue;
            }
            if self.walked.contains(&id) {
                self.mark_walked(store, (id, kind, path));
                continue;
            }
            if self.wanted.contains(&id) {
                continue;
            }
            let Ok(bytes) = store.get(&id) else {
                continue;
            };
            if let Ok(below) = children(&*self.profile, &id, kind, &bytes) {
                let below = self.within(&path, below);
                self.have
                    .extend(below.into_iter().filter(|c| !self.had.contains(&c.0)));
            }
        }
        self.todo = std::mem::take(&mut self.next).into();
    }

    /// Walks the have side's nodes down to the level of the want side's
    /// next layer, by the data they are: a tree of the same content is as
    /// high as the content is long, so a `have` one level higher than
    /// `want` would otherwise meet each shared node a layer late.
    fn align(&mut self, store: &dyn ObjectStore) {
        let mut top: HashMap<Data, u8> = HashMap::new();
        for item in &self.next {
            if let Some((data, level)) = level(store, item) {
                let t = top.entry(data).or_insert(level);
                *t = (*t).max(level);
            }
        }
        loop {
            let mut deeper = false;
            for item in std::mem::take(&mut self.have) {
                let above = level(store, &item)
                    .is_some_and(|(data, l)| top.get(&data).is_some_and(|t| l > *t));
                if !above {
                    self.have.push(item);
                    continue;
                }
                let (id, kind, path) = item;
                if !self.had.insert(id) {
                    continue;
                }
                let Ok(bytes) = store.get(&id) else {
                    continue;
                };
                if let Ok(below) = children(&*self.profile, &id, kind, &bytes) {
                    let below = self.within(&path, below);
                    self.have
                        .extend(below.into_iter().filter(|c| !self.had.contains(&c.0)));
                    deeper = true;
                }
            }
            if !deeper {
                return;
            }
        }
    }

    /// Marks the children of `item`, which the want side walked, and below
    /// those it walked too.
    fn mark_walked(&mut self, store: &dyn ObjectStore, item: Item) {
        let mut stack = vec![item];
        while let Some((id, kind, path)) = stack.pop() {
            let Ok(bytes) = store.get(&id) else {
                continue;
            };
            let Ok(below) = children(&*self.profile, &id, kind, &bytes) else {
                continue;
            };
            for c in self.within(&path, below) {
                if self.had.insert(c.0) && self.walked.contains(&c.0) {
                    stack.push(c);
                }
            }
        }
    }

    /// The children within the scope, with their paths.
    fn within(&self, path: &str, below: Vec<Child>) -> Vec<Item> {
        let in_scope = |p: &str| match &self.rule {
            Some(rule) if !self.scope.is_empty() => rule(&self.scope, p),
            _ => true,
        };
        below
            .into_iter()
            .filter_map(|c| {
                let path = match &c.label {
                    Some(label) => Some(join(path, label)).filter(|p| in_scope(p))?,
                    None => path.to_string(),
                };
                Some((c.id, c.kind, path))
            })
            .collect()
    }
}

/// The data and level of a node, or of a chunk as level 0; `None` for
/// other objects. A root's level is read from it.
fn level(store: &dyn ObjectStore, (id, kind, _): &Item) -> Option<(Data, u8)> {
    match *kind {
        Kind::Node {
            data,
            expect: Some((l, _)),
        } => Some((data, l)),
        Kind::Node { data, expect: None } => {
            let bytes = store.get(id).ok()?;
            Some((data, Node::decode(&bytes).ok()?.level))
        }
        Kind::Chunk { data, .. } => Some((data, 0)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::Plain;
    use crate::iface::Want;
    use crate::store::MemStore;

    #[test]
    fn a_push_stops_at_its_limit() {
        if !crate::conformance::full_tests() {
            return; // hashes 17 MiB
        }
        let store = MemStore::new();
        let link = |i: u8| (Want::Object, Hash([i; 32]));
        // 17 objects of 1 MiB less a byte, each linking to absent objects.
        let big: Vec<Hash> = (0..17)
            .map(|i| store.put(&Plain::object(&vec![link(i); 31_775])).unwrap())
            .collect();
        let links: Vec<_> = big.iter().map(|b| (Want::Object, *b)).collect();
        let root = store.put(&Plain::object(&links)).unwrap();
        let mut p = Push::new(Arc::new(Plain), None, root, vec![], vec![]);
        let pushed: Vec<_> = std::iter::from_fn(|| p.next(&store, None)).collect();
        let bytes: u64 = pushed.iter().map(|o| o.1.len() as u64).sum();
        assert!(bytes <= MAX_PUSH, "{bytes}");
        assert_eq!(pushed.len(), 1 + 15, "the root and 15 of the 17");
        assert_eq!(pushed[0].0, root, "breadth first");
        assert!(p.next(&store, None).is_none(), "over");
    }

    /// `data` as content below a profile object: its ids, the object first.
    fn content(store: &MemStore, data: &[u8]) -> (Vec<Hash>, u8) {
        let mut ids = Vec::new();
        let root = crate::format::content::write_content(data, &mut |id, b| {
            ids.push(*id);
            store.put_known(id, b)
        })
        .unwrap();
        let object = store
            .put(&Plain::object(&[(Want::Content, root.id)]))
            .unwrap();
        ids.insert(0, object);
        (ids, root.level)
    }

    #[test]
    fn content_trees_of_other_heights_push_only_what_differs() {
        let store = MemStore::new();
        let data = crate::conformance::Rng::new(7).bytes(1 << 20);
        let (short, low) = content(&store, &data[..1 << 16]);
        let (long, high) = content(&store, &data);
        assert!(high > low, "levels {low} and {high}");
        for (want, have) in [(&short, &long), (&long, &short)] {
            let mut p = Push::new(Arc::new(Plain), None, want[0], vec![have[0]], vec![]);
            let pushed: HashSet<Hash> = std::iter::from_fn(|| p.next(&store, None))
                .map(|o| o.0)
                .collect();
            let have: HashSet<&Hash> = have.iter().collect();
            let only: HashSet<Hash> = want
                .iter()
                .filter(|id| !have.contains(id))
                .copied()
                .collect();
            assert_eq!(pushed, only, "{} of {} objects", pushed.len(), want.len());
        }
    }

    /// A tree of `n` objects below one: the root and `n` leaves.
    fn subtree(store: &MemStore, n: u8) -> Hash {
        let leaves: Vec<_> = (0..n)
            .map(|i| {
                (
                    Want::Object,
                    store
                        .put(&Plain::object(&[(Want::Object, Hash([i; 32]))]))
                        .unwrap(),
                )
            })
            .collect();
        store.put(&Plain::object(&leaves)).unwrap()
    }

    /// `depth` objects above `below`, each linking to the next.
    fn chain(store: &MemStore, below: Hash, depth: u8, salt: u8) -> Vec<Hash> {
        let mut ids = vec![below];
        for i in 0..depth {
            let at = *ids.last().unwrap();
            let links = [
                (Want::Object, at),
                (
                    Want::Object,
                    Hash([
                        salt, i, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0,
                    ]),
                ),
            ];
            ids.push(store.put(&Plain::object(&links)).unwrap());
        }
        ids.reverse();
        ids
    }

    #[test]
    fn a_have_at_another_depth_keeps_its_shared_subtree_back() {
        let store = MemStore::new();
        // Shared: three objects in a chain above a root of 20 leaves.
        let shared_chain = chain(&store, subtree(&store, 20), 3, 3);
        let shared = shared_chain[0];
        for (want_depth, have_depth) in [(2, 2), (2, 3), (2, 5), (4, 2)] {
            let want = chain(&store, shared, want_depth, 1);
            let have = chain(&store, shared, have_depth, 2);
            let mut p = Push::new(Arc::new(Plain), None, want[0], vec![have[0]], vec![]);
            let pushed: HashSet<Hash> = std::iter::from_fn(|| p.next(&store, None))
                .map(|o| o.0)
                .collect();
            // The want side's path down to the shared subtree, and the
            // shared layers it walks before the have side reaches them: a
            // walk by layers cannot know, where nothing says a level.
            let mut expect: HashSet<Hash> = want[..want_depth as usize].iter().copied().collect();
            let late = have_depth.saturating_sub(want_depth) as usize;
            expect.extend(&shared_chain[..late]);
            assert_eq!(
                pushed, expect,
                "want depth {want_depth}, have depth {have_depth}"
            );
        }
    }
}
