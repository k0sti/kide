//! The answer to a Fetch (§4.3): what `want` reaches and the `have`s do
//! not. Both are walked side by side, layer by layer, along the profile's
//! links, within the scope and the session's grants; neither side descends
//! into an id both reach. Objects come one per call, up to `MAX_PUSH` bytes,
//! so a push never sits in memory.

use super::ScopeRule;
use super::grants::{Grants, Spent, held};
use crate::format::node::Node;
use crate::hash::Hash;
use crate::iface::Profile;
use crate::iface::{MAX_FRAME, MAX_PUSH, ObjectStore};
use crate::walk::{Child, Data, Kind, children, join};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

/// The most objects one push reads, on both sides together, and the most
/// bytes: an object that would take them past it is not read. Then the
/// push ends and the client fetches the rest (§4.3).
pub(super) const WORK_READS: u64 = if cfg!(test) { 2048 } else { 1 << 16 };
const WORK_BYTES: u64 = 4 * MAX_PUSH;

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
    /// Objects and bytes read so far, on both sides, their limits, and
    /// whether a read was refused for its size.
    reads: u64,
    read_bytes: u64,
    max_reads: u64,
    max_bytes: u64,
    over: bool,
    /// The levels of roots, read once.
    levels: HashMap<Hash, Option<u8>>,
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
            reads: 0,
            read_bytes: 0,
            max_reads: WORK_READS,
            max_bytes: WORK_BYTES,
            over: false,
            levels: HashMap::new(),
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
            if self.spent() {
                self.todo.clear();
                self.next.clear();
                return None;
            }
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
                // Finding `want` widens the grants within the push's budget:
                // once it is spent, `want` is not allowed and the push ends;
                // an id the store lacks needs no walk. (Get's walk, in
                // `Grants::allows`, is not budgeted: §4.3.)
                // Below `want`, every readable object was granted when its
                // parent was walked.
                let readable = match id == self.want {
                    true if !held(store, &id) => false,
                    true => g.allows_within(&id, &mut |at| self.budgeted(store, at)),
                    false => g.has(&id),
                };
                if !readable {
                    continue;
                }
            }
            let Some(bytes) = self.read(store, &id) else {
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
            if self.spent() {
                break;
            }
            if !self.had.insert(id) {
                continue;
            }
            if self.walked.contains(&id) {
                self.mark_walked(store, (id, kind, path));
                continue;
            }
            if self.wanted.contains(&id) || kind.is_leaf() {
                continue; // a leaf links to nothing: marking it is enough
            }
            let Some(bytes) = self.read(store, &id) else {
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
        for item in self.next.clone() {
            if let Some((data, level)) = self.level(store, &item) {
                let t = top.entry(data).or_insert(level);
                *t = (*t).max(level);
            }
        }
        while !self.spent() {
            let mut deeper = false;
            for item in std::mem::take(&mut self.have) {
                let above = self
                    .level(store, &item)
                    .is_some_and(|(data, l)| top.get(&data).is_some_and(|t| l > *t));
                if !above {
                    self.have.push(item);
                    continue;
                }
                let (id, kind, path) = item;
                if !self.had.insert(id) {
                    continue;
                }
                let Some(bytes) = self.read(store, &id) else {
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
            if kind.is_leaf() {
                continue;
            }
            let Some(bytes) = self.read(store, &id) else {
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

    /// Reads `id` within the budget: `None` once it is spent, or if the
    /// object cannot be read. Its size is asked first, so an object that
    /// would take the bytes read past the limit is never read: the budget
    /// is spent instead. The bytes are charged at the size the store gave,
    /// and an object whose bytes differ from it is not used.
    fn read(&mut self, store: &dyn ObjectStore, id: &Hash) -> Option<Vec<u8>> {
        if self.spent() {
            return None;
        }
        self.reads += 1;
        let size = store.size(id).ok()?;
        if size > self.max_bytes - self.read_bytes {
            self.over = true;
            return None;
        }
        self.read_bytes += size;
        let bytes = store.get(id).ok()?;
        (bytes.len() as u64 == size).then_some(bytes)
    }

    /// `read` for the grants: `Err(Spent)` if the budget refused it.
    fn budgeted(&mut self, store: &dyn ObjectStore, id: &Hash) -> Result<Option<Vec<u8>>, Spent> {
        let bytes = self.read(store, id);
        match bytes.is_none() && self.spent() {
            true => Err(Spent),
            false => Ok(bytes),
        }
    }

    fn spent(&self) -> bool {
        self.over || self.reads >= self.max_reads
    }

    /// The data and level of a node, or of a chunk as level 0; `None` for
    /// other objects. A root's level is read from it.
    fn level(&mut self, store: &dyn ObjectStore, (id, kind, _): &Item) -> Option<(Data, u8)> {
        match *kind {
            Kind::Node {
                data,
                expect: Some((l, _)),
            } => Some((data, l)),
            Kind::Node { data, expect: None } => {
                let level = match self.levels.get(id) {
                    Some(l) => *l,
                    None => {
                        let l = self.read(store, id).and_then(|b| Node::decode(&b).ok());
                        let l = l.map(|n| n.level);
                        self.levels.insert(*id, l);
                        l
                    }
                };
                Some((data, level?))
            }
            Kind::Chunk { data, .. } => Some((data, 0)),
            _ => None,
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

    /// A store that counts its reads; asking a size is not one.
    struct Counting(MemStore, std::sync::atomic::AtomicU64);

    impl ObjectStore for Counting {
        fn read_view_within(
            &self,
            max: u64,
        ) -> crate::error::Result<Option<(Arc<dyn ObjectStore>, u64)>> {
            self.0.read_view_within(max)
        }
        fn has(&self, id: &Hash) -> crate::error::Result<bool> {
            self.0.has(id)
        }
        fn get(&self, id: &Hash) -> crate::error::Result<Vec<u8>> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.0.get(id)
        }
        fn size(&self, id: &Hash) -> crate::error::Result<u64> {
            self.0.size(id)
        }
        fn put(&self, bytes: &[u8]) -> crate::error::Result<Hash> {
            self.0.put(bytes)
        }
        fn put_known(&self, id: &Hash, bytes: &[u8]) -> crate::error::Result<()> {
            self.0.put_known(id, bytes)
        }
        fn remove(&self, id: &Hash) -> crate::error::Result<()> {
            self.0.remove(id)
        }
        fn ids(&self) -> crate::error::Result<Vec<Hash>> {
            self.0.ids()
        }
    }

    /// The closure of `root` in `store`, as far as it is stored.
    fn closure(store: &dyn ObjectStore, root: Hash) -> HashSet<Hash> {
        let mut seen = HashSet::from([root]);
        let mut todo = vec![root];
        while let Some(id) = todo.pop() {
            let Ok(bytes) = store.get(&id) else { continue };
            for c in children(&Plain, &id, Kind::Object, &bytes).unwrap() {
                if seen.insert(c.id) {
                    todo.push(c.id);
                }
            }
        }
        seen
    }

    #[test]
    fn a_broad_or_tangled_have_costs_a_bounded_walk() {
        let store = Counting(MemStore::new(), Default::default());
        let put = |links: &[(Want, Hash)]| store.put(&Plain::object(links)).unwrap();
        // Wide: one object linking to 3,000 leaves.
        let leaves: Vec<Hash> = (0..3000u32)
            .map(|i| {
                let mut h = [9; 32];
                h[..4].copy_from_slice(&i.to_le_bytes());
                put(&[(Want::Object, Hash(h))])
            })
            .collect();
        let wide = put(&leaves
            .iter()
            .map(|l| (Want::Object, *l))
            .collect::<Vec<_>>());
        // Tangled: 12 layers of 16, each object linking to every one below.
        let mut layer: Vec<Hash> = leaves[..16].to_vec();
        for depth in 0..12u8 {
            let below: Vec<_> = layer.iter().map(|l| (Want::Object, *l)).collect();
            layer = (0..16u8)
                .map(|i| {
                    let mut links = below.clone();
                    links.push((
                        Want::Object,
                        Hash([
                            depth, i, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                            7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                        ]),
                    ));
                    put(&links)
                })
                .collect();
        }
        // As many have roots as a Fetch names, each above both.
        let haves: Vec<Hash> = (0..crate::iface::MAX_GET as u32)
            .map(|i| {
                let mut h = [8; 32];
                h[..4].copy_from_slice(&i.to_le_bytes());
                put(&[
                    (Want::Object, wide),
                    (Want::Object, layer[0]),
                    (Want::Object, Hash(h)),
                ])
            })
            .collect();
        let new = put(&[(Want::Object, Hash([5; 32]))]);
        let want = put(&[
            (Want::Object, leaves[1]),
            (Want::Object, layer[1]),
            (Want::Object, new),
        ]);
        let mut p = Push::new(Arc::new(Plain), None, want, haves, vec![]);
        let pushed: Vec<Hash> = std::iter::from_fn(|| p.next(&store, None))
            .map(|o| o.0)
            .collect();
        let reads = store.1.load(std::sync::atomic::Ordering::SeqCst);
        assert!(reads <= WORK_READS, "{reads} reads");
        // Whatever it pushed is the want's; the rest the client fetches.
        let wanted = closure(&store, want);
        assert!(pushed.iter().all(|id| wanted.contains(id)));
        assert!(p.next(&store, None).is_none(), "over");
    }

    /// A chain of objects, each padded to `pad` links, the first linking to
    /// the second and so on: ids from the top, and each one's size.
    fn padded(store: &Counting, n: u8, pad: usize) -> Vec<(Hash, u64)> {
        let mut below = Hash([0; 32]);
        let mut out = Vec::new();
        for i in 0..n {
            let mut links = vec![(Want::Object, below)];
            links.extend((0..pad).map(|j| {
                let mut h = [3; 32];
                (h[0], h[1]) = (i, (j % 251) as u8);
                (Want::Object, Hash(h))
            }));
            let bytes = Plain::object(&links);
            below = store.put(&bytes).unwrap();
            out.push((below, bytes.len() as u64));
        }
        out.reverse();
        out
    }

    #[test]
    fn the_byte_budget_is_never_crossed() {
        let store = Counting(MemStore::new(), Default::default());
        let chain = padded(&store, 4, 40);
        let sizes: Vec<u64> = chain.iter().map(|c| c.1).collect();
        // Exactly the first two objects fit: both are read, the third is not.
        let mut p = Push::new(Arc::new(Plain), None, chain[0].0, vec![], vec![]);
        p.max_bytes = sizes[0] + sizes[1];
        let pushed: Vec<Hash> = std::iter::from_fn(|| p.next(&store, None))
            .map(|o| o.0)
            .collect();
        assert_eq!(pushed, [chain[0].0, chain[1].0]);
        assert_eq!(p.read_bytes, p.max_bytes, "up to the limit, not past it");
        assert_eq!(store.1.load(std::sync::atomic::Ordering::SeqCst), 2);
        // An object larger than the whole budget is never read.
        let store = Counting(MemStore::new(), Default::default());
        let big = padded(&store, 1, 4000);
        let mut p = Push::new(Arc::new(Plain), None, big[0].0, vec![], vec![]);
        p.max_bytes = big[0].1 - 1;
        assert!(p.next(&store, None).is_none());
        assert_eq!(
            (
                p.read_bytes,
                store.1.load(std::sync::atomic::Ordering::SeqCst)
            ),
            (0, 0)
        );
    }

    #[test]
    fn finding_an_ungranted_want_reads_within_the_budget() {
        let store = Counting(MemStore::new(), Default::default());
        let put = |links: &[(Want, Hash)]| store.put(&Plain::object(links)).unwrap();
        // Granted: a root above 3,000 objects side by side and a chain of
        // 300, together more than the budget.
        let wide: Vec<_> = (0..3000u32)
            .map(|i| {
                let mut h = [6; 32];
                h[..4].copy_from_slice(&i.to_le_bytes());
                (Want::Object, put(&[(Want::Object, Hash(h))]))
            })
            .collect();
        let mut deep = put(&[(Want::Object, Hash([4; 32]))]);
        let bottom = deep;
        for _ in 0..300 {
            deep = put(&[(Want::Object, deep)]);
        }
        let mut links = wide;
        links.push((Want::Object, deep));
        let root = put(&links);
        // Not granted: nothing granted links to it.
        let want = put(&[(Want::Object, Hash([5; 32]))]);
        let all = Arc::new(|_: Option<&crate::auth::PeerKey>, _: &str| true);
        let mut g = Grants::new(Some(Arc::new(Plain)), all, None, root);
        let gets = || store.1.load(std::sync::atomic::Ordering::SeqCst);
        // The object budget.
        let mut p = Push::new(Arc::new(Plain), None, want, vec![], vec![]);
        assert!(p.next(&store, Some(&mut g)).is_none(), "nothing is pushed");
        assert!(gets() <= WORK_READS, "{} reads", gets());
        assert!(p.next(&store, Some(&mut g)).is_none(), "over");
        // The byte budget.
        let before = gets();
        let mut p = Push::new(Arc::new(Plain), None, want, vec![], vec![]);
        p.max_bytes = 10_000;
        assert!(p.next(&store, Some(&mut g)).is_none());
        assert!(p.read_bytes <= p.max_bytes, "{} bytes", p.read_bytes);
        let least = Plain::object(&[(Want::Object, root)]).len() as u64;
        let n = gets() - before;
        assert!(n > 0 && n <= 10_000 / least, "{n} reads");
        // What the budget left unread is still on the frontier.
        assert!(g.allows(&store, &bottom), "the grants stay whole");
        assert!(!g.allows(&store, &want));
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
