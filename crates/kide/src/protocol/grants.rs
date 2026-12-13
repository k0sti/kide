//! Read rights by session grants (§4.2): a session may be served only ids
//! it reached through readable paths from the root it was sent. Grants grow
//! as objects are served; a request for an id not yet granted widens them
//! layer by layer from what was granted but not read, until the id is
//! found or nothing readable is left.

use super::ReadRule;
use crate::auth::PeerKey;
use crate::hash::Hash;
use crate::iface::ObjectStore;
use crate::iface::Profile;
use crate::log;
use crate::walk::{Kind, children, join};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

/// Whether `store` holds `id`, by its index: an id it lacks needs no walk.
pub(super) fn held(store: &dyn ObjectStore, id: &Hash) -> bool {
    store.has(id).unwrap_or_else(|e| {
        log!("read rights for {id}: {e}");
        false
    })
}

/// One way an object was granted: its kind and its path.
type Grant = (Kind, String);

/// A read's budget ran out.
pub(super) struct Spent;

/// Reads an object for `allows_within`.
pub(super) type Reader<'a> = dyn FnMut(&Hash) -> Result<Option<Vec<u8>>, Spent> + 'a;

pub(super) struct Grants {
    profile: Option<Arc<dyn Profile>>,
    may: Arc<ReadRule>,
    peer: Option<PeerKey>,
    /// Every grant, and whether its children are granted yet.
    granted: HashMap<Hash, Vec<(Grant, bool)>>,
    /// Grants whose children are not granted yet, oldest first.
    frontier: VecDeque<(Hash, Grant)>,
}

impl Grants {
    /// Grants for a session sent `root`, following the links of `profile`;
    /// without one, only the root is granted.
    pub(super) fn new(
        profile: Option<Arc<dyn Profile>>,
        may: Arc<ReadRule>,
        peer: Option<PeerKey>,
        root: Hash,
    ) -> Grants {
        let kind = profile.as_ref().map_or(Kind::Object, |p| p.root().into());
        let mut g = Grants {
            profile,
            may,
            peer,
            granted: HashMap::new(),
            frontier: VecDeque::new(),
        };
        g.grant(root, (kind, String::new()));
        g
    }

    /// Whether `id` may be served: granted, or found below what was granted.
    /// An id the store does not hold is not, without a walk. The walk is
    /// unbudgeted, for Get and GetChildren: each grant is widened at most
    /// once, so a session reads at most the closure it may read. A new
    /// session starts again; bounding that across sessions belongs to the
    /// host's connection and rate policy (§4.3).
    pub(super) fn allows(&mut self, store: &dyn ObjectStore, id: &Hash) -> bool {
        if !self.has(id) && !held(store, id) {
            return false;
        }
        self.allows_within(id, &mut |at| match store.get(at) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) => {
                log!("read rights below {at}: {e}");
                Ok(None)
            }
        })
    }

    /// `allows`, reading through `read`: `Ok(None)` for an object that
    /// cannot be read, `Err(Spent)` once the caller's budget is spent. Then
    /// `id` is not allowed, and the grant whose object was not read stays
    /// on the frontier, to be widened later.
    pub(super) fn allows_within(&mut self, id: &Hash, read: &mut Reader) -> bool {
        while !self.granted.contains_key(id) {
            let Some((at, grant)) = self.frontier.pop_front() else {
                return false;
            };
            let gs = self.granted.get(&at).into_iter().flatten();
            if gs.into_iter().any(|g| g.0 == grant && g.1) {
                continue; // widened when it was served
            }
            if grant.0.is_leaf() {
                // A content chunk links to nothing: not worth reading.
                self.mark(&at, &grant);
                continue;
            }
            match read(&at) {
                Ok(Some(bytes)) => self.widen(&at, &grant, &bytes),
                Ok(None) => {}
                Err(Spent) => {
                    self.frontier.push_front((at, grant));
                    return false;
                }
            }
        }
        true
    }

    /// Whether `id` is granted already.
    pub(super) fn has(&self, id: &Hash) -> bool {
        self.granted.contains_key(id)
    }

    /// Marks the children of `id` under `grant` as granted; false if they
    /// were already, or `id` has no such grant.
    fn mark(&mut self, id: &Hash, grant: &Grant) -> bool {
        let g = self.granted.get_mut(id);
        match g.and_then(|gs| gs.iter_mut().find(|g| g.0 == *grant)) {
            Some(g) if !g.1 => {
                g.1 = true;
                true
            }
            _ => false,
        }
    }

    /// Grants the readable children of `id`, served as `bytes`.
    pub(super) fn served(&mut self, id: &Hash, bytes: &[u8]) {
        let grants = self.granted.get(id).into_iter().flatten();
        let open: Vec<Grant> = grants.filter(|g| !g.1).map(|g| g.0.clone()).collect();
        for grant in open {
            self.widen(id, &grant, bytes);
        }
    }

    fn grant(&mut self, id: Hash, grant: Grant) {
        let grants = self.granted.entry(id).or_default();
        if grants.iter().all(|g| g.0 != grant) {
            grants.push((grant.clone(), false));
            self.frontier.push_back((id, grant));
        }
    }

    /// Grants the children of `id` under `grant` whose path is readable; a
    /// labelled link asks the rule, an unlabelled one keeps its parent's path.
    fn widen(&mut self, id: &Hash, grant: &Grant, bytes: &[u8]) {
        if !self.mark(id, grant) {
            return;
        }
        let (kind, path) = grant;
        let Some(profile) = &self.profile else {
            return;
        };
        let below = match children(&**profile, id, *kind, bytes) {
            Ok(c) => c,
            Err(e) => return log!("read rights below {id}: {e}"),
        };
        for c in below {
            let (path, ask) = match &c.label {
                Some(label) => (join(path, label), true),
                None => (path.clone(), false),
            };
            if ask && !(self.may)(self.peer.as_ref(), &path) {
                continue;
            }
            self.grant(c.id, (c.kind, path));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::Rng;
    use crate::error::Result;
    use crate::format::content::write_content;
    use crate::format::record::Record;
    use crate::store::MemStore;
    use crate::walk::Versions;
    use std::sync::Mutex;

    /// A store that remembers which ids were read.
    struct Counting(
        std::sync::Arc<dyn ObjectStore>,
        std::sync::Arc<Mutex<Vec<Hash>>>,
    );

    impl Default for Counting {
        fn default() -> Self {
            Self(std::sync::Arc::new(MemStore::new()), Default::default())
        }
    }

    impl ObjectStore for Counting {
        fn read_view_within(
            &self,
            max: u64,
        ) -> Result<Option<(std::sync::Arc<dyn ObjectStore>, u64)>> {
            let view = self.0.read_view_within(max)?;
            Ok(view.map(|(v, n)| {
                let v: std::sync::Arc<dyn ObjectStore> =
                    std::sync::Arc::new(Self(v, self.1.clone()));
                (v, n)
            }))
        }
        fn has(&self, id: &Hash) -> Result<bool> {
            self.0.has(id)
        }
        fn size(&self, id: &Hash) -> Result<u64> {
            self.0.size(id)
        }
        fn get(&self, id: &Hash) -> Result<Vec<u8>> {
            self.1.lock().unwrap().push(*id);
            self.0.get(id)
        }
        fn put(&self, bytes: &[u8]) -> Result<Hash> {
            self.0.put(bytes)
        }
        fn put_known(&self, id: &Hash, bytes: &[u8]) -> Result<()> {
            self.0.put_known(id, bytes)
        }
        fn remove(&self, id: &Hash) -> Result<()> {
            self.0.remove(id)
        }
        fn ids(&self) -> Result<Vec<Hash>> {
            self.0.ids()
        }
        fn clear(&self) -> Result<()> {
            self.0.clear()
        }
    }

    #[test]
    fn widening_never_reads_content_chunks() {
        let store = Counting::default();
        let data = Rng::new(3).bytes(64 << 10);
        let mut written = Vec::new();
        let root = write_content(&data, &mut |id, b| {
            written.push(*id);
            store.put_known(id, b)
        })
        .unwrap();
        let is_node = |id: &Hash| crate::load::node(&*store.0, id).is_ok();
        let chunks: Vec<Hash> = written.into_iter().filter(|id| !is_node(id)).collect();
        let record = Record {
            change: Vec::new(),
            parents: vec![],
            root: root.id,
            state: vec![],
        };
        let top = store.put(&record.encode().unwrap()).unwrap();
        let unlinked = store.put(b"stored, linked from nowhere").unwrap();
        store.1.lock().unwrap().clear();
        let all = Arc::new(|_: Option<&PeerKey>, _: &str| true);
        let mut g = Grants::new(Some(Arc::new(Versions)), all, None, top);
        assert!(!g.allows(&store, &unlinked), "an id below nothing granted");
        let read = store.1.lock().unwrap().clone();
        assert!(read.contains(&root.id), "the content's node is read");
        assert!(chunks.len() > 1, "the content has chunks");
        assert!(
            chunks.iter().all(|c| !read.contains(c)),
            "no chunk is read: {} of {}",
            chunks.iter().filter(|c| read.contains(c)).count(),
            chunks.len()
        );
    }
}
