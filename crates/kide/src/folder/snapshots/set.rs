//! The snapshots a folder has, by id, and what follows from their parents.

use crate::auth::PeerKey;
use crate::error::{Error, Result, invalid};
use crate::folder::Folder;
use crate::format::MAX;
use crate::format::path::snapshot_id;
use crate::format::snapshot::Snapshot;
use crate::hash::Hash;
use crate::iface::ObjectStore;
use crate::load::{self, read_content, read_manifest};
use crate::log;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};

/// The fewest digits an id may be shortened to.
const MIN_PREFIX: usize = 12;

pub struct Snapshots {
    pub all: BTreeMap<Hash, Snapshot>,
    /// Whose snapshots each label may name (§5.8, `trust`).
    trust: Vec<(String, PeerKey)>,
}

impl Snapshots {
    /// The snapshots in the manifest `HEAD` names. One whose bytes are no
    /// valid snapshot, or another than its path says, is left out.
    pub fn of(folder: &Folder) -> Result<Snapshots> {
        let store = &*folder.store;
        let mut all = BTreeMap::new();
        for e in read_manifest(store, &folder.head)? {
            let Some(id) = snapshot_id(&e.path) else {
                continue;
            };
            let r = load::record(store, &e.version)?;
            if r.is_tombstone() {
                continue;
            }
            match read(store, &id, &r.root) {
                Ok(s) => drop(all.insert(id, s)),
                Err(Error::Invalid(why)) => log!("snapshot {id} left out: {why}"),
                Err(e) => return Err(e),
            }
        }
        let trust = folder.config.trust.iter();
        Ok(Snapshots {
            all,
            trust: trust.map(|(l, k)| (l.clone(), k.0)).collect(),
        })
    }

    /// What `r` names: `@<label>`, an id, or its first digits, at least
    /// 12. A label names its newest snapshot, the one no other follows;
    /// several are an error. Only snapshots signed by a key in `by` count,
    /// if any is given, and for a label only those of the keys it trusts.
    pub fn find(&self, r: &str, by: &[PeerKey]) -> Result<Hash> {
        let hits = self.matching(r, by)?;
        match hits[..] {
            [id] => Ok(id),
            [] => invalid(format!("no snapshot {r}")),
            _ => {
                let ids: Vec<String> = hits.iter().map(Hash::to_hex).collect();
                invalid(format!("{r} is ambiguous: {}", ids.join(", ")))
            }
        }
    }

    /// Everything `r` may name, as `find` reads it.
    pub fn matching(&self, r: &str, by: &[PeerKey]) -> Result<Vec<Hash>> {
        Ok(match r.strip_prefix('@') {
            Some(label) => self.labelled(label, by),
            None if r.len() < MIN_PREFIX => {
                return invalid(format!("{r:?}: an id needs at least {MIN_PREFIX} digits"));
            }
            None => {
                let hit =
                    |(id, s): &(&Hash, &Snapshot)| id.to_hex().starts_with(r) && signed_by(s, by);
                self.all.iter().filter(hit).map(|(id, _)| *id).collect()
            }
        })
    }

    /// The newest snapshots labelled `label`: none of them follows another.
    pub fn labelled(&self, label: &str, by: &[PeerKey]) -> Vec<Hash> {
        let trusted: Vec<PeerKey> = self
            .trust
            .iter()
            .filter(|(l, _)| l == label)
            .map(|(_, k)| *k)
            .collect();
        let hit = |s: &Snapshot| {
            s.name.as_deref() == Some(label) && signed_by(s, by) && signed_by(s, &trusted)
        };
        let all: BTreeSet<Hash> = self
            .all
            .iter()
            .filter(|(_, s)| hit(s))
            .map(|(id, _)| *id)
            .collect();
        let older = self.reach(all.iter().flat_map(|id| self.parents(id)).copied());
        all.difference(&older).copied().collect()
    }

    fn parents(&self, id: &Hash) -> &[Hash] {
        self.all.get(id).map_or(&[], |s| &s.parents)
    }

    /// `from` and everything they follow, as far as the folder has it.
    pub fn reach(&self, from: impl IntoIterator<Item = Hash>) -> BTreeSet<Hash> {
        let mut todo: Vec<Hash> = from.into_iter().collect();
        let mut seen = BTreeSet::new();
        while let Some(id) = todo.pop() {
            if self.all.contains_key(&id) && seen.insert(id) {
                todo.extend(self.parents(&id));
            }
        }
        seen
    }

    /// The nearest snapshots both `a` and `b` follow or are: none of them
    /// follows another.
    pub fn bases(&self, a: &BTreeSet<Hash>, b: &BTreeSet<Hash>) -> BTreeSet<Hash> {
        let (a, b) = (self.reach(a.iter().copied()), self.reach(b.iter().copied()));
        let common: BTreeSet<Hash> = a.intersection(&b).copied().collect();
        // Whatever a common one follows is common, so parents are enough.
        let older: BTreeSet<Hash> = common
            .iter()
            .flat_map(|id| self.parents(id))
            .copied()
            .collect();
        common.difference(&older).copied().collect()
    }

    /// `ids` in order: each before what it follows, else the newer first.
    pub fn ordered(&self, ids: &BTreeSet<Hash>) -> Vec<Hash> {
        let within = |id: &Hash| {
            let parents = self.parents(id).iter();
            parents.filter(|p| ids.contains(p)).copied()
        };
        let mut waits: HashMap<Hash, usize> = HashMap::new();
        for p in ids.iter().flat_map(within) {
            *waits.entry(p).or_default() += 1;
        }
        let keyed = |id: Hash| (self.all.get(&id).map_or(0, |s| s.time), id);
        let free = ids.iter().filter(|id| !waits.contains_key(id));
        let mut ready: BinaryHeap<_> = free.map(|id| keyed(*id)).collect();
        let mut out = Vec::new();
        while let Some((_, id)) = ready.pop() {
            out.push(id);
            for p in within(&id) {
                if let Some(n) = waits.get_mut(&p) {
                    *n -= 1;
                    if *n == 0 {
                        ready.push(keyed(p));
                    }
                }
            }
        }
        out
    }
}

/// Whether one of `keys` signed `s`; without any, everything counts.
fn signed_by(s: &Snapshot, keys: &[PeerKey]) -> bool {
    keys.is_empty() || s.signed.as_ref().is_some_and(|x| keys.contains(&x.key))
}

/// The snapshot whose bytes are the content `root`; its length is checked
/// before it is read, as a few nodes can claim any.
pub(super) fn read_snapshot(store: &dyn ObjectStore, root: &Hash) -> Result<Snapshot> {
    match load::node(store, root)?.bytes() > MAX as u64 {
        true => invalid(format!("a snapshot of over {MAX} bytes")),
        false => Snapshot::decode(&read_content(store, root)?),
    }
}

fn read(store: &dyn ObjectStore, id: &Hash, root: &Hash) -> Result<Snapshot> {
    let s = read_snapshot(store, root)?;
    match s.id()? == *id {
        true => Ok(s),
        false => invalid("its bytes are another snapshot's"),
    }
}
