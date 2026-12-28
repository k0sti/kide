//! The `Pulling::review` hook: what a pull may change in a Space.
//!
//! - `create.event` is written once.
//! - Access events, snapshots and device records are only added, and only if
//!   they check out. One that depends on something missing is refused for
//!   now; the path still differs at the next pull.
//! - Content is taken version by version: each must be approved by a
//!   snapshot in force, or follow from approved versions by Kide's own
//!   rules (a merge, a conflict copy, a file giving way to a directory).
//!   So any peer may pass content on. In an anonymous Space, a peer that may
//!   write is enough.

use crate::devices::DeviceRecord;
use crate::format::{AccessEvent, MAX_EVENT_BYTES, MAX_SNAPSHOT_BYTES, change_id};
use crate::iface::Spaces;
use crate::store::{Approvals, KideSpaces, Outcomes, is_settings_path, mimics_settings};
use crate::types::{
    ACCESS_DIR, Actor, CREATE_PATH, DEVICES_DIR, SNAPSHOTS_DIR, SigningMode, SnapshotRecord,
    SpaceId,
};
use kide::auth::PeerKey;
use kide::folder::index::Index;
use kide::folder::plan::{Plan, Target};
use kide::format::manifest::Kind;
use kide::format::path::conflict_path;
use kide::format::record::Record;
use kide::hash::{Hash, h, to_hex};
use kide::iface::{ObjectStore, Outcome, Resolver, Side};
use kide::load;
use kide::resolve::DecisionTable;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

/// Builds a Kide `Pulling::review` hook for pulls into the folder of
/// `space_id`. `peer` is who the pull is from; `peer_in_everyone` as in
/// `Actor::Peer`.
pub fn spaces_review_pull<'a>(
    spaces: &'a KideSpaces,
    space_id: SpaceId,
    store: Arc<dyn ObjectStore>,
    peer: Option<PeerKey>,
    peer_in_everyone: bool,
) -> Box<kide::folder::pull::Review<'a>> {
    Box::new(move |plan, index| {
        let changes: Vec<(String, Option<Target>)> = plan
            .changes(index)
            .into_iter()
            .map(|(p, t)| (p.to_string(), t.copied()))
            .collect();
        let mut signed = Signed::default();
        let mut content = Vec::new();
        let mut room = MAX_PULL_BYTES;
        for (path, target) in changes {
            if mimics_settings(&path) {
                plan.refuse(&path, index);
                // The real files were set aside for these.
                plan.held.retain(|p| !is_settings_path(p));
            } else if !is_settings_path(&path) {
                content.push((path, target));
            } else if !index.0.contains_key(&path)
                && let Some(t) = target.filter(|t| t.kind == Some(Kind::Regular))
                && let Some(bytes) = read(&*store, &path, &t, &mut room)?
            {
                signed.sort(&path, bytes);
            } else {
                plan.refuse(&path, index);
            }
        }
        for path in signed.ingest(spaces, &space_id) {
            plan.refuse(&path, index);
        }
        let writes = peer.is_some_and(|key| {
            let actor = Actor::Peer {
                key,
                in_everyone_scope: peer_in_everyone,
            };
            let anonymous = spaces.evaluated(&space_id);
            anonymous.is_ok_and(|e| e.signing_mode == SigningMode::Anonymous)
                && spaces
                    .access(&actor, &space_id)
                    .is_ok_and(|a| a.can_write())
        });
        if writes {
            return Ok(());
        }
        // Unavailable: nothing is approved for now.
        let approvals = spaces.approvals(&space_id).unwrap_or_default();
        let check = Check {
            store: &*store,
            index,
            approvals: &approvals,
            known: RefCell::default(),
            steps: Cell::new(0),
            limit: Cell::new(0),
        };
        check.content(plan, content)
    })
}

/// The most bytes of new files under `.kide-space/` read in one pull; the
/// rest waits for the next.
const MAX_PULL_BYTES: u64 = 256 << 20;

/// The new file at `path`, unless it is larger than its kind may be: a few
/// objects can claim content of any size. `room`: the bytes left.
fn read(
    store: &dyn ObjectStore,
    path: &str,
    target: &Target,
    room: &mut u64,
) -> kide::Result<Option<Vec<u8>>> {
    let most = match path.starts_with(SNAPSHOTS_DIR) {
        true => MAX_SNAPSHOT_BYTES,
        false => MAX_EVENT_BYTES,
    };
    let root = load::record(store, &target.version)?.root;
    let size = load::node(store, &root)?.bytes();
    if size > most as u64 || size > *room {
        return Ok(None);
    }
    *room -= size;
    load::read_content(store, &root).map(Some)
}

/// A record taken from the list of a person: its id if it is new, and path.
type Added = (PeerKey, Option<Hash>, String);

/// New files under `.kide-space/`, by kind, each with its path.
#[derive(Default)]
struct Signed {
    create: Option<Vec<u8>>,
    devices: Vec<(DeviceRecord, String, Vec<u8>)>,
    access: BTreeMap<Hash, (String, Vec<u8>)>,
    snapshots: BTreeMap<Hash, (String, Vec<u8>)>,
    refused: Vec<String>,
}

impl Signed {
    fn sort(&mut self, path: &str, bytes: Vec<u8>) {
        let id = h(&bytes);
        let at = |dir: &str, ext: &str| path == format!("{dir}/{}.{ext}", id.to_hex());
        if path == CREATE_PATH {
            self.create = Some(bytes);
        } else if at(ACCESS_DIR, "event") {
            self.access.insert(id, (path.into(), bytes));
        } else if at(SNAPSHOTS_DIR, "sig") {
            self.snapshots.insert(id, (path.into(), bytes));
        } else if let Ok(r) = DeviceRecord::decode_verified(&bytes)
            && at(&format!("{DEVICES_DIR}/{}", to_hex(&r.person)), "event")
        {
            self.devices.push((r, path.into(), bytes));
        } else {
            self.refused.push(path.into());
        }
    }

    /// Takes what checks out; returns the paths of the rest.
    fn ingest(mut self, spaces: &KideSpaces, space: &SpaceId) -> Vec<String> {
        if let Some(bytes) = self.create.take()
            && (h(&bytes) != space.0 || spaces.ingest_create(&bytes).is_err())
        {
            self.refused.push(CREATE_PATH.into());
        }
        // Lists of those who signed something first, to check that; then of
        // those who have access after it.
        self.devices.sort_by_key(|(r, ..)| (r.person, r.seq));
        let signers = self.signers();
        let mut added = Vec::new();
        let (first, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.devices)
            .into_iter()
            .partition(|(r, ..)| signers.contains(&r.person));
        self.add_devices(spaces, space, first, Some(&mut added));
        let access = std::mem::take(&mut self.access);
        self.add(access, |b| spaces.ingest_events(space, b, false));
        self.add_devices(spaces, space, later, None);
        let snapshots = std::mem::take(&mut self.snapshots);
        self.add(snapshots, |b| spaces.ingest_snapshots(space, b, false));
        // Of the signers, those with nothing accepted remain strangers.
        let mut strangers: BTreeMap<PeerKey, BTreeSet<Hash>> = BTreeMap::new();
        for (person, id, path) in added {
            if !spaces.concerns(space, &person) {
                strangers.entry(person).or_default().extend(id);
                self.refused.push(path);
            }
        }
        for (person, ids) in &strangers {
            spaces.forget_stranger(person, ids);
        }
        self.refused
    }

    fn signers(&self) -> BTreeSet<PeerKey> {
        let events = self.access.values();
        let events = events.filter_map(|(_, b)| Some(AccessEvent::decode_verified(b).ok()?.signer));
        let snaps = self.snapshots.values();
        let snaps =
            snaps.filter_map(|(_, b)| Some(SnapshotRecord::decode_verified(b).ok()?.author));
        events.chain(snaps).collect()
    }

    fn add_devices(
        &mut self,
        spaces: &KideSpaces,
        space: &SpaceId,
        list: Vec<(DeviceRecord, String, Vec<u8>)>,
        mut signers: Option<&mut Vec<Added>>,
    ) {
        for (r, path, bytes) in list {
            let wanted = signers.is_some() || spaces.concerns(space, &r.person);
            let done = wanted.then(|| spaces.ingest_device_opts(&bytes, false));
            match done {
                Some(Ok((id, new))) => {
                    if let Some(added) = &mut signers {
                        added.push((r.person, new.then_some(id), path));
                    }
                }
                _ => self.refused.push(path),
            }
        }
    }

    fn add(
        &mut self,
        files: BTreeMap<Hash, (String, Vec<u8>)>,
        ingest: impl FnOnce(Vec<Vec<u8>>) -> crate::Result<Outcomes>,
    ) {
        if files.is_empty() {
            return;
        }
        let done = ingest(files.values().map(|(_, b)| b.clone()).collect());
        for (id, (path, _)) in files {
            // An id without an outcome was known before.
            if !matches!(&done, Ok(o) if o.get(&id).is_none_or(|r| r.is_ok())) {
                self.refused.push(path);
            }
        }
    }
}

/// How many versions are looked at to approve one path, and in one pull: a
/// peer could make merges of merges as wide and deep as it likes.
const MAX_STEPS: usize = 256;
const MAX_PULL_STEPS: usize = 1 << 16;

/// What must hold in the plan for a version no one signed. Without this a
/// peer could delete a file, or bring back old content, by itself.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Need {
    /// The file gave way to a directory: that is there.
    Directory,
    /// A conflict copy: at `from`, version `of` lost.
    Lost { from: String, of: Hash },
}

/// `None`: not approved.
type Approved = Option<BTreeSet<Need>>;

struct Check<'a> {
    store: &'a dyn ObjectStore,
    index: &'a Index,
    approvals: &'a Approvals,
    /// Versions looked at before, by path.
    known: RefCell<HashMap<(String, Hash), Approved>>,
    steps: Cell<usize>,
    /// Where `steps` ends for this path.
    limit: Cell<usize>,
}

impl Check<'_> {
    /// Refuses each change of `content` that nothing approves.
    fn content(&self, plan: &mut Plan, content: Vec<(String, Option<Target>)>) -> kide::Result<()> {
        let mut taken: BTreeMap<String, BTreeSet<Need>> = BTreeMap::new();
        for (path, target) in content {
            let ok = match target {
                Some(t) => self.approved_at(&path, &t.version)?,
                None => None,
            };
            match ok {
                Some(needs) => {
                    taken.insert(path, needs);
                }
                None => plan.refuse(&path, self.index),
            }
        }
        // A refusal may leave a file where a directory is needed, or take
        // away what another change needs. What was there before always fits,
        // so refusing what does not ends.
        loop {
            let mut bad: Vec<String> = Vec::new();
            for (path, needs) in &taken {
                let mut ok = fits(plan, path);
                for n in needs {
                    ok = ok && self.holds(plan, path, n)?;
                }
                if !ok {
                    bad.push(path.clone());
                }
            }
            if bad.is_empty() {
                return Ok(());
            }
            for path in bad {
                plan.refuse(&path, self.index);
                taken.remove(&path);
            }
        }
    }

    fn holds(&self, plan: &Plan, path: &str, need: &Need) -> kide::Result<bool> {
        let Need::Lost { from, of } = need else {
            return Ok(live_below(plan, path));
        };
        let Some(t) = plan.target.get(from) else {
            return Ok(false);
        };
        let now = load::record(self.store, &t.version)?;
        if !now.parents.contains(of) || now.value() == load::record(self.store, of)?.value() {
            return Ok(false);
        }
        Ok(now.is_merge() || now.is_tombstone() && live_below(plan, from))
    }

    /// `approved`, with new steps to spend.
    fn approved_at(&self, path: &str, version: &Hash) -> kide::Result<Approved> {
        let limit = self.steps.get() + MAX_STEPS;
        self.limit.set(limit.min(MAX_PULL_STEPS));
        self.approved(path, version)
    }

    /// Whether `version` at `path` is approved, this device's own, or
    /// follows from such versions by Kide's rules, in a few steps.
    fn approved(&self, path: &str, version: &Hash) -> kide::Result<Approved> {
        if self.signed(path, version) || self.own(path, version)? {
            return Ok(Some(BTreeSet::new()));
        }
        let key = (path.to_string(), *version);
        if let Some(known) = self.known.borrow().get(&key) {
            return Ok(known.clone());
        }
        if self.steps.get() >= self.limit.get() {
            return Ok(None);
        }
        self.steps.set(self.steps.get() + 1);
        let r = load::record(self.store, version)?;
        let out = match r.is_merge() {
            true => self.merged(path, version, &r)?,
            false => self.derived(path, &r)?,
        };
        self.known.borrow_mut().insert(key, out.clone());
        Ok(out)
    }

    /// `approved` for a merge.
    fn merged(&self, path: &str, version: &Hash, r: &Record) -> kide::Result<Approved> {
        let mut needs = BTreeSet::new();
        for p in &r.parents {
            let Some(more) = self.approved(path, p)? else {
                return Ok(None);
            };
            needs.extend(more);
        }
        if !r.is_tombstone() {
            needs.remove(&Need::Directory);
        }
        Ok(self.merges(path, version, r)?.then_some(needs))
    }

    fn signed(&self, path: &str, version: &Hash) -> bool {
        self.approvals.changes.contains(&change_id(path, version))
    }

    /// Whether this device has `version` at `path`, or merged it there.
    fn own(&self, path: &str, version: &Hash) -> kide::Result<bool> {
        let Some(e) = self.index.0.get(path) else {
            return Ok(false);
        };
        if e.version == *version {
            return Ok(true);
        }
        let mine = load::record(self.store, &e.version)?;
        Ok(mine.is_merge() && mine.parents.contains(version))
    }

    /// Whether `r` is the conflict copy of an approved version, or the
    /// tombstone of one that gave way to a directory.
    fn derived(&self, path: &str, r: &Record) -> kide::Result<Approved> {
        let ([x], true) = (&r.parents[..], r.change.is_empty()) else {
            return Ok(None);
        };
        let known = |path: &str, need: Need| -> kide::Result<Approved> {
            let plain = !self.signed(path, x) && !self.own(path, x)?;
            if plain && !load::record(self.store, x)?.is_merge() {
                return Ok(None);
            }
            Ok(self.approved(path, x)?.map(|mut needs| {
                needs.insert(need);
                needs
            }))
        };
        if r.is_tombstone() {
            return known(path, Need::Directory);
        }
        let Some(from) = copied_from(path, x) else {
            return Ok(None);
        };
        if load::record(self.store, x)?.value() != r.value() {
            return Ok(None);
        }
        let lost = Need::Lost {
            from: from.clone(),
            of: *x,
        };
        known(&from, lost)
    }

    /// Whether Kide makes `r`, of id `version`, of its parents.
    fn merges(&self, path: &str, version: &Hash, r: &Record) -> kide::Result<bool> {
        let side = |id: Hash, record: Record| Side {
            id,
            record,
            mtime: 0,
        };
        let mut at = side(r.parents[0], load::record(self.store, &r.parents[0])?);
        for p in &r.parents[1..] {
            let next = side(*p, load::record(self.store, p)?);
            let store = self.store;
            let mut history = |ids: &[Hash]| ids.iter().map(|x| load::record(store, x)).collect();
            let mut content = |root: &Hash, max: u64| match load::node(store, root)?.bytes() > max {
                true => Ok(None),
                false => load::read_content(store, root).map(Some),
            };
            let d =
                DecisionTable.decide(path, Some(&at), Some(&next), &mut history, &mut content)?;
            let Outcome::Merge(m) = d.outcome else {
                return Ok(false);
            };
            at = side(m.id()?, m);
        }
        Ok(at.id == *version)
    }
}

/// The path whose conflict copy of `x` is at `path`. `None` also where the
/// name was cut to fit: such a copy is not taken, and stays in history.
fn copied_from(path: &str, x: &Hash) -> Option<String> {
    let tag = format!(".kide-conflict-{}", &x.to_hex()[..12]);
    let at = path.rfind(&tag)?;
    let from = format!("{}{}", &path[..at], &path[at + tag.len()..]);
    (conflict_path(&from, x) == path).then_some(from)
}

fn live_below(plan: &Plan, path: &str) -> bool {
    let prefix = format!("{}/", path.trim_end_matches('/'));
    let below = plan.target.range(prefix.clone()..);
    below
        .take_while(|(p, _)| p.starts_with(&prefix))
        .any(|(p, t)| p != path && t.kind.is_some())
}

/// Whether no file is where `path`, if live, needs a directory.
fn fits(plan: &Plan, path: &str) -> bool {
    let file = |p: &str| {
        let kind = plan.target.get(p).and_then(|t| t.kind);
        kind.is_some_and(|k| k != Kind::Directory)
    };
    let live = plan.target.get(path).is_some_and(|t| t.kind.is_some());
    let above = path.match_indices('/').any(|(i, _)| file(&path[..i]));
    !live || !(above || file(path) && live_below(plan, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kide::format::content::write_content;
    use kide::store::MemStore;

    #[derive(Default)]
    struct World {
        store: MemStore,
        index: Index,
        approvals: Approvals,
    }

    impl World {
        fn put(&self, r: &Record) -> Hash {
            self.store.put(&r.encode().unwrap()).unwrap()
        }

        fn version(&self, text: &str, parents: &[Hash]) -> Hash {
            let mut keep = |id: &Hash, b: &[u8]| self.store.put_known(id, b);
            let root = write_content(text.as_bytes(), &mut keep).unwrap().id;
            let mut parents = parents.to_vec();
            parents.sort();
            self.put(&Record {
                parents,
                root,
                state: vec![0],
                change: Vec::new(),
            })
        }

        /// A version at `path` that a snapshot approves.
        fn signed(&mut self, path: &str, text: &str, parents: &[Hash]) -> Hash {
            let v = self.version(text, parents);
            self.approvals.changes.insert(change_id(path, &v));
            v
        }

        fn ok(&self, path: &str, v: &Hash) -> bool {
            self.needs(path, v).is_some()
        }

        fn needs(&self, path: &str, v: &Hash) -> Approved {
            let check = Check {
                store: &self.store,
                index: &self.index,
                approvals: &self.approvals,
                known: RefCell::default(),
                steps: Cell::new(0),
                limit: Cell::new(0),
            };
            check.approved_at(path, v).unwrap()
        }

        /// What Kide makes of `versions` at `path`, in this order.
        fn merge(&self, path: &str, versions: &[Hash]) -> Hash {
            let record = |x: &Hash| load::record(&self.store, x);
            let side = |id: Hash| Side {
                id,
                record: record(&id).unwrap(),
                mtime: 0,
            };
            let mut history = |ids: &[Hash]| ids.iter().map(record).collect();
            let mut content = |root: &Hash, _: u64| load::read_content(&self.store, root).map(Some);
            versions
                .iter()
                .copied()
                .reduce(|a, b| {
                    let (a, b) = (side(a), side(b));
                    let table = DecisionTable;
                    let d = table.decide(path, Some(&a), Some(&b), &mut history, &mut content);
                    let Outcome::Merge(m) = d.unwrap().outcome else {
                        panic!("no merge")
                    };
                    self.put(&m)
                })
                .unwrap()
        }
    }

    #[test]
    fn only_kides_own_merge_of_approved_versions() {
        for path in ["a.md", "a.bin"] {
            let mut w = World::default();
            let base = w.signed(path, "1\n\n2\n\n3\n\n4\n\n5\n", &[]);
            let x = w.signed(path, "X\n\n2\n\n3\n\n4\n\n5\n", &[base]);
            let y = w.signed(path, "1\n\n2\n\nY\n\n4\n\n5\n", &[base]);
            let z = w.signed(path, "1\n\n2\n\n3\n\n4\n\nZ\n", &[base]);
            for of in [&[x, y][..], &[x, y, z], &[z, y, x]] {
                assert!(w.ok(path, &w.merge(path, of)), "{path} {}", of.len());
            }
            assert!(!w.ok(path, &w.version("forged\n", &[x, y])));
            let old = w.version("X\n\n2\n\n3\n\n4\n\n5\n", &[base, x]);
            assert!(!w.ok(path, &old), "a parent that the other replaced");
        }
    }

    #[test]
    fn nothing_that_builds_on_an_unapproved_version() {
        let mut w = World::default();
        let base = w.signed("a.bin", "base", &[]);
        let x = w.signed("a.bin", "x", &[base]);
        let bad = w.version("bad", &[base]);
        assert!(w.ok("a.bin", &x) && !w.ok("a.bin", &bad));
        assert!(!w.ok("b.bin", &x), "approved elsewhere only");
        assert!(!w.ok("a.bin", &w.merge("a.bin", &[x, bad])));
        let gone = w.put(&Record::tombstone(vec![bad]));
        assert!(!w.ok("a.bin", &gone));
    }

    #[test]
    fn conflict_copies_of_approved_versions_at_their_place() {
        let mut w = World::default();
        let x = w.signed("dir/a.bin", "x", &[]);
        let copy = w.version("x", &[x]);
        let place = conflict_path("dir/a.bin", &x);
        assert!(w.ok(&place, &copy));
        assert!(!w.ok("dir/b.bin", &copy));
        assert!(!w.ok(&place, &w.version("other", &[x])));
        let bad = w.version("bad", &[]);
        let copy = w.version("bad", &[bad]);
        assert!(!w.ok(&conflict_path("dir/a.bin", &bad), &copy));
    }

    #[test]
    fn a_long_chain_ends() {
        let mut w = World::default();
        let mut v = w.signed("a.bin", "x", &[]);
        for _ in 0..2000 {
            let gone = w.put(&Record::tombstone(vec![v]));
            let other = w.signed("a.bin", "y", &[]);
            v = w.version("y", &[gone, other]);
        }
        assert!(!w.ok("a.bin", &v));
    }

    /// Looking at every way down such a lattice took minutes.
    #[test]
    fn wide_merges_of_merges_end() {
        let mut w = World::default();
        let (mut tip, mut row) = (Vec::new(), Vec::new());
        for i in 0..6 {
            let x = w.signed("a.bin", &format!("{i}"), &tip);
            tip = vec![x];
            row.push(w.put(&Record::tombstone(vec![x])));
        }
        for _ in 0..40 {
            let without = |skip: usize| {
                let mut parents = row.clone();
                parents.remove(skip);
                parents.sort();
                let merge = w.put(&Record::tombstone(parents));
                w.put(&Record::tombstone(vec![merge]))
            };
            row = (0..row.len()).map(without).collect();
        }
        row.sort();
        let top = w.put(&Record::tombstone(row));
        let start = std::time::Instant::now();
        w.ok("a.bin", &top);
        assert!(start.elapsed().as_secs() < 1);
    }

    #[test]
    fn a_tombstone_no_one_signed_needs_a_directory_through_merges() {
        let mut w = World::default();
        let x = w.signed("a.bin", "x", &[]);
        let y = w.signed("a.bin", "y", &[]);
        let gone = |v: Hash| Record::tombstone(vec![v]);
        let (gx, gy) = (w.put(&gone(x)), w.put(&gone(y)));
        assert_eq!(
            w.needs("a.bin", &gx),
            Some(BTreeSet::from([Need::Directory]))
        );
        let mut parents = vec![gx, gy];
        parents.sort();
        let both = w.put(&Record::tombstone(parents.clone()));
        assert!(w.needs("a.bin", &both).unwrap().contains(&Need::Directory));
        // Also if someone signed the end of one side.
        w.approvals.changes.insert(change_id("a.bin", &gx));
        assert!(w.needs("a.bin", &both).unwrap().contains(&Need::Directory));
        w.approvals.changes.insert(change_id("a.bin", &gy));
        assert_eq!(w.needs("a.bin", &both), Some(BTreeSet::new()));
    }
}
