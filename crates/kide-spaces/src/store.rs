//! Native `KideSpaces` implementation backed by signed `.kide-space/` files
//! (in-memory everywhere, including `wasm32`, and optionally mirrored to a Kide
//! folder directory on Unix/Windows).

use crate::crypto::Signer;
use crate::dag::{
    Cache, Eval, EvaluatedSpace, MAX_EVENTS, MAX_VOID, MAX_VOID_BYTES, Raw, Trust, World,
    matches_name,
};
use crate::devices::{DeviceOp, DeviceRecord, DeviceScope, Devices};
use crate::error::{Error, Result, denied, invalid};
use crate::format::{AccessEvent, CreateEvent, change_id};
use crate::iface::Spaces;
use crate::sync::evaluate_sync;
use crate::types::{
    Access, AccessView, Actor, CreateSpace, DeviceSyncNarrowing, EffectiveSync, Heads, IdentityId,
    Level, Role, RuleOp, SETTINGS_DIR, SnapshotRecord, SpaceId, SpaceInfo, Subject,
};
use kide::auth::PeerKey;
use kide::format::manifest::PathEntry;
use kide::hash::{Hash, h};
use kide::names::platform_key;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

#[cfg(any(unix, windows))]
mod disk;

/// Whether some file system takes `path` for one under `.kide-space/` that it
/// is not: nothing may be written there.
pub(crate) fn mimics_settings(path: &str) -> bool {
    let first = path.split('/').next().unwrap_or_default();
    first != SETTINGS_DIR && platform_key(first) == platform_key(SETTINGS_DIR)
}

pub fn is_settings_path(path: &str) -> bool {
    path.strip_prefix(SETTINGS_DIR)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The most held snapshots kept of one author, and their bytes: a removed
/// editor may not fill a Space. Past `MAX_HELD_ALL` bytes in all, only
/// authors with little of it may add more.
const MAX_HELD: usize = 256;
const MAX_HELD_BYTES: usize = 4 << 20;
const MAX_HELD_ALL: usize = 64 << 20;
const LITTLE: usize = 64 << 10;

struct StoredSpace {
    create: CreateEvent,
    create_bytes: Vec<u8>,
    events: BTreeMap<Hash, AccessEvent>,
    event_bytes: BTreeMap<Hash, Vec<u8>>,
    /// Snapshots whose authors could write when they signed them.
    snapshots: BTreeMap<Hash, SnapshotRecord>,
    snapshot_bytes: BTreeMap<Hash, Vec<u8>>,
    /// Snapshots on disk that could not be checked yet.
    waiting: BTreeMap<Hash, Vec<u8>>,
    trust: Trust,
    #[cfg(any(unix, windows))]
    dir: Option<std::path::PathBuf>,
}

impl StoredSpace {
    fn new(create: CreateEvent, create_bytes: Vec<u8>) -> StoredSpace {
        StoredSpace {
            create,
            create_bytes,
            events: BTreeMap::new(),
            event_bytes: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            snapshot_bytes: BTreeMap::new(),
            waiting: BTreeMap::new(),
            trust: Trust::default(),
            #[cfg(any(unix, windows))]
            dir: None,
        }
    }

    /// Whether an event or a snapshot here was signed by `who`, given the
    /// person and their device.
    fn signed_by(&self, who: &dyn Fn(&PeerKey, Option<&PeerKey>) -> bool) -> bool {
        let events = self.events.values().map(|e| (&e.signer, &e.device));
        let snaps = self.snapshots.values().map(|s| (&s.author, &s.device));
        events.chain(snaps).any(|(p, d)| who(p, d.as_ref()))
    }
}

#[derive(Default)]
struct Registry {
    spaces: BTreeMap<SpaceId, StoredSpace>,
    devices: Devices,
    /// Missing events that present admins cite in other Spaces: kept once
    /// they come, even if void.
    wanted: BTreeSet<Hash>,
}

impl Registry {
    fn get(&self, id: &SpaceId) -> Result<&StoredSpace> {
        let found = self.spaces.get(id);
        found.ok_or_else(|| Error::NotFound(id.to_hex()))
    }

    fn get_mut(&mut self, id: &SpaceId) -> Result<&mut StoredSpace> {
        let found = self.spaces.get_mut(id);
        found.ok_or_else(|| Error::NotFound(id.to_hex()))
    }
}

impl World for Registry {
    fn raw(&self, id: &SpaceId) -> Option<Raw<'_>> {
        self.spaces.get(id).map(|s| Raw {
            create: &s.create,
            events: &s.events,
            trust: &s.trust,
        })
    }

    fn devices(&self) -> &Devices {
        &self.devices
    }
}

/// What a Space's snapshots add up to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Approvals {
    /// `change_id`s that a snapshot in force approves.
    pub changes: BTreeSet<Hash>,
    /// `change_id`s that only held snapshots approve.
    pub held_changes: BTreeSet<Hash>,
    /// Snapshots that wait for an admin (`RuleOp::SnapshotApprove`): their
    /// author lost write access, and nothing shows they are older than that.
    pub held: BTreeSet<Hash>,
    /// The latest snapshots in force.
    pub heads: Vec<Hash>,
}

/// Native `kide-spaces` engine implementing `Spaces`.
#[derive(Default)]
pub struct KideSpaces {
    reg: RwLock<Registry>,
    /// Current policies and approvals; dropped on every change, while `reg`
    /// is locked for writing.
    policies: Cache,
    approvals: Mutex<HashMap<SpaceId, Arc<Approvals>>>,
}

/// The outcome of each record of a batch.
pub type Outcomes = BTreeMap<Hash, Result<()>>;

impl KideSpaces {
    pub fn new() -> Self {
        Self::default()
    }

    fn read_reg(&self) -> RwLockReadGuard<'_, Registry> {
        self.reg.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Locks for a change, which outdates what was cached.
    fn write_reg(&self) -> RwLockWriteGuard<'_, Registry> {
        let reg = self.reg.write().unwrap_or_else(|e| e.into_inner());
        self.outdate();
        reg
    }

    fn outdate(&self) {
        self.policies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.lock_approvals().clear();
    }

    fn lock_approvals(&self) -> MutexGuard<'_, HashMap<SpaceId, Arc<Approvals>>> {
        self.approvals.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn eval<'a>(&'a self, reg: &'a Registry) -> Eval<'a> {
        Eval::new(reg, &self.policies)
    }

    /// Verifies that a server-vouched URL binding (`claimed_owner` + `claimed_space`)
    /// cryptographically matches `create_bytes`. Prevents server URL hijack.
    pub fn verify_server_binding(
        claimed_owner: &IdentityId,
        claimed_space: &SpaceId,
        create_bytes: &[u8],
    ) -> Result<CreateEvent> {
        let ev = CreateEvent::decode_verified(create_bytes)?;
        let actual_id = SpaceId(h(create_bytes));
        if actual_id != *claimed_space {
            return denied("server URL SpaceId does not match create.event hash");
        }
        let actual_owner = if ev.is_group {
            IdentityId::Group(actual_id.0)
        } else {
            ev.owner
                .ok_or_else(|| Error::Corrupt("missing owner on space create.event".into()))?
        };
        if actual_owner != *claimed_owner {
            return denied("server URL owner does not match create.event owner");
        }
        Ok(ev)
    }

    /// The Space's present policy. `Unavailable` while something that
    /// decides it is not here.
    pub fn evaluated(&self, id: &SpaceId) -> Result<Arc<EvaluatedSpace>> {
        let reg = self.read_reg();
        reg.get(id)?;
        self.eval(&reg).now(*id)
    }

    /// What the Space's snapshots approve now.
    pub fn approvals(&self, id: &SpaceId) -> Result<Arc<Approvals>> {
        self.approvals_in(&self.read_reg(), id)
    }

    fn approvals_in(&self, reg: &Registry, id: &SpaceId) -> Result<Arc<Approvals>> {
        if let Some(a) = self.lock_approvals().get(id) {
            return Ok(a.clone());
        }
        let all = &reg.get(id)?.snapshots;
        let held = self.eval(reg).held(*id, all)?;
        let of = |held_ones: bool| {
            let held = &held;
            let some = all
                .iter()
                .filter(move |(x, _)| held.contains(x) == held_ones);
            some.flat_map(|(_, s)| s.changes.iter().copied())
        };
        let changes: BTreeSet<Hash> = of(false).collect();
        let held_changes = of(true).filter(|c| !changes.contains(c)).collect();
        let in_force = || all.iter().filter(|(x, _)| !held.contains(x));
        let cited: BTreeSet<&Hash> = in_force().flat_map(|(_, s)| &s.parents).collect();
        let heads = in_force().map(|(x, _)| *x);
        let out = Arc::new(Approvals {
            heads: heads.filter(|x| !cited.contains(x)).collect(),
            changes,
            held_changes,
            held,
        });
        self.lock_approvals().insert(*id, out.clone());
        Ok(out)
    }

    /// Exports the raw signed `create.event` bytes for replication/bootstrapping.
    pub fn export_create(&self, id: &SpaceId) -> Result<Vec<u8>> {
        Ok(self.read_reg().get(id)?.create_bytes.clone())
    }

    /// Exports all signed access event bytes for `id`.
    pub fn export_access_events(&self, id: &SpaceId) -> Result<BTreeMap<Hash, Vec<u8>>> {
        Ok(self.read_reg().get(id)?.event_bytes.clone())
    }

    /// Exports `person`'s device list.
    pub fn export_devices(&self, person: &PeerKey) -> BTreeMap<Hash, Vec<u8>> {
        self.read_reg().devices.export(person)
    }

    /// Returns all known verified snapshots for `id`, held ones included.
    pub fn snapshots(&self, id: &SpaceId) -> Result<BTreeMap<Hash, SnapshotRecord>> {
        Ok(self.read_reg().get(id)?.snapshots.clone())
    }

    /// Takes the access log of `id` up to `heads` on trust, and that
    /// `writers` may write: for someone invited to a Space whose parent they
    /// cannot read, as the invitation names them. Not stored; call it after
    /// each load.
    pub fn trust_access(&self, id: &SpaceId, heads: &[Hash], writers: &[PeerKey]) -> Result<()> {
        let mut reg = self.write_reg();
        let trust = &mut reg.get_mut(id)?.trust;
        trust.heads.extend(heads);
        trust.writers.extend(writers);
        Ok(())
    }

    /// Ingests a signed `create.event` received from another peer.
    pub fn ingest_create(&self, bytes: &[u8]) -> Result<SpaceId> {
        let ev = CreateEvent::decode_verified(bytes)?;
        self.add_create(&mut self.write_reg(), ev, bytes)
    }

    fn add_create(&self, reg: &mut Registry, ev: CreateEvent, bytes: &[u8]) -> Result<SpaceId> {
        let id = SpaceId(h(bytes));
        if reg.spaces.contains_key(&id) {
            return Ok(id);
        }
        match self.eval(reg).check_creator(&ev) {
            // Checked again once the owning group is here.
            Ok(()) | Err(Error::Unavailable(_)) => {}
            Err(e) => return Err(e),
        }
        reg.spaces.insert(id, StoredSpace::new(ev, bytes.to_vec()));
        self.outdate(); // the check may have cached policies without it
        Ok(id)
    }

    /// Ingests a signed access event received from another peer, checking its
    /// signature and that its signer was an admin. An event signed after its
    /// signer was removed is kept, without effect.
    pub fn ingest_access_event(&self, bytes: &[u8]) -> Result<Hash> {
        let space = AccessEvent::decode_verified(bytes)?.space;
        let id = h(bytes);
        let mut done = self.ingest_events(&space, vec![bytes.to_vec()], true)?;
        done.remove(&id).unwrap_or(Ok(())).map(|()| id)
    }

    /// Ingests events of `space` together, in any order. `persist`: also
    /// into the attached folder; a pull writes them there itself.
    pub(crate) fn ingest_events(
        &self,
        space: &SpaceId,
        batch: Vec<Vec<u8>>,
        persist: bool,
    ) -> Result<Outcomes> {
        let mut reg = self.write_reg();
        let s = reg.get_mut(space)?;
        let mut out = Outcomes::new();
        for bytes in batch {
            let id = h(&bytes);
            if s.events.contains_key(&id) {
                continue;
            }
            let r = AccessEvent::decode_verified(&bytes).and_then(|ev| {
                if ev.space != *space {
                    return invalid("an event of another Space");
                }
                if s.events.len() >= MAX_EVENTS + MAX_VOID {
                    return invalid("the Space has too many access events");
                }
                s.events.insert(id, ev);
                s.event_bytes.insert(id, bytes);
                Ok(())
            });
            out.insert(id, r);
        }
        self.settle_events(&mut reg, space, &mut out)?;
        if persist {
            self.persist(&mut reg, space)?;
        }
        Ok(out)
    }

    /// Drops the just inserted events that were not allowed, and says why.
    fn settle_events(&self, reg: &mut Registry, space: &SpaceId, out: &mut Outcomes) -> Result<()> {
        {
            let eval = self.eval(reg);
            for (id, r) in out.iter_mut().filter(|(_, r)| r.is_ok()) {
                *r = eval.allowed(*space, id);
            }
        }
        self.want(reg, space, out);
        let s = reg.get_mut(space)?;
        for id in out.iter().filter(|(_, r)| r.is_err()).map(|(id, _)| id) {
            s.events.remove(id);
            s.event_bytes.remove(id);
        }
        self.outdate();
        self.drop_excess(reg, space, out)?;
        self.retry_waiting(reg);
        Ok(())
    }

    /// Notes what the events in `out` that cannot be checked yet lack, if
    /// their signer is an admin now.
    fn want(&self, reg: &mut Registry, space: &SpaceId, out: &Outcomes) {
        const MOST: usize = 1024;
        let mut wanted: Vec<Hash> = Vec::new();
        {
            let eval = self.eval(reg);
            let waits = out
                .iter()
                .filter(|(_, r)| matches!(r, Err(Error::Unavailable(_))));
            for e in waits.filter_map(|(x, _)| reg.spaces.get(space)?.events.get(x)) {
                let signer = Actor::Peer {
                    key: *e.key(),
                    in_everyone_scope: false,
                };
                let admin = eval.access(&signer, *space);
                if admin.is_ok_and(|a| a.level == Level::Admin) {
                    let cited = e
                        .context
                        .iter()
                        .flat_map(|(s, hs)| hs.iter().map(move |h| (s, h)));
                    let missing = cited.filter(|(s, h)| {
                        let there = reg.spaces.get(s);
                        there.is_none_or(|s| !s.events.contains_key(h))
                    });
                    wanted.extend(missing.map(|(_, h)| *h));
                }
            }
        }
        wanted.truncate(MOST.saturating_sub(reg.wanted.len()));
        reg.wanted.extend(wanted);
    }

    /// Drops void events past the limits. Which ones does not depend on what
    /// came first, and none goes that something in force needs.
    fn drop_excess(&self, reg: &mut Registry, space: &SpaceId, out: &mut Outcomes) -> Result<()> {
        let s = reg.get(space)?;
        let size = |x: &Hash| s.event_bytes.get(x).map_or(0, |b| b.len());
        let all: usize = s.event_bytes.values().map(|b| b.len()).sum();
        if s.events.len() <= MAX_VOID && all <= MAX_VOID_BYTES {
            return Ok(());
        }
        let eval = self.eval(reg);
        // Until the Space can be evaluated nothing is known to be void.
        let Ok(now) = eval.now(*space) else {
            return Ok(());
        };
        let void = &now.void_events;
        let bytes: usize = void.iter().map(size).sum();
        let live = s.events.len() - void.len();
        if live > MAX_EVENTS {
            let new = |x: &Hash| out.get(x).is_some_and(|r| r.is_ok());
            let last = now.heads.iter().find(|x| new(x)).copied();
            return self.drop_events(reg, space, last.into_iter().collect(), out);
        }
        if void.len() <= MAX_VOID && bytes <= MAX_VOID_BYTES {
            return Ok(());
        }
        let mut todo: Vec<Hash> = Vec::new();
        for (id, other) in &reg.spaces {
            let e = eval.now(*id);
            let in_force = other
                .events
                .iter()
                .filter(|(x, _)| !e.as_ref().is_ok_and(|e| e.void_events.contains(x)));
            for (_, ev) in in_force {
                match id == space {
                    true => todo.extend(&ev.parents),
                    false => todo.extend(ev.context.get(space).into_iter().flatten()),
                }
            }
        }
        todo.extend(void.intersection(&reg.wanted));
        let mut keep: BTreeSet<Hash> = BTreeSet::new();
        while let Some(x) = todo.pop() {
            if void.contains(&x) && keep.insert(x) {
                todo.extend(s.events.get(&x).into_iter().flat_map(|e| &e.parents));
            }
        }
        let mut room = MAX_VOID.saturating_sub(keep.len());
        let mut left = MAX_VOID_BYTES.saturating_sub(keep.iter().map(size).sum());
        loop {
            let before = keep.len();
            for x in void {
                let fits = room > 0 && size(x) <= left;
                let placed = |p: &Hash| !void.contains(p) || keep.contains(p);
                if fits && !keep.contains(x) && s.events[x].parents.iter().all(placed) {
                    keep.insert(*x);
                    room -= 1;
                    left -= size(x);
                }
            }
            if keep.len() == before {
                break;
            }
        }
        let drop = void.difference(&keep).copied().collect();
        self.drop_events(reg, space, drop, out)
    }

    fn drop_events(
        &self,
        reg: &mut Registry,
        space: &SpaceId,
        drop: Vec<Hash>,
        out: &mut Outcomes,
    ) -> Result<()> {
        if drop.is_empty() {
            return Ok(());
        }
        let s = reg.get_mut(space)?;
        for id in drop {
            s.events.remove(&id);
            s.event_bytes.remove(&id);
            if let Some(r) = out.get_mut(&id) {
                *r = denied("the log has no more room for this event");
            }
        }
        self.outdate();
        Ok(())
    }

    /// Checks snapshots from disk again, now that more is known.
    fn retry_waiting(&self, reg: &mut Registry) {
        let ids: Vec<SpaceId> = reg.spaces.keys().copied().collect();
        for id in ids {
            let Some(s) = reg.spaces.get_mut(&id).filter(|s| !s.waiting.is_empty()) else {
                continue;
            };
            let batch = std::mem::take(&mut s.waiting);
            let done = self.add_snapshots(reg, &id, batch.values().cloned().collect());
            if let Some(s) = reg.spaces.get_mut(&id) {
                let ok = |x: &Hash| matches!(&done, Ok(o) if o.get(x).is_none_or(|r| r.is_ok()));
                s.waiting = batch.into_iter().filter(|(x, _)| !ok(x)).collect();
            }
        }
    }

    /// Signs a snapshot of what `entries`, the folder's manifest, holds that
    /// no snapshot approves yet; `None` if that is nothing. Content that only
    /// a held snapshot approves is left for an admin.
    pub fn sign_snapshot(
        &self,
        space: &SpaceId,
        entries: &[PathEntry],
        at: u64,
        signer: &dyn Signer,
    ) -> Result<Option<(SnapshotRecord, Vec<u8>, Hash)>> {
        let (parents, heads, context, changes) = {
            let reg = self.read_reg();
            let stored = reg.get(space)?;
            let eval = self.eval(&reg);
            let actor = Actor::Peer {
                key: signer.public_key(),
                in_everyone_scope: false,
            };
            if !eval.access(&actor, *space)?.can_write() {
                return denied("signer does not have write access to sign snapshot");
            }
            let known = self.approvals_in(&reg, space)?;
            let content = entries
                .iter()
                .filter(|e| !is_settings_path(&e.path) && !mimics_settings(&e.path));
            let ids = content.map(|e| change_id(&e.path, &e.version));
            let changes: Vec<Hash> = ids
                .filter(|c| !known.changes.contains(c) && !known.held_changes.contains(c))
                .collect();
            if changes.is_empty() {
                return Ok(None);
            }
            let parents: Vec<&SnapshotRecord> =
                known.heads.iter().map(|x| &stored.snapshots[x]).collect();
            let heads = eval.snapshot_heads(*space, &parents)?;
            let context = eval.context(*space, false, true)?;
            (known.heads.clone(), heads, context, changes)
        };
        let signed = SnapshotRecord::sign(*space, parents, heads, context, changes, at, signer)?;
        self.ingest_snapshot(&signed.1)?;
        Ok(Some(signed))
    }

    /// Verifies and ingests a signed snapshot record. It may be held: see
    /// `Approvals::held`.
    pub fn ingest_snapshot(&self, bytes: &[u8]) -> Result<Hash> {
        let space = SnapshotRecord::decode_verified(bytes)?.space;
        let id = h(bytes);
        let mut done = self.ingest_snapshots(&space, vec![bytes.to_vec()], true)?;
        done.remove(&id).unwrap_or(Ok(())).map(|()| id)
    }

    /// Ingests snapshots of `space` together, in any order; see
    /// `ingest_events`.
    pub(crate) fn ingest_snapshots(
        &self,
        space: &SpaceId,
        batch: Vec<Vec<u8>>,
        persist: bool,
    ) -> Result<Outcomes> {
        let mut reg = self.reg.write().unwrap_or_else(|e| e.into_inner());
        self.lock_approvals().clear(); // policies do not depend on snapshots
        let out = self.add_snapshots(&mut reg, space, batch)?;
        if persist {
            self.persist(&mut reg, space)?;
        }
        Ok(out)
    }

    fn add_snapshots(
        &self,
        reg: &mut Registry,
        space: &SpaceId,
        batch: Vec<Vec<u8>>,
    ) -> Result<Outcomes> {
        let mut known = std::mem::take(&mut reg.get_mut(space)?.snapshots);
        let mut out = Outcomes::new();
        let mut todo = BTreeMap::new();
        for bytes in batch {
            let id = h(&bytes);
            if known.contains_key(&id) {
                continue;
            }
            let r =
                SnapshotRecord::decode_verified(&bytes).and_then(|rec| match rec.space == *space {
                    true => Ok(todo.insert(id, (rec, bytes))),
                    false => invalid("a snapshot of another Space"),
                });
            out.insert(id, r.map(|_| ()));
        }
        let mut stored = Vec::new();
        {
            let eval = self.eval(reg);
            // Parents first.
            let mut order: Vec<Hash> = Vec::new();
            let mut seen = BTreeSet::new();
            let mut stack: Vec<(Hash, bool)> = todo.keys().map(|x| (*x, false)).collect();
            while let Some((x, parents_done)) = stack.pop() {
                if parents_done {
                    order.push(x);
                } else if seen.insert(x)
                    && let Some((rec, _)) = todo.get(&x)
                {
                    stack.push((x, true));
                    stack.extend(rec.parents.iter().map(|p| (*p, false)));
                }
            }
            for x in order {
                let Some((rec, bytes)) = todo.remove(&x) else {
                    continue;
                };
                let r = eval.check_snapshot(&rec, &known);
                if r.is_ok() {
                    known.insert(x, rec);
                    stored.push((x, bytes));
                }
                out.insert(x, r);
            }
        }
        let s = reg.get_mut(space)?;
        s.snapshots = known;
        s.snapshot_bytes.extend(stored.iter().cloned());
        let new: Vec<Hash> = stored.into_iter().map(|(x, _)| x).collect();
        for x in self.excess_held(reg, space, &new)? {
            let s = reg.get_mut(space)?;
            s.snapshots.remove(&x);
            s.snapshot_bytes.remove(&x);
            out.insert(x, denied("too much of this author waits for an admin"));
        }
        Ok(out)
    }

    /// Which of the `new` snapshots, parents first, are held and too many.
    fn excess_held(&self, reg: &Registry, space: &SpaceId, new: &[Hash]) -> Result<Vec<Hash>> {
        let s = reg.get(space)?;
        let eval = self.eval(reg);
        let suspect = |x: &Hash| eval.suspect(&s.snapshots[x]).unwrap_or(false);
        if !new.iter().any(suspect) {
            return Ok(Vec::new());
        }
        let held = eval.held(*space, &s.snapshots)?;
        let size = |x: &Hash| s.snapshot_bytes[x].len();
        let mut all: usize = held.iter().map(size).sum();
        let mut of: BTreeMap<PeerKey, (usize, usize)> = BTreeMap::new();
        for x in &held {
            let (n, bytes) = of.entry(s.snapshots[x].author).or_default();
            (*n, *bytes) = (*n + 1, *bytes + size(x));
        }
        let mut out = Vec::new();
        // From the latest, so that no parent goes before its children.
        for x in new.iter().rev().filter(|x| held.contains(x)) {
            let (n, bytes) = of.entry(s.snapshots[x].author).or_default();
            let many = *n > MAX_HELD || *bytes > MAX_HELD_BYTES;
            let cited =
                |(y, r): (&Hash, &SnapshotRecord)| r.parents.contains(x) && !out.contains(y);
            if (many || all > MAX_HELD_ALL && *bytes > LITTLE) && !s.snapshots.iter().any(cited) {
                (*n, *bytes) = (*n - 1, *bytes - size(x));
                all -= size(x);
                out.push(*x);
            }
        }
        Ok(out)
    }

    /// Adds `device` to the device list of `person`, the signer, who must
    /// use their own key. `accept` is the device's agreement
    /// (`devices::accept`), and `fips` the key of its FIPS daemon.
    pub fn add_device(
        &self,
        device: PeerKey,
        fips: Option<PeerKey>,
        scope: DeviceScope,
        accept: [u8; 64],
        at: u64,
        person: &dyn Signer,
    ) -> Result<Hash> {
        let key = person.public_key();
        let last = {
            let reg = self.read_reg();
            let list = reg.devices.list(&key);
            if list.is_some_and(|l| l.forked) {
                return denied("this device list forked; it takes no more devices");
            }
            if reg.devices.listed(&key, &device).is_some() {
                return denied("a device key is added only once");
            }
            reg.devices.last(&key)
        };
        let op = DeviceOp::Add {
            fips,
            scope,
            accept,
        };
        let (_, bytes, _) = DeviceRecord::sign(device, op, last, at, person)?;
        self.ingest_device(&bytes)
    }

    /// Removes `device` from the signer's list, for good. What it signed
    /// that this peer holds stays in force.
    pub fn remove_device(&self, device: PeerKey, at: u64, person: &dyn Signer) -> Result<Hash> {
        let key = person.public_key();
        let (last, seen) = {
            let reg = self.read_reg();
            if reg.devices.listed(&key, &device).is_none() {
                return Err(Error::NotFound("no such device on this list".into()));
            }
            let theirs = |_: &PeerKey, d: Option<&PeerKey>| d == Some(&device);
            let mut seen = Heads::new();
            for (id, s) in reg.spaces.iter().filter(|(_, s)| s.signed_by(&theirs)) {
                self.vouch(&reg, id, s, &mut seen);
            }
            (reg.devices.last(&key), seen)
        };
        let op = DeviceOp::Remove { seen };
        let (_, bytes, _) = DeviceRecord::sign(device, op, last, at, person)?;
        self.ingest_device(&bytes)
    }

    /// Adds what is in force in `id` to `seen`. A Space that cannot be
    /// evaluated is left out: a removal does not wait for it.
    fn vouch(&self, reg: &Registry, id: &SpaceId, s: &StoredSpace, seen: &mut Heads) {
        let mut heads: Vec<Hash> = Vec::new();
        if let Ok(e) = self.eval(reg).now(*id) {
            heads.extend(&e.heads);
        }
        if !s.snapshots.is_empty()
            && let Ok(a) = self.approvals_in(reg, id)
        {
            heads.extend(&a.heads);
        }
        if !heads.is_empty() {
            heads.sort();
            seen.insert(*id, heads);
        }
    }

    /// Ingests a signed record of a device list.
    pub fn ingest_device(&self, bytes: &[u8]) -> Result<Hash> {
        self.ingest_device_opts(bytes, true).map(|(id, _)| id)
    }

    /// The record's id, and whether it is new.
    pub(crate) fn ingest_device_opts(&self, bytes: &[u8], persist: bool) -> Result<(Hash, bool)> {
        let r = DeviceRecord::decode_verified(bytes)?;
        let id = h(bytes);
        let mut reg = self.write_reg();
        let new = reg.devices.insert(id, r)?;
        if new {
            self.retry_waiting(&mut reg);
        }
        if persist {
            self.persist_all(&mut reg)?;
        }
        Ok((id, new))
    }

    /// Drops the records `ids`, just taken, of a `person` who turned out to
    /// have nothing to do with any Space here.
    #[cfg(any(unix, windows))]
    pub(crate) fn forget_stranger(&self, person: &PeerKey, ids: &BTreeSet<Hash>) {
        let mut reg = self.write_reg();
        if !reg.spaces.keys().any(|s| self.concerns_in(&reg, s, person)) {
            reg.devices.forget(person, ids);
        }
        self.outdate();
    }

    /// Whether `person`'s device list belongs in `space`: they have access,
    /// or signed something there.
    #[cfg(any(unix, windows))]
    pub(crate) fn concerns(&self, space: &SpaceId, person: &PeerKey) -> bool {
        self.concerns_in(&self.read_reg(), space, person)
    }

    #[cfg(any(unix, windows))]
    fn concerns_in(&self, reg: &Registry, space: &SpaceId, person: &PeerKey) -> bool {
        let theirs = |p: &PeerKey, _: Option<&PeerKey>| p == person;
        let actor = Actor::Peer {
            key: *person,
            in_everyone_scope: false,
        };
        reg.get(space).is_ok_and(|s| s.signed_by(&theirs))
            || (self.eval(reg).access(&actor, *space)).is_ok_and(|a| a.role.is_some() || a.is_guest)
    }

    /// The devices that may read `space` now and are on a FIPS node whose key
    /// `node` accepts, each with that key: whom to connect to, at
    /// `kide::transport::fips::address`, and whom to admit from there.
    pub fn fips_devices(
        &self,
        space: &SpaceId,
        everyone: &dyn Fn(&PeerKey) -> bool,
        node: &dyn Fn(&PeerKey) -> bool,
    ) -> Result<BTreeMap<PeerKey, PeerKey>> {
        let reg = self.read_reg();
        reg.get(space)?;
        let eval = self.eval(&reg);
        let may_read = |key: &PeerKey| {
            let actor = Actor::Peer {
                key: *key,
                in_everyone_scope: everyone(key),
            };
            // One whose access is unknown keeps no one else out.
            eval.access(&actor, *space).is_ok_and(|a| a.can_read())
        };
        let lists = reg.devices.persons().filter_map(|p| reg.devices.list(p));
        let devices = lists.flat_map(|l| &l.devices);
        let on_node = devices.filter_map(|(key, d)| Some((*key, d.fips.filter(|f| node(f))?)));
        Ok(on_node.filter(|(key, _)| may_read(key)).collect())
    }

    /// What a removal by `op` in `space` lets stand: everything in force
    /// here, in each Space it may take access away in.
    fn seen_by(&self, reg: &Registry, space: &SpaceId, op: &RuleOp) -> Heads {
        let key = match op {
            RuleOp::MemberAdd { key, .. }
            | RuleOp::RoleSet { key, .. }
            | RuleOp::MemberRemove { key }
            | RuleOp::GuestSet {
                subject: Subject::Identity(IdentityId::Key(key)),
                ..
            }
            | RuleOp::GuestRemove {
                subject: Subject::Identity(IdentityId::Key(key)),
            } => Some(*key),
            RuleOp::GuestSet { .. }
            | RuleOp::GuestRemove { .. }
            | RuleOp::SetAccessMode { .. }
            | RuleOp::SetParent(_) => None,
            _ => return Heads::new(),
        };
        let theirs = |p: &PeerKey, _: Option<&PeerKey>| key.is_none_or(|k| k == *p);
        let eval = self.eval(reg);
        let mut seen = Heads::new();
        for (id, s) in reg.spaces.iter().filter(|(_, s)| s.signed_by(&theirs)) {
            let from_here = || {
                let from = eval.authorities(*id, true, true);
                // Also where the Space moved away since.
                from.is_ok_and(|f| f.contains(space))
                    || s.events.values().any(|e| e.context.contains_key(space))
            };
            if id == space || from_here() {
                self.vouch(reg, id, s, &mut seen);
            }
        }
        seen
    }

    #[cfg(not(any(unix, windows)))]
    fn persist(&self, _: &mut Registry, _: &SpaceId) -> Result<()> {
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    fn persist_all(&self, _: &mut Registry) -> Result<()> {
        Ok(())
    }
}

impl Spaces for KideSpaces {
    fn space(&self, id: &SpaceId) -> Result<SpaceInfo> {
        Ok(self.evaluated(id)?.to_info())
    }

    fn children(&self, parent: &SpaceId) -> Result<Vec<SpaceInfo>> {
        let reg = self.read_reg();
        let eval = self.eval(&reg);
        let mut out = Vec::new();
        for (id, s) in &reg.spaces {
            // Nor one that only claims to be the owner's.
            if eval.check_creator(&s.create).is_err() {
                continue;
            }
            let e = match eval.now(*id) {
                // Not a Space its owner made: it is nobody's child.
                Err(Error::Denied(_) | Error::Invalid(_)) => continue,
                e => e?,
            };
            if e.parent == Some(*parent) {
                out.push(e.to_info());
            }
        }
        Ok(out)
    }

    fn resolve_name(&self, owner: &IdentityId, name: &str, now: u64) -> Result<Option<SpaceId>> {
        let reg = self.read_reg();
        let eval = self.eval(&reg);
        let mut best: Option<(u64, Hash, SpaceId)> = None;
        let mut missing = None;
        for id in reg.spaces.keys() {
            let e = match eval.now(*id) {
                Ok(e) => e,
                Err(e) => {
                    missing = Some(e);
                    continue;
                }
            };
            if e.owner == *owner
                && matches_name(&e, name, now)
                && let Some(b) = &e.name
            {
                best = best.max(Some((b.at, b.event, *id)));
            }
        }
        match (best, missing) {
            (Some((_, _, id)), _) => Ok(Some(id)),
            (None, Some(e)) => Err(e),
            (None, None) => Ok(None),
        }
    }

    fn access(&self, actor: &Actor, space: &SpaceId) -> Result<Access> {
        let reg = self.read_reg();
        reg.get(space)?;
        self.eval(&reg).access(actor, *space)
    }

    fn access_view(&self, actor: &Actor, space: &SpaceId) -> Result<AccessView> {
        let acc = self.access(actor, space)?;
        let mut view = self.evaluated(space)?.to_access_view();
        if acc.role.is_some() {
            return Ok(view);
        }
        if acc.oversee_only {
            // Parent admin sees only admins + audit log (not non-admin members or guests).
            view.members.retain(|m| m.role == Role::Admin);
            view.guests.clear();
            return Ok(view);
        }
        denied("only space members or overseeing parent admins may inspect access")
    }

    fn create_space(&self, spec: CreateSpace, signer: &dyn Signer) -> Result<SpaceId> {
        let context = self.eval(&self.read_reg()).creation_context(&spec.owner);
        let (_, bytes, _) = CreateEvent::sign_space(
            spec.owner,
            spec.parent,
            context,
            spec.nonce,
            spec.created_at,
            signer,
        )?;
        self.ingest_create(&bytes)
    }

    fn create_group(
        &self,
        admins: Vec<PeerKey>,
        parent: Option<SpaceId>,
        nonce: [u8; 16],
        created_at: u64,
        signer: &dyn Signer,
    ) -> Result<SpaceId> {
        let (_ev, bytes, _gid) =
            CreateEvent::sign_group(admins, parent, nonce, created_at, signer)?;
        self.ingest_create(&bytes)
    }

    fn apply_rule(
        &self,
        space: &SpaceId,
        at: u64,
        op: RuleOp,
        signer: &dyn Signer,
    ) -> Result<Hash> {
        let (heads, context, seen) = {
            let reg = self.read_reg();
            reg.get(space)?;
            let eval = self.eval(&reg);
            let heads = eval.now(*space)?.heads.iter().copied().collect();
            let context = match op {
                RuleOp::SetParent(Some(p)) if eval.closes_circle(*space, p) => {
                    return invalid("this parent inherits from the Space itself");
                }
                RuleOp::SetParent(Some(p)) => eval.move_context(*space, p)?,
                _ => eval.context(*space, true, false)?,
            };
            (heads, context, self.seen_by(&reg, space, &op))
        };
        let (_ev, bytes, _id) =
            AccessEvent::sign_with(*space, heads, context, seen, at, op, signer)?;
        self.ingest_access_event(&bytes)
    }

    fn effective_sync(
        &self,
        actor: &Actor,
        space: &SpaceId,
        device: &DeviceSyncNarrowing,
    ) -> Result<EffectiveSync> {
        let acc = self.access(actor, space)?;
        evaluate_sync(&acc, &self.evaluated(space)?.sync_policy, device)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KeySigner;
    use crate::iface::conformance::verify_spaces_backend;

    #[test]
    fn kide_spaces_passes_conformance_suite() {
        let backend = KideSpaces::new();
        verify_spaces_backend(&backend);
    }

    #[test]
    fn verify_server_binding_rejects_owner_or_id_hijack() {
        let alice = KeySigner::from_bytes(&h(b"alice").0).unwrap();
        let mallory = KeySigner::from_bytes(&h(b"mallory").0).unwrap();
        let (_, alice_bytes, alice_sid) = CreateEvent::sign_space(
            IdentityId::Key(alice.public_key()),
            None,
            Heads::new(),
            [1; 16],
            10,
            &alice,
        )
        .unwrap();
        let (_, mallory_bytes, mallory_sid) = CreateEvent::sign_space(
            IdentityId::Key(mallory.public_key()),
            None,
            Heads::new(),
            [2; 16],
            10,
            &mallory,
        )
        .unwrap();

        assert!(
            KideSpaces::verify_server_binding(
                &IdentityId::Key(alice.public_key()),
                &alice_sid,
                &alice_bytes
            )
            .is_ok()
        );
        // Server redirects Alice's SpaceId to Mallory's Space.
        assert!(
            KideSpaces::verify_server_binding(
                &IdentityId::Key(alice.public_key()),
                &alice_sid,
                &mallory_bytes
            )
            .is_err()
        );
        // Server redirects Alice's owner claim to Mallory's SpaceId.
        assert!(
            KideSpaces::verify_server_binding(
                &IdentityId::Key(alice.public_key()),
                &mallory_sid,
                &mallory_bytes
            )
            .is_err()
        );
    }
}
