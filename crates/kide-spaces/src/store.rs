//! Native `KideSpaces` implementation backed by signed `.kide-space/` files
//! (in-memory everywhere, including `wasm32`, and optionally mirrored to a Kide
//! folder directory on Unix/Windows).

use crate::crypto::Signer;
use crate::dag::{
    EvaluatedSpace, RawSpace, SpaceResolver, evaluate_access, evaluate_space, matches_name,
    verify_snapshot_authorization,
};
#[cfg(any(unix, windows))]
use crate::error::corrupt;
use crate::error::{Error, Result, denied, invalid};
use crate::format::{AccessEvent, CreateEvent};
use crate::iface::Spaces;
use crate::sync::evaluate_sync;
#[cfg(any(unix, windows))]
use crate::types::{ACCESS_DIR, CREATE_PATH, SNAPSHOTS_DIR};
use crate::types::{
    Access, AccessView, Actor, CreateSpace, DeviceSyncNarrowing, EffectiveSync, IdentityId, Role,
    RuleOp, SETTINGS_DIR, SnapshotRecord, SpaceId, SpaceInfo,
};
use kide::auth::PeerKey;
use kide::format::manifest::PathEntry;
use kide::hash::{Hash, h};
use std::collections::BTreeMap;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

#[cfg(any(unix, windows))]
use std::path::{Path, PathBuf};

/// Computes the deterministic content-only tree hash of a Kide manifest,
/// skipping `.kide-space/` so signing a snapshot never creates a hash cycle.
pub fn content_tree_hash(entries: &[PathEntry]) -> Hash {
    let mut filtered: Vec<&PathEntry> = entries
        .iter()
        .filter(|e| !is_settings_path(&e.path))
        .collect();
    filtered.sort_by(|a, b| a.path.cmp(&b.path));
    let mut buf = b"kide-space tree v1\0".to_vec();
    for e in filtered {
        buf.extend_from_slice(e.path.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&e.version.0);
    }
    h(&buf)
}

pub fn is_settings_path(path: &str) -> bool {
    path == SETTINGS_DIR
        || path == format!("{SETTINGS_DIR}/")
        || path.starts_with(&format!("{SETTINGS_DIR}/"))
}

struct StoredSpace {
    create: CreateEvent,
    create_bytes: Vec<u8>,
    events: BTreeMap<Hash, AccessEvent>,
    event_bytes: BTreeMap<Hash, Vec<u8>>,
    snapshots: BTreeMap<Hash, SnapshotRecord>,
    snapshot_bytes: BTreeMap<Hash, Vec<u8>>,
    #[cfg(any(unix, windows))]
    dir: Option<PathBuf>,
}

#[derive(Default)]
struct Registry {
    spaces: BTreeMap<SpaceId, StoredSpace>,
}

impl SpaceResolver for Registry {
    fn raw_space(&self, id: &SpaceId) -> Option<RawSpace<'_>> {
        self.spaces.get(id).map(|s| RawSpace {
            create: &s.create,
            events: &s.events,
        })
    }
}

/// Native `kide-spaces` engine implementing `Spaces`.
#[derive(Default)]
pub struct KideSpaces {
    reg: RwLock<Registry>,
}

impl KideSpaces {
    pub fn new() -> Self {
        Self::default()
    }

    fn read_reg(&self) -> RwLockReadGuard<'_, Registry> {
        self.reg.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_reg(&self) -> RwLockWriteGuard<'_, Registry> {
        self.reg.write().unwrap_or_else(|e| e.into_inner())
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

    /// Evaluates a Space's full DAG state.
    pub fn evaluated(&self, id: &SpaceId) -> Result<EvaluatedSpace> {
        let reg = self.read_reg();
        let stored = reg
            .spaces
            .get(id)
            .ok_or_else(|| Error::NotFound(id.to_hex()))?;
        evaluate_space(*id, &stored.create, &stored.events, &*reg)
    }

    /// Exports the raw signed `create.event` bytes for replication/bootstrapping.
    pub fn export_create(&self, id: &SpaceId) -> Result<Vec<u8>> {
        let reg = self.read_reg();
        reg.spaces
            .get(id)
            .map(|s| s.create_bytes.clone())
            .ok_or_else(|| Error::NotFound(id.to_hex()))
    }

    /// Exports all verified signed access event bytes for `id`.
    pub fn export_access_events(&self, id: &SpaceId) -> Result<BTreeMap<Hash, Vec<u8>>> {
        let reg = self.read_reg();
        reg.spaces
            .get(id)
            .map(|s| s.event_bytes.clone())
            .ok_or_else(|| Error::NotFound(id.to_hex()))
    }

    /// Exports all verified signed snapshot bytes for `id`.
    pub fn export_snapshots(&self, id: &SpaceId) -> Result<BTreeMap<Hash, Vec<u8>>> {
        let reg = self.read_reg();
        reg.spaces
            .get(id)
            .map(|s| s.snapshot_bytes.clone())
            .ok_or_else(|| Error::NotFound(id.to_hex()))
    }

    /// Returns all known verified snapshots for `id`.
    pub fn snapshots(&self, id: &SpaceId) -> Result<BTreeMap<Hash, SnapshotRecord>> {
        let reg = self.read_reg();
        reg.spaces
            .get(id)
            .map(|s| s.snapshots.clone())
            .ok_or_else(|| Error::NotFound(id.to_hex()))
    }

    /// Ingests a signed `create.event` received from another peer.
    /// Rejects conflicting overwrites of an existing `SpaceId`.
    pub fn ingest_create(&self, bytes: &[u8]) -> Result<SpaceId> {
        let ev = CreateEvent::decode_verified(bytes)?;
        let id = SpaceId(h(bytes));
        let mut reg = self.write_reg();
        if let Some(existing) = reg.spaces.get(&id) {
            if existing.create_bytes == bytes {
                return Ok(id);
            }
            return Err(Error::Conflict(
                "conflicting create.event for SpaceId".into(),
            ));
        }
        // Verify signer had authority to create under owning group or key.
        if !ev.is_group {
            verify_creator_authority(&ev, &reg)?;
        }
        reg.spaces.insert(
            id,
            StoredSpace {
                create: ev,
                create_bytes: bytes.to_vec(),
                events: BTreeMap::new(),
                event_bytes: BTreeMap::new(),
                snapshots: BTreeMap::new(),
                snapshot_bytes: BTreeMap::new(),
                #[cfg(any(unix, windows))]
                dir: None,
            },
        );
        Ok(id)
    }

    /// Ingests a signed access event received from another peer, validating
    /// both its signature and causal admin authority before persisting.
    pub fn ingest_access_event(&self, bytes: &[u8]) -> Result<Hash> {
        self.ingest_access_event_opts(bytes, true)
    }

    /// Ingests a signed access event into memory only (used by `spaces_review_pull`
    /// so Kide's `apply` writes the synced file atomically without a disk clash).
    #[cfg(any(unix, windows))]
    pub(crate) fn ingest_access_event_memory(&self, bytes: &[u8]) -> Result<Hash> {
        self.ingest_access_event_opts(bytes, false)
    }

    fn ingest_access_event_opts(&self, bytes: &[u8], persist_dir: bool) -> Result<Hash> {
        let ev = AccessEvent::decode_verified(bytes)?;
        let id = h(bytes);
        let mut reg = self.write_reg();
        let Some(stored) = reg.spaces.get(&ev.space) else {
            return Err(Error::NotFound(ev.space.to_hex()));
        };
        if stored.events.contains_key(&id) {
            return Ok(id);
        }
        let mut candidate = stored.events.clone();
        candidate.insert(id, ev.clone());
        let eval = evaluate_space(ev.space, &stored.create, &candidate, &*reg)?;
        if let Some(reason) = eval.rejected_events.get(&id) {
            return denied(format!("access event rejected: {reason}"));
        }
        let Some(stored_mut) = reg.spaces.get_mut(&ev.space) else {
            return Err(Error::NotFound(ev.space.to_hex()));
        };
        stored_mut.events.insert(id, ev);
        stored_mut.event_bytes.insert(id, bytes.to_vec());
        #[cfg(any(unix, windows))]
        if persist_dir && let Some(dir) = &stored_mut.dir {
            write_file_atomic(
                &dir.join(ACCESS_DIR).join(format!("{}.event", id.to_hex())),
                bytes,
            )?;
        }
        #[cfg(not(any(unix, windows)))]
        let _ = persist_dir;
        Ok(id)
    }

    /// Signs and records a K1 snapshot for `space` endorsing `tree`.
    pub fn sign_snapshot(
        &self,
        space: &SpaceId,
        tree: Hash,
        at: u64,
        signer: &dyn Signer,
    ) -> Result<(SnapshotRecord, Vec<u8>, Hash)> {
        let reg = self.read_reg();
        let stored = reg
            .spaces
            .get(space)
            .ok_or_else(|| Error::NotFound(space.to_hex()))?;
        let eval = evaluate_space(*space, &stored.create, &stored.events, &*reg)?;
        let actor = Actor::Peer {
            key: signer.public_key(),
            in_everyone_scope: true,
        };
        let access = evaluate_access(&actor, &eval, &*reg);
        if !access.can_write() {
            return denied("signer does not have write access to sign snapshot");
        }
        let snap_heads = snapshot_heads(&stored.snapshots);
        let access_heads: Vec<Hash> = eval.heads.iter().copied().collect();
        drop(reg);

        let (rec, bytes, id) =
            SnapshotRecord::sign(*space, snap_heads, access_heads, tree, at, signer)?;
        self.ingest_snapshot(&bytes)?;
        Ok((rec, bytes, id))
    }

    /// Verifies and ingests a signed K1 snapshot record.
    pub fn ingest_snapshot(&self, bytes: &[u8]) -> Result<Hash> {
        self.ingest_snapshot_opts(bytes, true)
    }

    /// Ingests a signed snapshot into memory only (used by `spaces_review_pull`
    /// so Kide's `apply` owns writing the synced file to disk).
    #[cfg(any(unix, windows))]
    pub(crate) fn ingest_snapshot_memory(&self, bytes: &[u8]) -> Result<Hash> {
        self.ingest_snapshot_opts(bytes, false)
    }

    fn ingest_snapshot_opts(&self, bytes: &[u8], persist_dir: bool) -> Result<Hash> {
        let rec = SnapshotRecord::decode_verified(bytes)?;
        let id = h(bytes);
        let mut reg = self.write_reg();
        let Some(stored) = reg.spaces.get(&rec.space) else {
            return Err(Error::NotFound(rec.space.to_hex()));
        };
        if stored.snapshots.contains_key(&id) {
            return Ok(id);
        }
        verify_snapshot_authorization(
            &rec,
            &stored.create,
            &stored.events,
            &stored.snapshots,
            &*reg,
        )?;
        let Some(stored_mut) = reg.spaces.get_mut(&rec.space) else {
            return Err(Error::NotFound(rec.space.to_hex()));
        };
        stored_mut.snapshots.insert(id, rec);
        stored_mut.snapshot_bytes.insert(id, bytes.to_vec());
        #[cfg(any(unix, windows))]
        if persist_dir && let Some(dir) = &stored_mut.dir {
            write_file_atomic(
                &dir.join(SNAPSHOTS_DIR).join(format!("{}.sig", id.to_hex())),
                bytes,
            )?;
        }
        #[cfg(not(any(unix, windows)))]
        let _ = persist_dir;
        Ok(id)
    }

    /// Mirrors a Space's `.kide-space/` metadata files into `dir` and binds `dir`
    /// so future rule/snapshot mutations write directly to disk.
    #[cfg(any(unix, windows))]
    pub fn attach_folder(&self, space: &SpaceId, dir: &Path) -> Result<()> {
        let mut reg = self.write_reg();
        let stored = reg
            .spaces
            .get_mut(space)
            .ok_or_else(|| Error::NotFound(space.to_hex()))?;
        write_file_atomic(&dir.join(CREATE_PATH), &stored.create_bytes)?;
        for (id, bytes) in &stored.event_bytes {
            write_file_atomic(
                &dir.join(ACCESS_DIR).join(format!("{}.event", id.to_hex())),
                bytes,
            )?;
        }
        for (id, bytes) in &stored.snapshot_bytes {
            write_file_atomic(
                &dir.join(SNAPSHOTS_DIR).join(format!("{}.sig", id.to_hex())),
                bytes,
            )?;
        }
        stored.dir = Some(dir.to_path_buf());
        Ok(())
    }

    /// Loads or reloads verified `.kide-space/` metadata from `dir` on disk.
    #[cfg(any(unix, windows))]
    pub fn load_folder(&self, dir: &Path) -> Result<SpaceId> {
        let create_bytes = std::fs::read(dir.join(CREATE_PATH))
            .map_err(|e| Error::NotFound(format!("{CREATE_PATH}: {e}")))?;
        let id = self.ingest_create(&create_bytes)?;

        // Load access events in multiple passes until fixed point so parents load before children.
        let access_dir = dir.join(ACCESS_DIR);
        if access_dir.is_dir() {
            let mut pending: Vec<(Hash, Vec<u8>)> = Vec::new();
            for entry in std::fs::read_dir(&access_dir)
                .map_err(|e| Error::Unavailable(format!("read {ACCESS_DIR}: {e}")))?
            {
                let entry = entry.map_err(|e| Error::Unavailable(e.to_string()))?;
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("event") {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let expected = Hash::from_hex(stem)?;
                let bytes = std::fs::read(&path)
                    .map_err(|e| Error::Unavailable(format!("read {}: {e}", path.display())))?;
                if h(&bytes) != expected {
                    return corrupt(format!("access event filename hash mismatch: {stem}"));
                }
                pending.push((expected, bytes));
            }
            loop {
                let mut progressed = false;
                let mut next = Vec::new();
                for (eid, bytes) in pending {
                    if self.ingest_access_event(&bytes).is_ok() {
                        progressed = true;
                    } else {
                        next.push((eid, bytes));
                    }
                }
                if !progressed || next.is_empty() {
                    break;
                }
                pending = next;
            }
        }

        // Load snapshots in multiple passes until fixed point.
        let snap_dir = dir.join(SNAPSHOTS_DIR);
        if snap_dir.is_dir() {
            let mut pending: Vec<Vec<u8>> = Vec::new();
            for entry in std::fs::read_dir(&snap_dir)
                .map_err(|e| Error::Unavailable(format!("read {SNAPSHOTS_DIR}: {e}")))?
            {
                let entry = entry.map_err(|e| Error::Unavailable(e.to_string()))?;
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("sig") {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let expected = Hash::from_hex(stem)?;
                let bytes = std::fs::read(&path)
                    .map_err(|e| Error::Unavailable(format!("read {}: {e}", path.display())))?;
                if h(&bytes) != expected {
                    return corrupt(format!("snapshot filename hash mismatch: {stem}"));
                }
                pending.push(bytes);
            }
            loop {
                let mut progressed = false;
                let mut next = Vec::new();
                for bytes in pending {
                    if self.ingest_snapshot(&bytes).is_ok() {
                        progressed = true;
                    } else {
                        next.push(bytes);
                    }
                }
                if !progressed || next.is_empty() {
                    break;
                }
                pending = next;
            }
        }

        let mut reg = self.write_reg();
        if let Some(stored) = reg.spaces.get_mut(&id) {
            stored.dir = Some(dir.to_path_buf());
        }
        Ok(id)
    }
}

impl Spaces for KideSpaces {
    fn space(&self, id: &SpaceId) -> Result<SpaceInfo> {
        Ok(self.evaluated(id)?.to_info())
    }

    fn children(&self, parent: &SpaceId) -> Result<Vec<SpaceInfo>> {
        let reg = self.read_reg();
        let mut out = Vec::new();
        for (id, stored) in &reg.spaces {
            let eval = evaluate_space(*id, &stored.create, &stored.events, &*reg)?;
            if eval.parent == Some(*parent) {
                out.push(eval.to_info());
            }
        }
        Ok(out)
    }

    fn resolve_name(&self, owner: &IdentityId, name: &str, now: u64) -> Result<Option<SpaceId>> {
        let reg = self.read_reg();
        let mut best: Option<(u64, Hash, SpaceId)> = None;
        for (id, stored) in &reg.spaces {
            let eval = evaluate_space(*id, &stored.create, &stored.events, &*reg)?;
            if eval.owner != *owner {
                continue;
            }
            if matches_name(&eval, name, now)
                && let Some(binding) = &eval.name
            {
                let rank = (binding.at, binding.event);
                if best.is_none_or(|(at, ev, _)| rank > (at, ev)) {
                    best = Some((binding.at, binding.event, *id));
                }
            }
        }
        Ok(best.map(|(_, _, sid)| sid))
    }

    fn access(&self, actor: &Actor, space: &SpaceId) -> Result<Access> {
        let reg = self.read_reg();
        let stored = reg
            .spaces
            .get(space)
            .ok_or_else(|| Error::NotFound(space.to_hex()))?;
        let eval = evaluate_space(*space, &stored.create, &stored.events, &*reg)?;
        Ok(evaluate_access(actor, &eval, &*reg))
    }

    fn access_view(&self, actor: &Actor, space: &SpaceId) -> Result<AccessView> {
        let reg = self.read_reg();
        let stored = reg
            .spaces
            .get(space)
            .ok_or_else(|| Error::NotFound(space.to_hex()))?;
        let eval = evaluate_space(*space, &stored.create, &stored.events, &*reg)?;
        let acc = evaluate_access(actor, &eval, &*reg);
        if acc.role.is_some() {
            return Ok(eval.to_access_view());
        }
        if acc.oversee_only {
            // Parent admin sees only admins + audit log (not non-admin members or guests).
            let mut view = eval.to_access_view();
            view.members.retain(|m| m.role == Role::Admin);
            view.guests.clear();
            return Ok(view);
        }
        denied("only space members or overseeing parent admins may inspect access")
    }

    fn create_space(&self, spec: CreateSpace, signer: &dyn Signer) -> Result<SpaceId> {
        let (ev, bytes, _id) =
            CreateEvent::sign_space(spec.owner, spec.parent, spec.nonce, spec.created_at, signer)?;
        {
            let reg = self.read_reg();
            verify_creator_authority(&ev, &reg)?;
        }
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
        let heads: Vec<Hash> = {
            let eval = self.evaluated(space)?;
            eval.heads.into_iter().collect()
        };
        let (_ev, bytes, _id) = AccessEvent::sign(*space, heads, at, op, signer)?;
        self.ingest_access_event(&bytes)
    }

    fn effective_sync(
        &self,
        actor: &Actor,
        space: &SpaceId,
        device: &DeviceSyncNarrowing,
    ) -> Result<EffectiveSync> {
        let reg = self.read_reg();
        let stored = reg
            .spaces
            .get(space)
            .ok_or_else(|| Error::NotFound(space.to_hex()))?;
        let eval = evaluate_space(*space, &stored.create, &stored.events, &*reg)?;
        let acc = evaluate_access(actor, &eval, &*reg);
        evaluate_sync(&acc, &eval.sync_policy, device)
    }
}

fn verify_creator_authority(ev: &CreateEvent, reg: &Registry) -> Result<()> {
    let Some(owner) = ev.owner else {
        return invalid("space creation missing owner");
    };
    match owner {
        IdentityId::Key(k) => {
            if ev.signer != k {
                return denied("personal Space create.event must be signed by its owner key");
            }
        }
        IdentityId::Group(g) => {
            let gid = SpaceId(g);
            if let Some(group_stored) = reg.spaces.get(&gid) {
                let geval = evaluate_space(gid, &group_stored.create, &group_stored.events, reg)?;
                let is_admin = geval
                    .members
                    .get(&ev.signer)
                    .is_some_and(|(r, _)| *r == Role::Admin);
                if !is_admin {
                    return denied("group Space create.event must be signed by a group Admin");
                }
            }
        }
    }
    Ok(())
}

fn snapshot_heads(snapshots: &BTreeMap<Hash, SnapshotRecord>) -> Vec<Hash> {
    let mut referenced = std::collections::BTreeSet::new();
    for s in snapshots.values() {
        for p in &s.parents {
            referenced.insert(*p);
        }
    }
    snapshots
        .keys()
        .filter(|id| !referenced.contains(*id))
        .copied()
        .collect()
}

#[cfg(any(unix, windows))]
fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| Error::Unavailable(format!("create {}: {e}", parent.display())))?;
    }
    let tmp = path.with_extension("kide-space-tmp");
    std::fs::write(&tmp, bytes)
        .map_err(|e| Error::Unavailable(format!("write {}: {e}", tmp.display())))?;
    std::fs::rename(&tmp, path)
        .map_err(|e| Error::Unavailable(format!("rename {}: {e}", path.display())))?;
    Ok(())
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
            [1; 16],
            10,
            &alice,
        )
        .unwrap();
        let (_, mallory_bytes, mallory_sid) = CreateEvent::sign_space(
            IdentityId::Key(mallory.public_key()),
            None,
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
