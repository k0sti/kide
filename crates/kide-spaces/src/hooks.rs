//! Kide core hook adapters (`Admission`, `ReadRule`, `Pulling::review` and a
//! `SpaceTransport` wrapper capturing remote roots) with zero changes to `kide`.

use crate::dag::{evaluate_access, evaluate_space, verify_snapshot_authorization};
use crate::format::{AccessEvent, CreateEvent};
use crate::iface::Spaces;
#[cfg(any(unix, windows))]
use crate::store::{KideSpaces, content_tree_hash, is_settings_path};
use crate::types::{ACCESS_DIR, Actor, SnapshotRecord, SpaceId};
#[cfg(any(unix, windows))]
use crate::types::{CREATE_PATH, SNAPSHOTS_DIR, SigningMode};
use kide::auth::PeerKey;
use kide::hash::{Hash, h};
#[cfg(any(unix, windows))]
use kide::iface::ObjectStore;
use kide::iface::{Live, LiveEvents, Session, Transport};
use kide::protocol::{Admission, ReadRule};
use std::collections::BTreeMap;
#[cfg(any(unix, windows))]
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

/// Predicate determining whether an authenticated peer belongs to a Space's
/// `Everyone` scope (e.g. signed-in users on a Kota server or peers in a mesh).
pub type EveryoneScope = Arc<dyn Fn(&PeerKey) -> bool + Send + Sync>;

/// Builds a Kide `Admission` gate from any `Spaces` backend.
/// Admits peers whose effective access is at least `View`.
pub fn spaces_admission(
    spaces: Arc<dyn Spaces>,
    space_id: SpaceId,
    names: Vec<String>,
    everyone: EveryoneScope,
) -> Admission {
    Admission {
        names,
        admits: Box::new(move |key: &PeerKey| {
            let actor = Actor::Peer {
                key: *key,
                in_everyone_scope: everyone(key),
            };
            spaces
                .access(&actor, &space_id)
                .is_ok_and(|acc| acc.can_read())
        }),
    }
}

/// Builds a Kide `ReadRule` from any `Spaces` backend.
/// - Unauthorized callers read nothing.
/// - `Public` callers (when `public_read == true`) read content files only and
///   never read `.kide-space/access/` member metadata.
/// - Authorized peers read content files and `.kide-space/` metadata.
pub fn spaces_read_rule(
    spaces: Arc<dyn Spaces>,
    space_id: SpaceId,
    everyone: EveryoneScope,
) -> Arc<ReadRule> {
    Arc::new(move |peer: Option<&PeerKey>, path: &str| {
        let actor = match peer {
            Some(key) => Actor::Peer {
                key: *key,
                in_everyone_scope: everyone(key),
            },
            None => Actor::Public,
        };
        let Ok(acc) = spaces.access(&actor, &space_id) else {
            return false;
        };
        if !acc.can_read() {
            return false;
        }
        // Keep access logs private from unauthenticated Public visitors.
        if matches!(actor, Actor::Public)
            && (path == ACCESS_DIR || path.starts_with(&format!("{ACCESS_DIR}/")))
        {
            return false;
        }
        true
    })
}

/// Thin `Transport` wrapper that records the remote root returned by
/// `Session::hello` so `spaces_review_pull` can verify the exact remote
/// content tree hash without modifying Kide core.
pub struct SpaceTransport<T> {
    inner: T,
    last_remote: Arc<Mutex<Option<Hash>>>,
}

impl<T> SpaceTransport<T> {
    pub fn new(inner: T) -> (Self, Arc<Mutex<Option<Hash>>>) {
        let slot = Arc::new(Mutex::new(None));
        (
            Self {
                inner,
                last_remote: slot.clone(),
            },
            slot,
        )
    }
}

struct RecordingSession {
    inner: Box<dyn Session>,
    last_remote: Arc<Mutex<Option<Hash>>>,
}

impl Session for RecordingSession {
    fn hello(&mut self, root: &Hash) -> kide::Result<Hash> {
        let remote = self.inner.hello(root)?;
        *self.last_remote.lock().unwrap_or_else(|e| e.into_inner()) = Some(remote);
        Ok(remote)
    }

    fn get(&mut self, ids: &[Hash]) -> kide::Result<Vec<kide::Result<Vec<u8>>>> {
        self.inner.get(ids)
    }

    fn get_children(&mut self, nodes: &[Hash]) -> kide::Result<Vec<kide::Result<Vec<u8>>>> {
        self.inner.get_children(nodes)
    }

    fn fetch(
        &mut self,
        want: &Hash,
        have: &[Hash],
        scope: &[u8],
    ) -> kide::Result<Vec<(Hash, Vec<u8>)>> {
        self.inner.fetch(want, have, scope)
    }

    fn bye(&mut self) -> kide::Result<()> {
        self.inner.bye()
    }
}

impl<T: Transport> Transport for SpaceTransport<T> {
    fn connect(&self, peer: &str) -> kide::Result<Box<dyn Session>> {
        let s = self.inner.connect(peer)?;
        Ok(Box::new(RecordingSession {
            inner: s,
            last_remote: self.last_remote.clone(),
        }))
    }

    fn live(&self, peer: &str, events: LiveEvents) -> kide::Result<Arc<dyn Live>> {
        self.inner.live(peer, events)
    }
}

/// Builds a Kide `Pulling::review` hook enforcing Spaces authorization before
/// Kide applies any pulled changes:
/// 1. `.kide-space/create.event` is write-once and must hash to `space_id`.
/// 2. `.kide-space/access/<hash>.event` is append-only; invalid or non-admin
///    events are refused.
/// 3. `.kide-space/snapshots/<hash>.sig` is append-only; invalid or
///    unauthorized snapshots are refused.
/// 4. Content changes require either:
///    - `SigningMode::Signed`: a valid authorized `SnapshotRecord` whose `tree`
///      matches the remote manifest's `content_tree_hash`, or
///    - `SigningMode::Anonymous`: an authenticated pushing `peer` with write
///      access in the Space's current effective access state.
#[cfg(any(unix, windows))]
pub fn spaces_review_pull<'a>(
    spaces: &'a KideSpaces,
    space_id: SpaceId,
    store: Arc<dyn ObjectStore>,
    remote_root: Arc<Mutex<Option<Hash>>>,
    peer: Option<PeerKey>,
    peer_in_everyone: bool,
) -> Box<kide::folder::pull::Review<'a>> {
    Box::new(move |plan, index| {
        let changes: Vec<(String, Option<kide::folder::plan::Target>)> = plan
            .changes(index)
            .into_iter()
            .map(|(p, t)| (p.to_string(), t.copied()))
            .collect();

        let mut refused_paths: BTreeSet<String> = BTreeSet::new();
        let mut content_paths: Vec<String> = Vec::new();
        let mut new_access: Vec<(String, Hash, Vec<u8>)> = Vec::new();
        let mut new_snaps: Vec<(String, Hash, Vec<u8>)> = Vec::new();

        for (path, target) in &changes {
            if path == CREATE_PATH {
                // Write-once: never delete or overwrite an existing create.event.
                if index.0.contains_key(CREATE_PATH) {
                    refused_paths.insert(path.clone());
                    continue;
                }
                let Some(t) = target else {
                    refused_paths.insert(path.clone());
                    continue;
                };
                match read_target_bytes(&*store, t) {
                    Ok(bytes)
                        if h(&bytes) == space_id.0
                            && CreateEvent::decode_verified(&bytes).is_ok() =>
                    {
                        let _ = spaces.ingest_create(&bytes);
                    }
                    _ => {
                        refused_paths.insert(path.clone());
                    }
                }
            } else if let Some(rest) = path.strip_prefix(&format!("{ACCESS_DIR}/")) {
                // Append-only: never delete or modify existing access events.
                if index.0.contains_key(path) {
                    refused_paths.insert(path.clone());
                    continue;
                }
                let Some(stem) = rest.strip_suffix(".event") else {
                    refused_paths.insert(path.clone());
                    continue;
                };
                let (Ok(expected), Some(t)) = (Hash::from_hex(stem), target) else {
                    refused_paths.insert(path.clone());
                    continue;
                };
                match read_target_bytes(&*store, t) {
                    Ok(bytes) if h(&bytes) == expected => {
                        new_access.push((path.clone(), expected, bytes));
                    }
                    _ => {
                        refused_paths.insert(path.clone());
                    }
                }
            } else if let Some(rest) = path.strip_prefix(&format!("{SNAPSHOTS_DIR}/")) {
                if index.0.contains_key(path) {
                    refused_paths.insert(path.clone());
                    continue;
                }
                let Some(stem) = rest.strip_suffix(".sig") else {
                    refused_paths.insert(path.clone());
                    continue;
                };
                let (Ok(expected), Some(t)) = (Hash::from_hex(stem), target) else {
                    refused_paths.insert(path.clone());
                    continue;
                };
                match read_target_bytes(&*store, t) {
                    Ok(bytes) if h(&bytes) == expected => {
                        new_snaps.push((path.clone(), expected, bytes));
                    }
                    _ => {
                        refused_paths.insert(path.clone());
                    }
                }
            } else if is_settings_path(path) {
                // Unknown files inside `.kide-space/` are refused.
                refused_paths.insert(path.clone());
            } else {
                content_paths.push(path.clone());
            }
        }

        // Ingest incoming access events in causal passes so parents precede children.
        let mut pending_access = new_access;
        loop {
            let mut progressed = false;
            let mut next = Vec::new();
            for (path, eid, bytes) in pending_access {
                match AccessEvent::decode_verified(&bytes) {
                    Ok(ev) if ev.space == space_id => {
                        if spaces.ingest_access_event_memory(&bytes).is_ok() {
                            progressed = true;
                        } else {
                            next.push((path, eid, bytes));
                        }
                    }
                    _ => {
                        refused_paths.insert(path);
                    }
                }
            }
            if !progressed || next.is_empty() {
                for (path, _, _) in next {
                    refused_paths.insert(path);
                }
                break;
            }
            pending_access = next;
        }

        // Ingest incoming snapshots in causal passes and track accepted ones.
        let mut accepted_snaps: BTreeMap<Hash, SnapshotRecord> = BTreeMap::new();
        let mut pending_snaps = new_snaps;
        loop {
            let mut progressed = false;
            let mut next = Vec::new();
            for (path, sid, bytes) in pending_snaps {
                match SnapshotRecord::decode_verified(&bytes) {
                    Ok(rec) if rec.space == space_id => {
                        if spaces.ingest_snapshot_memory(&bytes).is_ok() {
                            accepted_snaps.insert(sid, rec);
                            progressed = true;
                        } else {
                            next.push((path, sid, bytes));
                        }
                    }
                    _ => {
                        refused_paths.insert(path);
                    }
                }
            }
            if !progressed || next.is_empty() {
                for (path, _, _) in next {
                    refused_paths.insert(path);
                }
                break;
            }
            pending_snaps = next;
        }

        // Authorize content changes according to the Space's signing mode.
        if !content_paths.is_empty() {
            let authorized = authorize_content_changes(
                spaces,
                space_id,
                &*store,
                &remote_root,
                peer,
                peer_in_everyone,
                &accepted_snaps,
            );
            if !authorized {
                for p in content_paths {
                    refused_paths.insert(p);
                }
            }
        }

        for p in &refused_paths {
            plan.refuse(p, index);
        }
        Ok(())
    })
}

#[cfg(any(unix, windows))]
fn authorize_content_changes(
    spaces: &KideSpaces,
    space_id: SpaceId,
    store: &dyn ObjectStore,
    remote_root: &Arc<Mutex<Option<Hash>>>,
    peer: Option<PeerKey>,
    peer_in_everyone: bool,
    accepted_snaps: &BTreeMap<Hash, SnapshotRecord>,
) -> bool {
    let Ok(eval) = spaces.evaluated(&space_id) else {
        return false;
    };
    match eval.signing_mode {
        SigningMode::Anonymous => {
            // Anonymous Space: check pushing peer's write right at admission,
            // without requiring or recording an author snapshot.
            let Some(key) = peer else {
                return false;
            };
            let actor = Actor::Peer {
                key,
                in_everyone_scope: peer_in_everyone,
            };
            spaces
                .access(&actor, &space_id)
                .is_ok_and(|a| a.can_write())
        }
        SigningMode::Signed => {
            let remote = *remote_root.lock().unwrap_or_else(|e| e.into_inner());
            let Some(remote_hash) = remote else {
                return false;
            };
            let Ok(entries) = kide::load::read_manifest(store, &remote_hash) else {
                return false;
            };
            let expected_tree = content_tree_hash(&entries);
            // Match either a newly accepted snapshot or an already-ingested valid snapshot
            // endorsing the exact remote content tree (supports forwarding too).
            if accepted_snaps.values().any(|s| s.tree == expected_tree) {
                return true;
            }
            spaces
                .snapshots(&space_id)
                .is_ok_and(|snaps| snaps.values().any(|s| s.tree == expected_tree))
        }
    }
}

#[cfg(any(unix, windows))]
fn read_target_bytes(
    store: &dyn ObjectStore,
    target: &kide::folder::plan::Target,
) -> kide::Result<Vec<u8>> {
    if target.kind.is_none() {
        return Err(kide::Error::Invalid("target is a tombstone".into()));
    }
    let rec = kide::load::record(store, &target.version)?;
    kide::load::read_content(store, &rec.root)
}

/// Helper re-exported for verifying standalone snapshots without a full Kide folder.
pub fn verify_standalone_snapshot(
    create_bytes: &[u8],
    access_bytes: &[Vec<u8>],
    known_snapshots: &BTreeMap<Hash, SnapshotRecord>,
    snapshot_bytes: &[u8],
) -> crate::error::Result<SnapshotRecord> {
    let create = CreateEvent::decode_verified(create_bytes)?;
    let space_id = SpaceId(h(create_bytes));
    let mut events = BTreeMap::new();
    for b in access_bytes {
        let ev = AccessEvent::decode_verified(b)?;
        events.insert(h(b), ev);
    }
    let rec = SnapshotRecord::decode_verified(snapshot_bytes)?;
    verify_snapshot_authorization(
        &rec,
        &create,
        &events,
        known_snapshots,
        &crate::dag::NoResolver,
    )?;
    // Ensure evaluation succeeds cleanly.
    let _ = evaluate_space(space_id, &create, &events, &crate::dag::NoResolver)?;
    let _ = evaluate_access(
        &Actor::Peer {
            key: rec.author,
            in_everyone_scope: true,
        },
        &evaluate_space(space_id, &create, &events, &crate::dag::NoResolver)?,
        &crate::dag::NoResolver,
    );
    Ok(rec)
}
