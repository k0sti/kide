//! Access-rules DAG evaluation, causal authorization, deterministic concurrent
//! conflict convergence, parent-admin recovery, cycle-safe inheritance, name
//! resolution and K1 snapshot authorization.

use crate::error::{Error, Result, denied, invalid};
use crate::format::{AccessEvent, CreateEvent};
use crate::types::{
    Access, AccessView, Actor, AuditEntry, GuestGrant, IdentityId, Level, MemberEntry, NameBinding,
    Role, RuleOp, SigningMode, SnapshotRecord, SpaceId, SpaceInfo, Subject, SyncMode, SyncPolicy,
};
use kide::auth::PeerKey;
use kide::hash::Hash;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Maximum depth for nested group / parent / `MembersOf` resolution (cycle guard).
pub const MAX_RESOLUTION_DEPTH: usize = 16;

/// Read-only view of a Space's raw verified creation and access events.
pub struct RawSpace<'a> {
    pub create: &'a CreateEvent,
    pub events: &'a BTreeMap<Hash, AccessEvent>,
}

/// Resolves related Spaces (parents, owning groups, `MembersOf` guest targets).
pub trait SpaceResolver {
    fn raw_space(&self, id: &SpaceId) -> Option<RawSpace<'_>>;
}

/// Empty resolver for standalone root Spaces with no external group/parent refs.
pub struct NoResolver;

impl SpaceResolver for NoResolver {
    fn raw_space(&self, _id: &SpaceId) -> Option<RawSpace<'_>> {
        None
    }
}

/// Evaluated deterministic state of a Space's access-rules DAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedSpace {
    pub id: SpaceId,
    pub owner: IdentityId,
    pub creator: PeerKey,
    pub is_group: bool,
    pub parent: Option<SpaceId>,
    pub explicit_access: bool,
    pub members: BTreeMap<PeerKey, (Role, BTreeMap<String, String>)>,
    pub guests: BTreeMap<Subject, (Level, BTreeSet<String>)>,
    pub everyone_level: Level,
    pub everyone_caps: BTreeSet<String>,
    pub public_read: bool,
    pub signing_mode: SigningMode,
    pub sync_policy: SyncPolicy,
    pub name: Option<NameBinding>,
    pub app_meta: BTreeMap<String, String>,
    pub audit: Vec<AuditEntry>,
    pub valid_events: BTreeSet<Hash>,
    pub rejected_events: BTreeMap<Hash, String>,
    pub heads: BTreeSet<Hash>,
}

impl EvaluatedSpace {
    pub fn to_info(&self) -> SpaceInfo {
        SpaceInfo {
            id: self.id,
            owner: self.owner,
            parent: self.parent,
            name: self.name.clone(),
            signing_mode: self.signing_mode,
            explicit_access: self.explicit_access,
            public_read: self.public_read,
            everyone_level: self.everyone_level,
            app_meta: self.app_meta.clone(),
        }
    }

    pub fn to_access_view(&self) -> AccessView {
        let members = self
            .members
            .iter()
            .map(|(key, (role, meta))| MemberEntry {
                key: *key,
                role: *role,
                meta: meta.clone(),
            })
            .collect();
        let guests = self
            .guests
            .iter()
            .map(|(subject, (level, app_caps))| GuestGrant {
                subject: *subject,
                level: *level,
                app_caps: app_caps.clone(),
            })
            .collect();
        AccessView {
            space: self.id,
            explicit_access: self.explicit_access,
            members,
            guests,
            everyone_level: self.everyone_level,
            everyone_caps: self.everyone_caps.clone(),
            public_read: self.public_read,
            audit: self.audit.clone(),
            heads: self.heads.clone(),
        }
    }
}

/// Evaluates the full DAG of `space_id`, filtering out any causally invalid events.
pub fn evaluate_space(
    space_id: SpaceId,
    create: &CreateEvent,
    events: &BTreeMap<Hash, AccessEvent>,
    resolver: &dyn SpaceResolver,
) -> Result<EvaluatedSpace> {
    let mut visited = BTreeSet::new();
    evaluate_space_inner(space_id, create, events, resolver, &mut visited, 0, None)
}

/// Evaluates a Space at a specific causal frontier (`access_heads`).
pub fn evaluate_space_at(
    space_id: SpaceId,
    create: &CreateEvent,
    events: &BTreeMap<Hash, AccessEvent>,
    heads: &[Hash],
    resolver: &dyn SpaceResolver,
) -> Result<EvaluatedSpace> {
    let full = evaluate_space(space_id, create, events, resolver)?;
    for h in heads {
        if !full.valid_events.contains(h) {
            return invalid(format!("unknown or invalid access head {}", h.to_hex()));
        }
    }
    let subset = ancestor_closure(heads, events, &full.valid_events);
    let mut visited = BTreeSet::new();
    evaluate_space_inner(
        space_id,
        create,
        events,
        resolver,
        &mut visited,
        0,
        Some(&subset),
    )
}

fn evaluate_space_inner(
    space_id: SpaceId,
    create: &CreateEvent,
    events: &BTreeMap<Hash, AccessEvent>,
    resolver: &dyn SpaceResolver,
    visited: &mut BTreeSet<SpaceId>,
    depth: usize,
    restrict: Option<&BTreeSet<Hash>>,
) -> Result<EvaluatedSpace> {
    if depth > MAX_RESOLUTION_DEPTH || !visited.insert(space_id) {
        return Err(Error::Invalid(
            "space resolution cycle or depth exceeded".into(),
        ));
    }

    // Topological ordering over well-formed events for this Space.
    let order = topo_order(space_id, events, restrict);
    let mut valid = BTreeSet::new();
    let mut rejected = BTreeMap::new();

    // Mark events skipped by topo_order (wrong space, missing parent, cycle).
    for (id, ev) in events {
        if let Some(allowed) = restrict
            && !allowed.contains(id)
        {
            continue;
        }
        if !order.contains(id) {
            let reason = if ev.space != space_id {
                "event space id mismatch"
            } else {
                "missing parent or parent cycle"
            };
            rejected.insert(*id, reason.to_string());
        }
    }

    for id in order {
        let Some(ev) = events.get(&id) else {
            continue;
        };
        if !ev.parents.iter().all(|p| valid.contains(p)) {
            rejected.insert(id, "parent event was rejected".into());
            continue;
        }
        let before_set = ancestor_closure(&ev.parents, events, &valid);
        let before = fold_subset(space_id, create, events, &before_set);

        if let Err(reason) = authorize_event(&before, ev, resolver, visited, depth) {
            rejected.insert(id, reason);
            continue;
        }
        valid.insert(id);
    }

    let mut evaluated = fold_subset(space_id, create, events, &valid);
    evaluated.rejected_events = rejected;
    visited.remove(&space_id);
    Ok(evaluated)
}

fn authorize_event(
    before: &EvaluatedSpace,
    ev: &AccessEvent,
    resolver: &dyn SpaceResolver,
    visited: &mut BTreeSet<SpaceId>,
    depth: usize,
) -> std::result::Result<(), String> {
    match &ev.op {
        RuleOp::AdminRecover { .. } => {
            if is_ancestor_admin(before.parent, &ev.signer, resolver, visited, depth + 1) {
                Ok(())
            } else {
                Err("admin_recover requires an Admin of an ancestor Space".into())
            }
        }
        _ => {
            if !is_admin_in_state(before, &ev.signer, resolver, visited, depth + 1) {
                return Err("signer is not an Admin in parent access state".into());
            }
            // Single-event last-admin invariant on an explicit member list.
            if before.explicit_access {
                let removes_admin = match &ev.op {
                    RuleOp::MemberRemove { key } => Some(*key),
                    RuleOp::RoleSet { key, role } if *role != Role::Admin => Some(*key),
                    _ => None,
                };
                if let Some(target) = removes_admin {
                    let admin_count = before
                        .members
                        .values()
                        .filter(|(r, _)| *r == Role::Admin)
                        .count();
                    let target_is_admin = before
                        .members
                        .get(&target)
                        .is_some_and(|(r, _)| *r == Role::Admin);
                    if target_is_admin && admin_count <= 1 {
                        return Err("cannot remove or demote the last admin".into());
                    }
                }
            }
            // Prevent self-parenting.
            if let RuleOp::SetParent(Some(p)) = ev.op
                && p == before.id
            {
                return Err("space cannot be its own parent".into());
            }
            Ok(())
        }
    }
}

fn is_ancestor_admin(
    mut parent: Option<SpaceId>,
    key: &PeerKey,
    resolver: &dyn SpaceResolver,
    visited: &mut BTreeSet<SpaceId>,
    depth: usize,
) -> bool {
    let mut hops = 0;
    while let Some(pid) = parent {
        if depth + hops > MAX_RESOLUTION_DEPTH || visited.contains(&pid) {
            return false;
        }
        let Some(raw) = resolver.raw_space(&pid) else {
            return false;
        };
        let Ok(peval) = evaluate_space_inner(
            pid,
            raw.create,
            raw.events,
            resolver,
            visited,
            depth + hops,
            None,
        ) else {
            return false;
        };
        if is_admin_in_state(&peval, key, resolver, visited, depth + hops + 1) {
            return true;
        }
        parent = peval.parent;
        hops += 1;
    }
    false
}

fn is_admin_in_state(
    state: &EvaluatedSpace,
    key: &PeerKey,
    resolver: &dyn SpaceResolver,
    visited: &mut BTreeSet<SpaceId>,
    depth: usize,
) -> bool {
    member_role_in_state(state, key, resolver, visited, depth) == Some(Role::Admin)
}

fn member_role_in_state(
    state: &EvaluatedSpace,
    key: &PeerKey,
    resolver: &dyn SpaceResolver,
    visited: &mut BTreeSet<SpaceId>,
    depth: usize,
) -> Option<Role> {
    if depth > MAX_RESOLUTION_DEPTH {
        return None;
    }
    if state.explicit_access || state.is_group {
        return state.members.get(key).map(|(r, _)| *r);
    }
    if let Some(pid) = state.parent {
        if visited.contains(&pid) {
            return None;
        }
        if let Some(raw) = resolver.raw_space(&pid) {
            let peval = evaluate_space_inner(
                pid,
                raw.create,
                raw.events,
                resolver,
                visited,
                depth + 1,
                None,
            )
            .ok()?;
            return member_role_in_state(&peval, key, resolver, visited, depth + 1);
        }
        // When a guest peer holds only a child Space (no access to parent),
        // fall back to trusting the Space's own signed create.event signer as Admin.
        return (*key == state.creator).then_some(Role::Admin);
    }
    match state.owner {
        IdentityId::Key(owner_key) => (owner_key == *key).then_some(Role::Admin),
        IdentityId::Group(group_hash) => {
            let gid = SpaceId(group_hash);
            if visited.contains(&gid) {
                return None;
            }
            let raw = resolver.raw_space(&gid)?;
            let geval = evaluate_space_inner(
                gid,
                raw.create,
                raw.events,
                resolver,
                visited,
                depth + 1,
                None,
            )
            .ok()?;
            geval.members.get(key).map(|(r, _)| *r)
        }
    }
}

/// Evaluates effective `Access` for `actor` on `state`.
pub fn evaluate_access(
    actor: &Actor,
    state: &EvaluatedSpace,
    resolver: &dyn SpaceResolver,
) -> Access {
    let mut visited = BTreeSet::new();
    visited.insert(state.id);
    evaluate_access_inner(actor, state, resolver, &mut visited, 0)
}

fn evaluate_access_inner(
    actor: &Actor,
    state: &EvaluatedSpace,
    resolver: &dyn SpaceResolver,
    visited: &mut BTreeSet<SpaceId>,
    depth: usize,
) -> Access {
    if depth > MAX_RESOLUTION_DEPTH {
        return Access::default();
    }
    match actor {
        Actor::Public => {
            if state.public_read {
                Access {
                    level: Level::View,
                    via_public: true,
                    ..Access::default()
                }
            } else {
                Access::default()
            }
        }
        Actor::Peer {
            key,
            in_everyone_scope,
        } => {
            if let Some(role) = member_role_in_state(state, key, resolver, visited, depth + 1) {
                let mut app_caps = BTreeSet::new();
                if *in_everyone_scope && state.everyone_level > Level::None {
                    app_caps.extend(state.everyone_caps.iter().cloned());
                }
                return Access {
                    level: role.level(),
                    role: Some(role),
                    app_caps,
                    ..Access::default()
                };
            }

            let mut best = Access::default();

            // Guest grants (direct key, group identity, or dynamic MembersOf another Space).
            for (subject, (glevel, gcaps)) in &state.guests {
                if subject_matches(subject, key, resolver, visited, depth + 1)
                    && *glevel > best.level
                {
                    best = Access {
                        level: *glevel,
                        is_guest: true,
                        app_caps: gcaps.clone(),
                        ..Access::default()
                    };
                } else if subject_matches(subject, key, resolver, visited, depth + 1)
                    && *glevel == best.level
                    && best.is_guest
                {
                    best.app_caps.extend(gcaps.iter().cloned());
                }
            }

            // Everyone scope (known reachable peers only).
            if *in_everyone_scope && state.everyone_level > best.level {
                best = Access {
                    level: state.everyone_level,
                    via_everyone: true,
                    app_caps: state.everyone_caps.clone(),
                    ..Access::default()
                };
            } else if *in_everyone_scope
                && state.everyone_level == best.level
                && state.everyone_level > Level::None
            {
                best.app_caps.extend(state.everyone_caps.iter().cloned());
            }

            // Public read-only fallback.
            if state.public_read && best.level == Level::None {
                best = Access {
                    level: Level::View,
                    via_public: true,
                    ..Access::default()
                };
            }

            // Parent-admin oversight on excluded explicit children.
            if best.level == Level::None
                && state.explicit_access
                && is_ancestor_admin(state.parent, key, resolver, visited, depth + 1)
            {
                best.oversee_only = true;
            }
            best
        }
    }
}

fn subject_matches(
    subject: &Subject,
    key: &PeerKey,
    resolver: &dyn SpaceResolver,
    visited: &mut BTreeSet<SpaceId>,
    depth: usize,
) -> bool {
    if depth > MAX_RESOLUTION_DEPTH {
        return false;
    }
    match subject {
        Subject::Identity(IdentityId::Key(k)) => k == key,
        Subject::Identity(IdentityId::Group(g)) => {
            let sid = SpaceId(*g);
            if visited.contains(&sid) {
                return false;
            }
            let Some(raw) = resolver.raw_space(&sid) else {
                return false;
            };
            let Ok(eval) = evaluate_space_inner(
                sid,
                raw.create,
                raw.events,
                resolver,
                visited,
                depth + 1,
                None,
            ) else {
                return false;
            };
            member_role_in_state(&eval, key, resolver, visited, depth + 1).is_some()
        }
        Subject::MembersOf(sid) => {
            if visited.contains(sid) {
                return false;
            }
            let Some(raw) = resolver.raw_space(sid) else {
                return false;
            };
            let Ok(eval) = evaluate_space_inner(
                *sid,
                raw.create,
                raw.events,
                resolver,
                visited,
                depth + 1,
                None,
            ) else {
                return false;
            };
            member_role_in_state(&eval, key, resolver, visited, depth + 1).is_some()
        }
    }
}

/// Checks whether a K1 `SnapshotRecord` is causally authorized against the
/// Space's access-rules DAG and previous snapshot lineage.
pub fn verify_snapshot_authorization(
    rec: &SnapshotRecord,
    create: &CreateEvent,
    events: &BTreeMap<Hash, AccessEvent>,
    known_snapshots: &BTreeMap<Hash, SnapshotRecord>,
    resolver: &dyn SpaceResolver,
) -> Result<()> {
    let space_id = SpaceId(create.id()?);
    if rec.space != space_id {
        return denied("snapshot space id mismatch");
    }
    let full = evaluate_space(space_id, create, events, resolver)?;

    // Every cited access head must be a valid event in the Space's access DAG.
    for ah in &rec.access_heads {
        if !full.valid_events.contains(ah) {
            return denied(format!(
                "snapshot cites unknown/invalid access head {}",
                ah.to_hex()
            ));
        }
    }

    // Monotone access knowledge along snapshot parents: a child snapshot cannot
    // rewind `access_heads` to hide a revocation already known by a parent snapshot.
    let rec_anc = ancestor_closure(&rec.access_heads, events, &full.valid_events);
    for parent_snap_id in &rec.parents {
        if let Some(parent_snap) = known_snapshots.get(parent_snap_id) {
            for pah in &parent_snap.access_heads {
                if !rec_anc.contains(pah) {
                    return denied(
                        "snapshot rewinds access_heads behind a parent snapshot's access state",
                    );
                }
            }
        }
    }

    let state_at = evaluate_space_at(space_id, create, events, &rec.access_heads, resolver)?;
    let actor = Actor::Peer {
        key: rec.author,
        in_everyone_scope: true,
    };
    let access = evaluate_access(&actor, &state_at, resolver);
    if !access.can_write() {
        return denied("snapshot author did not have write permission at access_heads");
    }
    Ok(())
}

/// Checks if `name` resolves to `state` at unix time `now` (including rename grace window).
pub fn matches_name(state: &EvaluatedSpace, name: &str, now: u64) -> bool {
    let Some(binding) = &state.name else {
        return false;
    };
    if binding.name == name {
        return true;
    }
    if binding.previous.as_deref() == Some(name) {
        return binding.grace_until.is_none_or(|until| now <= until);
    }
    false
}

/// Folds a causally valid subset `valid` deterministically using antichain
/// (maximal-event) conflict resolution.
fn fold_subset(
    space_id: SpaceId,
    create: &CreateEvent,
    events: &BTreeMap<Hash, AccessEvent>,
    valid: &BTreeSet<Hash>,
) -> EvaluatedSpace {
    let owner = if create.is_group {
        IdentityId::Group(space_id.0)
    } else {
        create.owner.unwrap_or(IdentityId::Group(space_id.0))
    };

    // Precompute ancestors for every valid event so antichain checks are fast.
    let anc_map = build_ancestor_map(events, valid);

    // 1. Access mode: explicit beats concurrent inherit; groups are always explicit.
    let mode_events = maximal_events(valid, events, &anc_map, |op| {
        matches!(op, RuleOp::SetAccessMode { .. })
    });
    let explicit_access = if create.is_group {
        true
    } else if mode_events.is_empty() {
        false
    } else {
        mode_events
            .iter()
            .any(|id| matches!(events[id].op, RuleOp::SetAccessMode { explicit: true }))
    };

    // 2. Members: group founding admins seed baseline; per-key maximal events decide.
    let mut all_keys: BTreeSet<PeerKey> = create.admins.iter().copied().collect();
    for id in valid {
        match &events[id].op {
            RuleOp::MemberAdd { key, .. }
            | RuleOp::MemberRemove { key }
            | RuleOp::RoleSet { key, .. } => {
                all_keys.insert(*key);
            }
            RuleOp::AdminRecover { .. } => {
                all_keys.insert(events[id].signer);
            }
            RuleOp::SetAccessMode { explicit: true } => {
                all_keys.insert(events[id].signer);
            }
            _ => {}
        }
    }

    let mut members: BTreeMap<PeerKey, (Role, BTreeMap<String, String>)> = BTreeMap::new();
    for key in all_keys {
        let affecting = maximal_events(valid, events, &anc_map, |op| match op {
            RuleOp::MemberAdd { key: k, .. }
            | RuleOp::MemberRemove { key: k }
            | RuleOp::RoleSet { key: k, .. } => *k == key,
            RuleOp::AdminRecover { .. } => false,
            _ => false,
        });
        // Include AdminRecover and SetAccessMode(explicit=true) signed by `key`
        // as Admin grants in the same antichain so flipping to explicit never drops
        // the admin who flipped it (while still allowing later removal/demotion).
        let mut combined: Vec<Hash> = affecting;
        for id in valid {
            if events[id].signer == key
                && matches!(
                    events[id].op,
                    RuleOp::AdminRecover { .. } | RuleOp::SetAccessMode { explicit: true }
                )
            {
                combined.push(*id);
            }
        }
        let max_ids = keep_maximal(&combined, &anc_map);

        if max_ids.is_empty() {
            // Seeded from founding group admins if present.
            if create.is_group && create.admins.contains(&key) {
                members.insert(key, (Role::Admin, BTreeMap::new()));
            }
            continue;
        }
        // Removal beats any concurrent addition or role change.
        if max_ids
            .iter()
            .any(|id| matches!(events[id].op, RuleOp::MemberRemove { .. }))
        {
            continue;
        }
        // Lower privilege wins on concurrent role conflict.
        let mut role = Role::Admin;
        let mut meta = BTreeMap::new();
        for id in &max_ids {
            match &events[id].op {
                RuleOp::MemberAdd {
                    role: r, meta: m, ..
                } => {
                    role = role.min(*r);
                    for (mk, mv) in m {
                        meta.entry(mk.clone()).or_insert_with(|| mv.clone());
                    }
                }
                RuleOp::RoleSet { role: r, .. } => {
                    role = role.min(*r);
                }
                RuleOp::AdminRecover { .. } | RuleOp::SetAccessMode { explicit: true } => {
                    role = role.min(Role::Admin);
                }
                _ => {}
            }
        }
        members.insert(key, (role, meta));
    }

    // Concurrent last-admin mutual removal tie-breaker: if explicit_access has 0 admins,
    // retain the lexicographically smallest PeerKey that was removed/demoted concurrently.
    if explicit_access && !members.values().any(|(r, _)| *r == Role::Admin) {
        let mut candidates: BTreeSet<PeerKey> = create.admins.iter().copied().collect();
        for id in valid {
            match &events[id].op {
                RuleOp::MemberRemove { key } | RuleOp::RoleSet { key, .. } => {
                    candidates.insert(*key);
                }
                RuleOp::MemberAdd {
                    key,
                    role: Role::Admin,
                    ..
                } => {
                    candidates.insert(*key);
                }
                RuleOp::AdminRecover { .. } => {
                    candidates.insert(events[id].signer);
                }
                _ => {}
            }
        }
        if let Some(&survivor) = candidates.iter().next() {
            members.insert(survivor, (Role::Admin, BTreeMap::new()));
        }
    }

    // 3. Guests: removal beats addition; lower level wins.
    let mut guest_subjects = BTreeSet::new();
    for id in valid {
        match &events[id].op {
            RuleOp::GuestSet { subject, .. } | RuleOp::GuestRemove { subject } => {
                guest_subjects.insert(*subject);
            }
            _ => {}
        }
    }
    let mut guests = BTreeMap::new();
    for subj in guest_subjects {
        let max_ids = maximal_events(valid, events, &anc_map, |op| match op {
            RuleOp::GuestSet { subject, .. } | RuleOp::GuestRemove { subject } => *subject == subj,
            _ => false,
        });
        if max_ids
            .iter()
            .any(|id| matches!(events[id].op, RuleOp::GuestRemove { .. }))
        {
            continue;
        }
        let mut level = Level::Edit;
        let mut caps: Option<BTreeSet<String>> = None;
        for id in &max_ids {
            if let RuleOp::GuestSet {
                level: l, app_caps, ..
            } = &events[id].op
            {
                level = level.min(*l);
                caps = Some(match caps {
                    None => app_caps.clone(),
                    Some(prev) => prev.intersection(app_caps).cloned().collect(),
                });
            }
        }
        if !max_ids.is_empty() {
            guests.insert(subj, (level, caps.unwrap_or_default()));
        }
    }

    // 4. Everyone: lowest level wins; caps intersect.
    let ev_ids = maximal_events(valid, events, &anc_map, |op| {
        matches!(op, RuleOp::SetEveryone { .. })
    });
    let (everyone_level, everyone_caps) = if ev_ids.is_empty() {
        (Level::None, BTreeSet::new())
    } else {
        let mut lvl = Level::Edit;
        let mut caps: Option<BTreeSet<String>> = None;
        for id in &ev_ids {
            if let RuleOp::SetEveryone { level, app_caps } = &events[id].op {
                lvl = lvl.min(*level);
                caps = Some(match caps {
                    None => app_caps.clone(),
                    Some(prev) => prev.intersection(app_caps).cloned().collect(),
                });
            }
        }
        (lvl, caps.unwrap_or_default())
    };

    // 5. Public: false beats concurrent true.
    let pub_ids = maximal_events(valid, events, &anc_map, |op| {
        matches!(op, RuleOp::SetPublic { .. })
    });
    let public_read = !pub_ids.is_empty()
        && pub_ids
            .iter()
            .all(|id| matches!(events[id].op, RuleOp::SetPublic { read_only: true }));

    // 6. Signing mode: Signed beats concurrent Anonymous.
    let sig_ids = maximal_events(valid, events, &anc_map, |op| {
        matches!(op, RuleOp::SetSigningMode(_))
    });
    let signing_mode = if sig_ids.is_empty()
        || sig_ids
            .iter()
            .any(|id| matches!(events[id].op, RuleOp::SetSigningMode(SigningMode::Signed)))
    {
        SigningMode::Signed
    } else {
        SigningMode::Anonymous
    };

    // 7. Parent: latest (at, hash) among maximal parent_set events.
    let par_ids = maximal_events(valid, events, &anc_map, |op| {
        matches!(op, RuleOp::SetParent(_))
    });
    let parent = if par_ids.is_empty() {
        create.parent
    } else {
        par_ids
            .iter()
            .max_by_key(|id| (events[id].at, **id))
            .and_then(|id| match events[id].op {
                RuleOp::SetParent(p) => p,
                _ => None,
            })
    };

    // 8. Sync policy: concurrent merge narrows mode & sets members_only if any requires it.
    let sync_ids = maximal_events(valid, events, &anc_map, |op| {
        matches!(op, RuleOp::SetSyncPolicy(_))
    });
    let sync_policy = if sync_ids.is_empty() {
        SyncPolicy::default()
    } else {
        let mut mode = SyncMode::All;
        let mut members_only = false;
        let mut sorted_sync = sync_ids.clone();
        sorted_sync.sort_by_key(|id| (events[id].at, *id));
        let mut rules = Vec::new();
        for id in &sorted_sync {
            if let RuleOp::SetSyncPolicy(p) = &events[id].op {
                mode = narrower_sync_mode(mode, p.mode);
                members_only |= p.members_only;
                rules.extend(p.rules.iter().cloned());
            }
        }
        SyncPolicy {
            mode,
            members_only,
            rules,
        }
    };

    // 9. Name claim: latest (at, hash) among maximal NameClaim events.
    let name_ids = maximal_events(valid, events, &anc_map, |op| {
        matches!(op, RuleOp::NameClaim { .. })
    });
    let name = name_ids
        .iter()
        .max_by_key(|id| (events[id].at, **id))
        .and_then(|id| match &events[id].op {
            RuleOp::NameClaim {
                name,
                previous,
                grace_until,
            } => Some(NameBinding {
                name: name.clone(),
                previous: previous.clone(),
                grace_until: *grace_until,
                at: events[id].at,
                event: *id,
            }),
            _ => None,
        });

    // 10. App metadata: removal beats concurrent set; smallest hash tie-breaker.
    let mut meta_keys = BTreeSet::new();
    for id in valid {
        if let RuleOp::SetAppMeta { key, .. } = &events[id].op {
            meta_keys.insert(key.clone());
        }
    }
    let mut app_meta = BTreeMap::new();
    for mk in meta_keys {
        let max_ids = maximal_events(
            valid,
            events,
            &anc_map,
            |op| matches!(op, RuleOp::SetAppMeta { key, .. } if *key == mk),
        );
        if max_ids
            .iter()
            .any(|id| matches!(events[id].op, RuleOp::SetAppMeta { value: None, .. }))
        {
            continue;
        }
        if let Some(id) = max_ids.iter().min()
            && let RuleOp::SetAppMeta {
                value: Some(val), ..
            } = &events[id].op
        {
            app_meta.insert(mk, val.clone());
        }
    }

    // 11. Permanent audit log of AdminRecover events.
    let mut audit: Vec<AuditEntry> = valid
        .iter()
        .filter_map(|id| match &events[id].op {
            RuleOp::AdminRecover { reason } => Some(AuditEntry {
                event: *id,
                at: events[id].at,
                signer: events[id].signer,
                kind: "admin_recover".into(),
                detail: reason.clone(),
            }),
            _ => None,
        })
        .collect();
    audit.sort_by_key(|a| (a.at, a.event));

    // DAG heads = valid events not referenced as a parent by any other valid event.
    let mut referenced = BTreeSet::new();
    for id in valid {
        for p in &events[id].parents {
            referenced.insert(*p);
        }
    }
    let heads: BTreeSet<Hash> = valid
        .iter()
        .filter(|id| !referenced.contains(*id))
        .copied()
        .collect();

    EvaluatedSpace {
        id: space_id,
        owner,
        creator: create.signer,
        is_group: create.is_group,
        parent,
        explicit_access,
        members,
        guests,
        everyone_level,
        everyone_caps,
        public_read,
        signing_mode,
        sync_policy,
        name,
        app_meta,
        audit,
        valid_events: valid.clone(),
        rejected_events: BTreeMap::new(),
        heads,
    }
}

pub(crate) fn narrower_sync_mode(a: SyncMode, b: SyncMode) -> SyncMode {
    match (a, b) {
        (SyncMode::Manual, _) | (_, SyncMode::Manual) => SyncMode::Manual,
        (SyncMode::Small { max_bytes: x }, SyncMode::Small { max_bytes: y }) => SyncMode::Small {
            max_bytes: x.min(y),
        },
        (SyncMode::Small { max_bytes }, SyncMode::All)
        | (SyncMode::All, SyncMode::Small { max_bytes }) => SyncMode::Small { max_bytes },
        (SyncMode::All, SyncMode::All) => SyncMode::All,
    }
}

fn topo_order(
    space_id: SpaceId,
    events: &BTreeMap<Hash, AccessEvent>,
    restrict: Option<&BTreeSet<Hash>>,
) -> Vec<Hash> {
    let mut in_deg: BTreeMap<Hash, usize> = BTreeMap::new();
    let mut children: BTreeMap<Hash, Vec<Hash>> = BTreeMap::new();
    for (id, ev) in events {
        if let Some(allowed) = restrict
            && !allowed.contains(id)
        {
            continue;
        }
        if ev.space != space_id {
            continue;
        }
        let all_parents_exist = ev.parents.iter().all(|p| {
            events.get(p).is_some_and(|pe| pe.space == space_id)
                && restrict.is_none_or(|allowed| allowed.contains(p))
        });
        if !all_parents_exist {
            continue;
        }
        in_deg.insert(*id, ev.parents.len());
        for p in &ev.parents {
            children.entry(*p).or_default().push(*id);
        }
    }
    let mut ready: BTreeSet<Hash> = in_deg
        .iter()
        .filter(|(_, d)| **d == 0)
        .map(|(id, _)| *id)
        .collect();
    let mut order = Vec::with_capacity(in_deg.len());
    while let Some(id) = ready.pop_first() {
        order.push(id);
        if let Some(cs) = children.get(&id) {
            for c in cs {
                if let Some(d) = in_deg.get_mut(c) {
                    *d = d.saturating_sub(1);
                    if *d == 0 {
                        ready.insert(*c);
                    }
                }
            }
        }
    }
    order
}

fn ancestor_closure(
    starts: &[Hash],
    events: &BTreeMap<Hash, AccessEvent>,
    valid: &BTreeSet<Hash>,
) -> BTreeSet<Hash> {
    let mut out = BTreeSet::new();
    let mut queue: VecDeque<Hash> = starts.iter().copied().collect();
    while let Some(id) = queue.pop_front() {
        if !valid.contains(&id) || !out.insert(id) {
            continue;
        }
        if let Some(ev) = events.get(&id) {
            for p in &ev.parents {
                queue.push_back(*p);
            }
        }
    }
    out
}

fn build_ancestor_map(
    events: &BTreeMap<Hash, AccessEvent>,
    valid: &BTreeSet<Hash>,
) -> BTreeMap<Hash, BTreeSet<Hash>> {
    let mut map = BTreeMap::new();
    for id in valid {
        map.insert(*id, ancestor_closure(&[*id], events, valid));
    }
    map
}

fn maximal_events(
    valid: &BTreeSet<Hash>,
    events: &BTreeMap<Hash, AccessEvent>,
    anc_map: &BTreeMap<Hash, BTreeSet<Hash>>,
    pred: impl Fn(&RuleOp) -> bool,
) -> Vec<Hash> {
    let matching: Vec<Hash> = valid
        .iter()
        .filter(|id| pred(&events[id].op))
        .copied()
        .collect();
    keep_maximal(&matching, anc_map)
}

fn keep_maximal(ids: &[Hash], anc_map: &BTreeMap<Hash, BTreeSet<Hash>>) -> Vec<Hash> {
    ids.iter()
        .filter(|&&a| {
            !ids.iter()
                .any(|&b| b != a && anc_map.get(&b).is_some_and(|anc| anc.contains(&a)))
        })
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KeySigner, Signer};
    use kide::hash::h;

    fn signer(seed: u8) -> KeySigner {
        KeySigner::from_bytes(&h(&[seed]).0).unwrap()
    }

    struct MapResolver {
        spaces: BTreeMap<SpaceId, (CreateEvent, BTreeMap<Hash, AccessEvent>)>,
    }

    impl SpaceResolver for MapResolver {
        fn raw_space(&self, id: &SpaceId) -> Option<RawSpace<'_>> {
            self.spaces
                .get(id)
                .map(|(create, events)| RawSpace { create, events })
        }
    }

    #[test]
    fn concurrent_remove_beats_add_and_lower_role_wins() {
        let a = signer(1);
        let b = signer(2);
        let c = signer(3);
        let (create, _, gid) =
            CreateEvent::sign_group(vec![a.public_key(), b.public_key()], None, [1; 16], 1, &a)
                .unwrap();
        let sid = SpaceId(gid);
        let mut events = BTreeMap::new();

        // A adds C as Editor; concurrently B removes C.
        let (e1, _, id1) = AccessEvent::sign(
            sid,
            vec![],
            10,
            RuleOp::MemberAdd {
                key: c.public_key(),
                role: Role::Editor,
                meta: BTreeMap::new(),
            },
            &a,
        )
        .unwrap();
        let (e2, _, id2) = AccessEvent::sign(
            sid,
            vec![],
            10,
            RuleOp::MemberRemove {
                key: c.public_key(),
            },
            &b,
        )
        .unwrap();
        events.insert(id1, e1);
        events.insert(id2, e2);

        let eval = evaluate_space(sid, &create, &events, &NoResolver).unwrap();
        assert!(!eval.members.contains_key(&c.public_key()));

        // Re-adding C after both heads succeeds; concurrent Editor vs Viewer → Viewer wins.
        let (e3, _, id3) = AccessEvent::sign(
            sid,
            vec![id1, id2],
            20,
            RuleOp::MemberAdd {
                key: c.public_key(),
                role: Role::Editor,
                meta: BTreeMap::new(),
            },
            &a,
        )
        .unwrap();
        let (e4, _, id4) = AccessEvent::sign(
            sid,
            vec![id1, id2],
            20,
            RuleOp::MemberAdd {
                key: c.public_key(),
                role: Role::Viewer,
                meta: BTreeMap::new(),
            },
            &b,
        )
        .unwrap();
        events.insert(id3, e3);
        events.insert(id4, e4);
        let eval = evaluate_space(sid, &create, &events, &NoResolver).unwrap();
        assert_eq!(eval.members.get(&c.public_key()).unwrap().0, Role::Viewer);
    }

    #[test]
    fn mutual_last_admin_removal_converges_deterministically() {
        let a = signer(10);
        let b = signer(11);
        let (create, _, gid) =
            CreateEvent::sign_group(vec![a.public_key(), b.public_key()], None, [2; 16], 1, &a)
                .unwrap();
        let sid = SpaceId(gid);
        let mut events = BTreeMap::new();
        let (e1, _, id1) = AccessEvent::sign(
            sid,
            vec![],
            10,
            RuleOp::MemberRemove {
                key: b.public_key(),
            },
            &a,
        )
        .unwrap();
        let (e2, _, id2) = AccessEvent::sign(
            sid,
            vec![],
            10,
            RuleOp::MemberRemove {
                key: a.public_key(),
            },
            &b,
        )
        .unwrap();
        events.insert(id1, e1);
        events.insert(id2, e2);

        let eval = evaluate_space(sid, &create, &events, &NoResolver).unwrap();
        let smallest = a.public_key().min(b.public_key());
        assert_eq!(
            eval.members.get(&smallest).map(|(r, _)| *r),
            Some(Role::Admin)
        );
    }

    #[test]
    fn private_child_excludes_parent_admin_until_logged_recovery() {
        let a = signer(1);
        let b = signer(2);
        let c = signer(3);

        // Parent group: A, B admins; C editor.
        let (p_create, _, pid_h) =
            CreateEvent::sign_group(vec![a.public_key(), b.public_key()], None, [1; 16], 1, &a)
                .unwrap();
        let pid = SpaceId(pid_h);
        let mut p_events = BTreeMap::new();
        let (pe1, _, pid1) = AccessEvent::sign(
            pid,
            vec![],
            2,
            RuleOp::MemberAdd {
                key: c.public_key(),
                role: Role::Editor,
                meta: BTreeMap::new(),
            },
            &a,
        )
        .unwrap();
        p_events.insert(pid1, pe1);

        // Child Space owned by group, explicit access = [A: Admin, C: Editor].
        let (c_create, _, cid) =
            CreateEvent::sign_space(IdentityId::Group(pid_h), Some(pid), [2; 16], 3, &a).unwrap();
        let mut c_events = BTreeMap::new();
        let (ce1, _, cid1) =
            AccessEvent::sign(cid, vec![], 4, RuleOp::SetAccessMode { explicit: true }, &a)
                .unwrap();
        let (ce2, _, cid2) = AccessEvent::sign(
            cid,
            vec![cid1],
            5,
            RuleOp::MemberAdd {
                key: c.public_key(),
                role: Role::Editor,
                meta: BTreeMap::new(),
            },
            &a,
        )
        .unwrap();
        c_events.insert(cid1, ce1);
        c_events.insert(cid2, ce2);

        let mut res = MapResolver {
            spaces: BTreeMap::new(),
        };
        res.spaces.insert(pid, (p_create, p_events));
        res.spaces.insert(cid, (c_create.clone(), c_events.clone()));

        let eval = evaluate_space(cid, &c_create, &c_events, &res).unwrap();
        let b_access = evaluate_access(
            &Actor::Peer {
                key: b.public_key(),
                in_everyone_scope: false,
            },
            &eval,
            &res,
        );
        assert!(!b_access.can_read());
        assert!(b_access.oversee_only);

        // Non-admin C cannot run admin_recover.
        let (bad_rec, _, bad_id) = AccessEvent::sign(
            cid,
            vec![cid2],
            6,
            RuleOp::AdminRecover {
                reason: "spoof".into(),
            },
            &c,
        )
        .unwrap();
        c_events.insert(bad_id, bad_rec);
        let eval = evaluate_space(cid, &c_create, &c_events, &res).unwrap();
        assert!(eval.rejected_events.contains_key(&bad_id));

        // Parent admin B runs logged admin_recover.
        let (rec, _, rec_id) = AccessEvent::sign(
            cid,
            vec![cid2],
            7,
            RuleOp::AdminRecover {
                reason: "A lost key".into(),
            },
            &b,
        )
        .unwrap();
        c_events.insert(rec_id, rec);
        let eval = evaluate_space(cid, &c_create, &c_events, &res).unwrap();
        assert_eq!(eval.audit.len(), 1);
        assert_eq!(eval.audit[0].signer, b.public_key());
        let b_access = evaluate_access(
            &Actor::Peer {
                key: b.public_key(),
                in_everyone_scope: false,
            },
            &eval,
            &res,
        );
        assert!(b_access.is_admin());
    }

    #[test]
    fn guest_cycle_fails_closed() {
        let a = signer(1);
        let outsider = signer(9);
        let (c1, _, s1) =
            CreateEvent::sign_space(IdentityId::Key(a.public_key()), None, [1; 16], 1, &a).unwrap();
        let (c2, _, s2) =
            CreateEvent::sign_space(IdentityId::Key(a.public_key()), None, [2; 16], 1, &a).unwrap();

        let (e1, _, id1) = AccessEvent::sign(
            s1,
            vec![],
            2,
            RuleOp::GuestSet {
                subject: Subject::MembersOf(s2),
                level: Level::View,
                app_caps: BTreeSet::new(),
            },
            &a,
        )
        .unwrap();
        let (e2, _, id2) = AccessEvent::sign(
            s2,
            vec![],
            2,
            RuleOp::GuestSet {
                subject: Subject::MembersOf(s1),
                level: Level::View,
                app_caps: BTreeSet::new(),
            },
            &a,
        )
        .unwrap();

        let mut res = MapResolver {
            spaces: BTreeMap::new(),
        };
        res.spaces
            .insert(s1, (c1.clone(), BTreeMap::from([(id1, e1.clone())])));
        res.spaces.insert(s2, (c2, BTreeMap::from([(id2, e2)])));

        let eval = evaluate_space(s1, &c1, &BTreeMap::from([(id1, e1)]), &res).unwrap();
        let acc = evaluate_access(
            &Actor::Peer {
                key: outsider.public_key(),
                in_everyone_scope: false,
            },
            &eval,
            &res,
        );
        assert_eq!(acc.level, Level::None);
    }

    #[test]
    fn forged_non_admin_access_event_is_rejected() {
        let alice = signer(1);
        let mallory = signer(99);
        let (create, _, sid) = CreateEvent::sign_space(
            IdentityId::Key(alice.public_key()),
            None,
            [3; 16],
            1,
            &alice,
        )
        .unwrap();
        let (forged, _, fid) = AccessEvent::sign(
            sid,
            vec![],
            2,
            RuleOp::MemberAdd {
                key: mallory.public_key(),
                role: Role::Admin,
                meta: BTreeMap::new(),
            },
            &mallory,
        )
        .unwrap();
        let eval =
            evaluate_space(sid, &create, &BTreeMap::from([(fid, forged)]), &NoResolver).unwrap();
        assert!(eval.rejected_events.contains_key(&fid));
        assert!(!eval.members.contains_key(&mallory.public_key()));
    }
}
