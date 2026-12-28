//! Canonical plain-text encoding, decoding and signature verification for
//! `.kide-space/` files:
//! - `create.event` (Space or group creation; `SpaceId = H(raw_bytes)`)
//! - `access/<hash>.event` (admin-signed access/settings/sync DAG events)
//! - `snapshots/<hash>.sig` (signed change-set records; no content or names)

use crate::crypto::{Signer, device_of, domain_digest, verify_sig};
use crate::error::{Result, corrupt, invalid};
use crate::npub::{decode_npub, encode_npub};
use crate::types::{
    Heads, IdentityId, Level, Role, RuleOp, SigningMode, SnapshotRecord, SpaceId, Subject,
    SyncMode, SyncPolicy, SyncRule,
};
use kide::auth::PeerKey;
use kide::hash::{Hash, from_hex, h, to_hex};
use std::collections::{BTreeMap, BTreeSet};

const VERSION: &str = "3";

/// The most bytes of an event. It cites all heads, of its Space and of those
/// above, and someone may have made as many as a log takes.
pub const MAX_EVENT_BYTES: usize = 8 << 20;

/// The most bytes of what an event says, apart from what it cites.
pub(crate) const MAX_OP_BYTES: usize = 256 << 10;

/// The most admins a group begins with.
const MAX_ADMINS: usize = 4096;

/// The most bytes of a snapshot.
pub const MAX_SNAPSHOT_BYTES: usize = 16 << 20;

/// Signed `create.event` (either a Space or a founding group identity).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateEvent {
    pub is_group: bool,
    /// Who owns it, for good. A group belongs to the person who signs this.
    pub owner: IdentityId,
    /// A group's first admins besides its owner, sorted.
    pub admins: Vec<PeerKey>,
    pub parent: Option<SpaceId>,
    /// The owning group's access heads that make the signer its admin.
    pub context: Heads,
    pub nonce: [u8; 16],
    pub created_at: u64,
    /// Always a person's own key, never a device.
    pub signer: PeerKey,
    pub sig: [u8; 64],
}

impl CreateEvent {
    /// Signs a new Space creation event and returns `(event, canonical_bytes, space_id)`.
    pub fn sign_space(
        owner: IdentityId,
        parent: Option<SpaceId>,
        context: Heads,
        nonce: [u8; 16],
        created_at: u64,
        signer: &dyn Signer,
    ) -> Result<(Self, Vec<u8>, SpaceId)> {
        if device_of(signer).is_some() {
            return invalid("a Space is created with a person's own key");
        }
        let mut ev = CreateEvent {
            is_group: false,
            owner,
            admins: Vec::new(),
            parent,
            context,
            nonce,
            created_at,
            signer: signer.public_key(),
            sig: [0; 64],
        };
        let body = ev.encode_body()?;
        let digest = domain_digest("create", body.as_bytes())?;
        ev.sig = signer.sign(&digest)?;
        let bytes = ev.encode()?;
        let id = SpaceId(h(&bytes));
        Ok((ev, bytes, id))
    }

    /// Signs a new group-identity creation event (`kind = create_group`).
    /// The signer owns it; `admins` are its first admins besides them.
    pub fn sign_group(
        mut admins: Vec<PeerKey>,
        parent: Option<SpaceId>,
        nonce: [u8; 16],
        created_at: u64,
        signer: &dyn Signer,
    ) -> Result<(Self, Vec<u8>, Hash)> {
        if device_of(signer).is_some() {
            return invalid("a group is created with a person's own key");
        }
        let pk = signer.public_key();
        admins.sort();
        admins.dedup();
        admins.retain(|k| *k != pk);
        let mut ev = CreateEvent {
            is_group: true,
            owner: IdentityId::Key(pk),
            admins,
            parent,
            context: Heads::new(),
            nonce,
            created_at,
            signer: pk,
            sig: [0; 64],
        };
        let body = ev.encode_body()?;
        let digest = domain_digest("create_group", body.as_bytes())?;
        ev.sig = signer.sign(&digest)?;
        let bytes = ev.encode()?;
        let id = h(&bytes);
        Ok((ev, bytes, id))
    }

    /// Permanent hash of this signed creation event (`SpaceId` or `IdentityId::Group`).
    pub fn id(&self) -> Result<Hash> {
        Ok(h(&self.encode()?))
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut s = self.encode_body()?;
        s.push_str("sig = ");
        s.push_str(&to_hex(&self.sig));
        s.push('\n');
        Ok(s.into_bytes())
    }

    fn encode_body(&self) -> Result<String> {
        let mut out = String::new();
        out.push_str("v = 3\n");
        out.push_str(match self.is_group {
            true => "kind = create_group\n",
            false => "kind = create\n",
        });
        out.push_str("owner = ");
        out.push_str(&encode_identity(&self.owner));
        out.push('\n');
        let admins: BTreeSet<&PeerKey> = self.admins.iter().collect();
        for a in admins {
            out.push_str("admin = ");
            out.push_str(&encode_npub(a));
            out.push('\n');
        }
        out.push_str("parent = ");
        match self.parent {
            Some(p) => out.push_str(&p.to_hex()),
            None => out.push_str("none"),
        }
        out.push('\n');
        encode_heads(&mut out, "context", &self.context);
        out.push_str("nonce = ");
        out.push_str(&to_hex(&self.nonce));
        out.push('\n');
        out.push_str(&format!("created_at = {}\n", self.created_at));
        out.push_str("signer = ");
        out.push_str(&encode_npub(&self.signer));
        out.push('\n');
        Ok(out)
    }

    /// Decodes canonical bytes and verifies the BIP-340 signature.
    pub fn decode_verified(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_EVENT_BYTES {
            return invalid("the creation event is too large");
        }
        let (lines, body, sig) = parse_signed_lines(bytes)?;
        let mut idx = 0;
        expect_kv(&lines, &mut idx, "v", VERSION)?;
        let kind = next_value(&lines, &mut idx, "kind")?;
        let is_group = match kind {
            "create" => false,
            "create_group" => true,
            other => return invalid(format!("unexpected create kind {other:?}")),
        };
        let owner = decode_identity(next_value(&lines, &mut idx, "owner")?)?;
        let mut admins = Vec::new();
        while is_group && idx < lines.len() && lines[idx].0 == "admin" {
            admins.push(decode_npub(lines[idx].1)?);
            idx += 1;
        }
        if admins.len() > MAX_ADMINS {
            return invalid("too many first admins");
        }
        let parent_str = next_value(&lines, &mut idx, "parent")?;
        let parent = match parent_str {
            "none" => None,
            hex => Some(SpaceId(Hash::from_hex(hex)?)),
        };
        let context = decode_heads(&lines, &mut idx, "context")?;
        let nonce_bytes = from_hex(next_value(&lines, &mut idx, "nonce")?)?;
        let nonce: [u8; 16] = nonce_bytes
            .try_into()
            .map_err(|_| crate::error::Error::Invalid("nonce must be 16 bytes".into()))?;
        let created_at = parse_u64(next_value(&lines, &mut idx, "created_at")?, "created_at")?;
        let signer = decode_npub(next_value(&lines, &mut idx, "signer")?)?;
        if idx != lines.len() {
            return invalid("unexpected trailing fields in create.event");
        }
        if is_group && (owner != IdentityId::Key(signer) || admins.contains(&signer)) {
            return invalid("a group is created by its owner");
        }
        let ev = CreateEvent {
            is_group,
            owner,
            admins,
            parent,
            context,
            nonce,
            created_at,
            signer,
            sig,
        };
        // Reject non-canonical ordering/duplicates before signature check.
        if ev.encode()? != bytes {
            return corrupt("non-canonical create.event bytes");
        }
        let digest = domain_digest(kind, body.as_bytes())?;
        if !verify_sig(&ev.signer, &digest, &ev.sig) {
            return corrupt("invalid signature on create.event");
        }
        Ok(ev)
    }
}

/// Signed access/settings event in `.kide-space/access/<hash>.event`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessEvent {
    pub space: SpaceId,
    pub parents: Vec<Hash>,
    /// The other Spaces the signer's authority came from, as it knew them.
    pub context: Heads,
    /// On a removal: what the removed key had signed that still counts, as
    /// access-event and snapshot ids by Space.
    pub seen: Heads,
    pub at: u64,
    pub op: RuleOp,
    /// The person the event acts for.
    pub signer: PeerKey,
    /// The person's device that signed, unless their own key did.
    pub device: Option<PeerKey>,
    pub sig: [u8; 64],
}

impl AccessEvent {
    /// The key that made the signature.
    pub fn key(&self) -> &PeerKey {
        self.device.as_ref().unwrap_or(&self.signer)
    }

    /// Signs an event whose authority lies in the Space itself.
    pub fn sign(
        space: SpaceId,
        parents: Vec<Hash>,
        at: u64,
        op: RuleOp,
        signer: &dyn Signer,
    ) -> Result<(Self, Vec<u8>, Hash)> {
        Self::sign_with(space, parents, Heads::new(), Heads::new(), at, op, signer)
    }

    pub fn sign_with(
        space: SpaceId,
        mut parents: Vec<Hash>,
        context: Heads,
        seen: Heads,
        at: u64,
        op: RuleOp,
        signer: &dyn Signer,
    ) -> Result<(Self, Vec<u8>, Hash)> {
        parents.sort();
        parents.dedup();
        validate_op(&op)?;
        let mut ev = AccessEvent {
            space,
            parents,
            context,
            seen,
            at,
            op,
            signer: signer.person(),
            device: device_of(signer),
            sig: [0; 64],
        };
        let body = ev.encode_body()?;
        let digest = domain_digest("access", body.as_bytes())?;
        ev.sig = signer.sign(&digest)?;
        let bytes = ev.encode()?;
        let id = h(&bytes);
        Ok((ev, bytes, id))
    }

    pub fn id(&self) -> Result<Hash> {
        Ok(h(&self.encode()?))
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut s = self.encode_body()?;
        s.push_str("sig = ");
        s.push_str(&to_hex(&self.sig));
        s.push('\n');
        Ok(s.into_bytes())
    }

    fn encode_body(&self) -> Result<String> {
        validate_op(&self.op)?;
        let mut out = String::new();
        out.push_str("v = 3\n");
        out.push_str("kind = access\n");
        out.push_str("space = ");
        out.push_str(&self.space.to_hex());
        out.push('\n');
        out.push_str("parents = ");
        out.push_str(&encode_hash_list(&self.parents));
        out.push('\n');
        encode_heads(&mut out, "context", &self.context);
        encode_heads(&mut out, "seen", &self.seen);
        out.push_str(&format!("at = {}\n", self.at));
        match &self.op {
            RuleOp::SetAccessMode { explicit } => {
                out.push_str("op = access_mode\n");
                out.push_str("mode = ");
                out.push_str(if *explicit { "explicit" } else { "inherit" });
                out.push('\n');
            }
            RuleOp::MemberAdd { key, role, meta } => {
                out.push_str("op = member_add\n");
                out.push_str("subject = ");
                out.push_str(&encode_npub(key));
                out.push('\n');
                out.push_str("role = ");
                out.push_str(role.as_str());
                out.push('\n');
                for (k, v) in meta {
                    out.push_str("meta = ");
                    out.push_str(k);
                    out.push('=');
                    out.push_str(v);
                    out.push('\n');
                }
            }
            RuleOp::MemberRemove { key } => {
                out.push_str("op = member_remove\n");
                out.push_str("subject = ");
                out.push_str(&encode_npub(key));
                out.push('\n');
            }
            RuleOp::RoleSet { key, role } => {
                out.push_str("op = role_set\n");
                out.push_str("subject = ");
                out.push_str(&encode_npub(key));
                out.push('\n');
                out.push_str("role = ");
                out.push_str(role.as_str());
                out.push('\n');
            }
            RuleOp::GuestSet {
                subject,
                level,
                app_caps,
            } => {
                out.push_str("op = guest_set\n");
                out.push_str("subject = ");
                out.push_str(&encode_subject(subject));
                out.push('\n');
                out.push_str("level = ");
                out.push_str(level.as_str());
                out.push('\n');
                if !app_caps.is_empty() {
                    out.push_str("caps = ");
                    out.push_str(&join_caps(app_caps));
                    out.push('\n');
                }
            }
            RuleOp::GuestRemove { subject } => {
                out.push_str("op = guest_remove\n");
                out.push_str("subject = ");
                out.push_str(&encode_subject(subject));
                out.push('\n');
            }
            RuleOp::SetEveryone { level, app_caps } => {
                out.push_str("op = everyone_set\n");
                out.push_str("level = ");
                out.push_str(level.as_str());
                out.push('\n');
                if !app_caps.is_empty() {
                    out.push_str("caps = ");
                    out.push_str(&join_caps(app_caps));
                    out.push('\n');
                }
            }
            RuleOp::SetPublic { read_only } => {
                out.push_str("op = public_set\n");
                out.push_str("level = ");
                out.push_str(if *read_only { "view" } else { "none" });
                out.push('\n');
            }
            RuleOp::SetSigningMode(mode) => {
                out.push_str("op = signing_mode\n");
                out.push_str("mode = ");
                out.push_str(mode.as_str());
                out.push('\n');
            }
            RuleOp::MovedTo(to) => {
                out.push_str("op = moved_to\n");
                out.push_str(&format!("to = {}\n", to.to_hex()));
            }
            RuleOp::SetParent(parent) => {
                out.push_str("op = parent_set\n");
                out.push_str("parent = ");
                match parent {
                    Some(p) => out.push_str(&p.to_hex()),
                    None => out.push_str("none"),
                }
                out.push('\n');
            }
            RuleOp::SetSyncPolicy(policy) => {
                out.push_str("op = sync_policy\n");
                out.push_str("mode = ");
                match policy.mode {
                    SyncMode::All => out.push_str("all"),
                    SyncMode::Manual => out.push_str("manual"),
                    SyncMode::Small { max_bytes } => out.push_str(&format!("small:{max_bytes}")),
                }
                out.push('\n');
                out.push_str("members_only = ");
                out.push_str(if policy.members_only { "true" } else { "false" });
                out.push('\n');
                for r in &policy.rules {
                    out.push_str(if r.include {
                        "include = "
                    } else {
                        "exclude = "
                    });
                    out.push_str(&r.pattern);
                    out.push('\n');
                }
            }
            RuleOp::NameClaim {
                name,
                previous,
                grace_until,
            } => {
                out.push_str("op = name_claim\n");
                out.push_str("name = ");
                out.push_str(name);
                out.push('\n');
                if let Some(prev) = previous {
                    out.push_str("previous = ");
                    out.push_str(prev);
                    out.push('\n');
                }
                if let Some(until) = grace_until {
                    out.push_str(&format!("grace_until = {until}\n"));
                }
            }
            RuleOp::AdminRecover { reason } => {
                out.push_str("op = admin_recover\n");
                out.push_str("reason = ");
                out.push_str(reason);
                out.push('\n');
            }
            RuleOp::SetAppMeta { key, value } => {
                out.push_str("op = app_meta\n");
                out.push_str("key = ");
                out.push_str(key);
                out.push('\n');
                if let Some(val) = value {
                    out.push_str("value = ");
                    out.push_str(val);
                    out.push('\n');
                }
            }
            RuleOp::SnapshotApprove { snapshot } => {
                out.push_str("op = snapshot_approve\n");
                out.push_str(&format!("snapshot = {}\n", snapshot.to_hex()));
            }
        }
        out.push_str("signer = ");
        out.push_str(&encode_npub(&self.signer));
        out.push('\n');
        encode_device(&mut out, self.device.as_ref());
        Ok(out)
    }

    pub fn decode_verified(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_EVENT_BYTES {
            return invalid("the access event is too large");
        }
        let (lines, body, sig) = parse_signed_lines(bytes)?;
        let mut idx = 0;
        expect_kv(&lines, &mut idx, "v", VERSION)?;
        expect_kv(&lines, &mut idx, "kind", "access")?;
        let space = SpaceId(Hash::from_hex(next_value(&lines, &mut idx, "space")?)?);
        let parents = decode_hash_list(next_value(&lines, &mut idx, "parents")?)?;
        let context = decode_heads(&lines, &mut idx, "context")?;
        let seen = decode_heads(&lines, &mut idx, "seen")?;
        let rest = lines[idx..].iter().map(|(k, v)| k.len() + v.len());
        if rest.sum::<usize>() > MAX_OP_BYTES {
            return invalid("the access event says too much");
        }
        let at = parse_u64(next_value(&lines, &mut idx, "at")?, "at")?;
        let op_kind = next_value(&lines, &mut idx, "op")?;
        let op = match op_kind {
            "access_mode" => {
                let explicit = match next_value(&lines, &mut idx, "mode")? {
                    "explicit" => true,
                    "inherit" => false,
                    other => return invalid(format!("bad access_mode {other:?}")),
                };
                RuleOp::SetAccessMode { explicit }
            }
            "member_add" => {
                let key = decode_npub(next_value(&lines, &mut idx, "subject")?)?;
                let role = parse_role(next_value(&lines, &mut idx, "role")?)?;
                let mut meta = BTreeMap::new();
                while idx < lines.len() && lines[idx].0 == "meta" {
                    let Some((k, v)) = lines[idx].1.split_once('=') else {
                        return invalid("malformed meta entry");
                    };
                    if meta.insert(k.to_string(), v.to_string()).is_some() {
                        return invalid("duplicate meta key");
                    }
                    idx += 1;
                }
                RuleOp::MemberAdd { key, role, meta }
            }
            "member_remove" => {
                let key = decode_npub(next_value(&lines, &mut idx, "subject")?)?;
                RuleOp::MemberRemove { key }
            }
            "role_set" => {
                let key = decode_npub(next_value(&lines, &mut idx, "subject")?)?;
                let role = parse_role(next_value(&lines, &mut idx, "role")?)?;
                RuleOp::RoleSet { key, role }
            }
            "guest_set" => {
                let subject = decode_subject(next_value(&lines, &mut idx, "subject")?)?;
                let level = parse_level(next_value(&lines, &mut idx, "level")?)?;
                let app_caps = if idx < lines.len() && lines[idx].0 == "caps" {
                    let c = parse_caps(lines[idx].1)?;
                    idx += 1;
                    c
                } else {
                    BTreeSet::new()
                };
                RuleOp::GuestSet {
                    subject,
                    level,
                    app_caps,
                }
            }
            "guest_remove" => {
                let subject = decode_subject(next_value(&lines, &mut idx, "subject")?)?;
                RuleOp::GuestRemove { subject }
            }
            "everyone_set" => {
                let level = parse_level(next_value(&lines, &mut idx, "level")?)?;
                let app_caps = if idx < lines.len() && lines[idx].0 == "caps" {
                    let c = parse_caps(lines[idx].1)?;
                    idx += 1;
                    c
                } else {
                    BTreeSet::new()
                };
                RuleOp::SetEveryone { level, app_caps }
            }
            "public_set" => {
                let read_only = match next_value(&lines, &mut idx, "level")? {
                    "view" => true,
                    "none" => false,
                    other => {
                        return invalid(format!("public_set only allows view|none, got {other:?}"));
                    }
                };
                RuleOp::SetPublic { read_only }
            }
            "signing_mode" => {
                let mode = match next_value(&lines, &mut idx, "mode")? {
                    "signed" => SigningMode::Signed,
                    "anonymous" => SigningMode::Anonymous,
                    other => return invalid(format!("bad signing_mode {other:?}")),
                };
                RuleOp::SetSigningMode(mode)
            }
            "moved_to" => {
                let to = next_value(&lines, &mut idx, "to")?;
                RuleOp::MovedTo(SpaceId(Hash::from_hex(to)?))
            }
            "parent_set" => {
                let parent = match next_value(&lines, &mut idx, "parent")? {
                    "none" => None,
                    hex => Some(SpaceId(Hash::from_hex(hex)?)),
                };
                RuleOp::SetParent(parent)
            }
            "sync_policy" => {
                let mode_str = next_value(&lines, &mut idx, "mode")?;
                let mode = if mode_str == "all" {
                    SyncMode::All
                } else if mode_str == "manual" {
                    SyncMode::Manual
                } else if let Some(rest) = mode_str.strip_prefix("small:") {
                    SyncMode::Small {
                        max_bytes: parse_u64(rest, "small max_bytes")?,
                    }
                } else {
                    return invalid(format!("bad sync mode {mode_str:?}"));
                };
                let members_only = match next_value(&lines, &mut idx, "members_only")? {
                    "true" => true,
                    "false" => false,
                    other => return invalid(format!("bad members_only {other:?}")),
                };
                let mut rules = Vec::new();
                while idx < lines.len() && (lines[idx].0 == "include" || lines[idx].0 == "exclude")
                {
                    rules.push(SyncRule {
                        include: lines[idx].0 == "include",
                        pattern: lines[idx].1.to_string(),
                    });
                    idx += 1;
                }
                RuleOp::SetSyncPolicy(SyncPolicy {
                    mode,
                    members_only,
                    rules,
                })
            }
            "name_claim" => {
                let name = next_value(&lines, &mut idx, "name")?.to_string();
                let previous = if idx < lines.len() && lines[idx].0 == "previous" {
                    let v = lines[idx].1.to_string();
                    idx += 1;
                    Some(v)
                } else {
                    None
                };
                let grace_until = if idx < lines.len() && lines[idx].0 == "grace_until" {
                    let v = parse_u64(lines[idx].1, "grace_until")?;
                    idx += 1;
                    Some(v)
                } else {
                    None
                };
                RuleOp::NameClaim {
                    name,
                    previous,
                    grace_until,
                }
            }
            "admin_recover" => {
                let reason = next_value(&lines, &mut idx, "reason")?.to_string();
                RuleOp::AdminRecover { reason }
            }
            "app_meta" => {
                let key = next_value(&lines, &mut idx, "key")?.to_string();
                let value = if idx < lines.len() && lines[idx].0 == "value" {
                    let v = lines[idx].1.to_string();
                    idx += 1;
                    Some(v)
                } else {
                    None
                };
                RuleOp::SetAppMeta { key, value }
            }
            "snapshot_approve" => {
                let snapshot = Hash::from_hex(next_value(&lines, &mut idx, "snapshot")?)?;
                RuleOp::SnapshotApprove { snapshot }
            }
            other => return invalid(format!("unknown access op {other:?}")),
        };
        let signer = decode_npub(next_value(&lines, &mut idx, "signer")?)?;
        let device = decode_device(&lines, &mut idx)?;
        if idx != lines.len() {
            return invalid("unexpected trailing fields in access event");
        }
        validate_op(&op)?;
        let ev = AccessEvent {
            space,
            parents,
            context,
            seen,
            at,
            op,
            signer,
            device,
            sig,
        };
        if ev.encode()? != bytes {
            return corrupt("non-canonical access event bytes");
        }
        let digest = domain_digest("access", body.as_bytes())?;
        if !verify_sig(ev.key(), &digest, &ev.sig) {
            return corrupt("invalid signature on access event");
        }
        Ok(ev)
    }
}

impl SnapshotRecord {
    /// Signs a change-set snapshot.
    /// Never holds file contents or file names.
    pub fn sign(
        space: SpaceId,
        mut parents: Vec<Hash>,
        mut access_heads: Vec<Hash>,
        context: Heads,
        mut changes: Vec<Hash>,
        at: u64,
        signer: &dyn Signer,
    ) -> Result<(Self, Vec<u8>, Hash)> {
        parents.sort();
        parents.dedup();
        access_heads.sort();
        access_heads.dedup();
        changes.sort();
        changes.dedup();
        let mut rec = SnapshotRecord {
            space,
            parents,
            access_heads,
            context,
            changes,
            at,
            author: signer.person(),
            device: device_of(signer),
            sig: [0; 64],
        };
        let body = rec.encode_body();
        let digest = domain_digest("snapshot", body.as_bytes())?;
        rec.sig = signer.sign(&digest)?;
        let bytes = rec.encode();
        let id = h(&bytes);
        Ok((rec, bytes, id))
    }

    pub fn id(&self) -> Hash {
        h(&self.encode())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut s = self.encode_body();
        s.push_str("sig = ");
        s.push_str(&to_hex(&self.sig));
        s.push('\n');
        s.into_bytes()
    }

    fn encode_body(&self) -> String {
        let mut out = String::new();
        out.push_str("v = 3\n");
        out.push_str("kind = snapshot\n");
        out.push_str("space = ");
        out.push_str(&self.space.to_hex());
        out.push('\n');
        out.push_str("parents = ");
        out.push_str(&encode_hash_list(&self.parents));
        out.push('\n');
        out.push_str("access_heads = ");
        out.push_str(&encode_hash_list(&self.access_heads));
        out.push('\n');
        encode_heads(&mut out, "context", &self.context);
        for c in &self.changes {
            out.push_str(&format!("change = {}\n", c.to_hex()));
        }
        out.push_str(&format!("at = {}\n", self.at));
        out.push_str("author = ");
        out.push_str(&encode_npub(&self.author));
        out.push('\n');
        encode_device(&mut out, self.device.as_ref());
        out
    }

    pub fn decode_verified(bytes: &[u8]) -> Result<Self> {
        let (lines, body, sig) = parse_signed_lines(bytes)?;
        let mut idx = 0;
        expect_kv(&lines, &mut idx, "v", VERSION)?;
        expect_kv(&lines, &mut idx, "kind", "snapshot")?;
        let space = SpaceId(Hash::from_hex(next_value(&lines, &mut idx, "space")?)?);
        let parents = decode_hash_list(next_value(&lines, &mut idx, "parents")?)?;
        let access_heads = decode_hash_list(next_value(&lines, &mut idx, "access_heads")?)?;
        let context = decode_heads(&lines, &mut idx, "context")?;
        let mut changes = Vec::new();
        while idx < lines.len() && lines[idx].0 == "change" {
            changes.push(Hash::from_hex(lines[idx].1)?);
            idx += 1;
        }
        if changes.windows(2).any(|c| c[0] >= c[1]) {
            return corrupt("snapshot changes are not ascending");
        }
        let at = parse_u64(next_value(&lines, &mut idx, "at")?, "at")?;
        let author = decode_npub(next_value(&lines, &mut idx, "author")?)?;
        let device = decode_device(&lines, &mut idx)?;
        if idx != lines.len() {
            return invalid("unexpected trailing fields in snapshot record");
        }
        let rec = SnapshotRecord {
            space,
            parents,
            access_heads,
            context,
            changes,
            at,
            author,
            device,
            sig,
        };
        if rec.encode() != bytes {
            return corrupt("non-canonical snapshot record bytes");
        }
        let digest = domain_digest("snapshot", body.as_bytes())?;
        if !verify_sig(rec.key(), &digest, &rec.sig) {
            return corrupt("invalid signature on snapshot record");
        }
        Ok(rec)
    }
}

pub fn validate_op(op: &RuleOp) -> Result<()> {
    match op {
        RuleOp::MemberAdd { meta, .. } => {
            for (k, v) in meta {
                check_token(k, "meta key")?;
                check_line_value(v, "meta value")?;
            }
        }
        RuleOp::GuestSet {
            level, app_caps, ..
        } => {
            if *level == Level::None || *level == Level::Admin {
                return invalid("guest level must be view or edit");
            }
            for c in app_caps {
                check_token(c, "cap")?;
            }
        }
        RuleOp::SetEveryone { level, app_caps } => {
            if *level == Level::Admin {
                return invalid("everyone cannot be granted admin");
            }
            for c in app_caps {
                check_token(c, "cap")?;
            }
        }
        RuleOp::SetSyncPolicy(policy) => {
            for r in &policy.rules {
                check_glob_pattern(&r.pattern)?;
            }
        }
        RuleOp::NameClaim { name, previous, .. } => {
            check_space_name(name)?;
            if let Some(prev) = previous {
                check_space_name(prev)?;
            }
        }
        RuleOp::AdminRecover { reason } => {
            check_line_value(reason, "reason")?;
        }
        RuleOp::SetAppMeta { key, value } => {
            check_token(key, "app_meta key")?;
            if let Some(v) = value {
                check_line_value(v, "app_meta value")?;
            }
        }
        RuleOp::SetAccessMode { .. }
        | RuleOp::MemberRemove { .. }
        | RuleOp::RoleSet { .. }
        | RuleOp::GuestRemove { .. }
        | RuleOp::SetPublic { .. }
        | RuleOp::SnapshotApprove { .. }
        | RuleOp::SetSigningMode(_)
        | RuleOp::MovedTo(_)
        | RuleOp::SetParent(_) => {}
    }
    Ok(())
}

pub(crate) fn check_glob_pattern(pattern: &str) -> Result<()> {
    check_line_value(pattern, "sync pattern")?;
    let trimmed = pattern.strip_suffix('/').unwrap_or(pattern);
    kide::format::path::check_path(trimmed).map_err(|e| crate::error::Error::Invalid(e.to_string()))
}

fn check_line_value(s: &str, label: &str) -> Result<()> {
    if s.is_empty() || s.trim() != s || s.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0) {
        return invalid(format!("invalid {label}: {s:?}"));
    }
    Ok(())
}

fn check_token(s: &str, label: &str) -> Result<()> {
    check_line_value(s, label)?;
    if s.bytes()
        .any(|b| b == b'=' || b == b',' || b.is_ascii_whitespace())
    {
        return invalid(format!("invalid {label} token: {s:?}"));
    }
    Ok(())
}

fn check_space_name(name: &str) -> Result<()> {
    check_line_value(name, "space name")?;
    if name.contains('/') || name == "." || name == ".." {
        return invalid(format!("invalid space name: {name:?}"));
    }
    Ok(())
}

fn encode_identity(id: &IdentityId) -> String {
    match id {
        IdentityId::Key(k) => encode_npub(k),
        IdentityId::Group(g) => format!("group:{}", g.to_hex()),
    }
}

fn decode_identity(s: &str) -> Result<IdentityId> {
    if let Some(hex) = s.strip_prefix("group:") {
        Ok(IdentityId::Group(Hash::from_hex(hex)?))
    } else {
        Ok(IdentityId::Key(decode_npub(s)?))
    }
}

fn encode_subject(s: &Subject) -> String {
    match s {
        Subject::Identity(id) => encode_identity(id),
        Subject::MembersOf(space) => format!("members_of:{}", space.to_hex()),
    }
}

fn decode_subject(s: &str) -> Result<Subject> {
    if let Some(hex) = s.strip_prefix("members_of:") {
        Ok(Subject::MembersOf(SpaceId(Hash::from_hex(hex)?)))
    } else {
        Ok(Subject::Identity(decode_identity(s)?))
    }
}

/// What a snapshot signs for `version` at `path`: it names neither.
pub fn change_id(path: &str, version: &Hash) -> Hash {
    let mut b = b"kide-space change v2\0".to_vec();
    b.extend(path.as_bytes());
    b.push(0);
    b.extend(version.0);
    h(&b)
}

/// One `key = <space> <hashes>` line per Space.
pub(crate) fn encode_heads(out: &mut String, key: &str, heads: &Heads) {
    for (space, ids) in heads {
        out.push_str(&format!(
            "{key} = {} {}\n",
            space.to_hex(),
            encode_hash_list(ids)
        ));
    }
}

pub(crate) fn decode_heads(lines: &[(&str, &str)], idx: &mut usize, key: &str) -> Result<Heads> {
    let mut out = Heads::new();
    while let Some((k, v)) = lines.get(*idx)
        && *k == key
    {
        let Some((space, ids)) = v.split_once(' ') else {
            return invalid(format!("malformed {key}: {v:?}"));
        };
        let space = SpaceId(Hash::from_hex(space)?);
        if out.insert(space, decode_hash_list(ids)?).is_some() {
            return invalid(format!("duplicate {key} for a Space"));
        }
        *idx += 1;
    }
    Ok(out)
}

fn encode_device(out: &mut String, device: Option<&PeerKey>) {
    if let Some(d) = device {
        out.push_str(&format!("device = {}\n", encode_npub(d)));
    }
}

fn decode_device(lines: &[(&str, &str)], idx: &mut usize) -> Result<Option<PeerKey>> {
    match lines.get(*idx) {
        Some(("device", _)) => Ok(Some(decode_npub(next_value(lines, idx, "device")?)?)),
        _ => Ok(None),
    }
}

fn encode_hash_list(hashes: &[Hash]) -> String {
    if hashes.is_empty() {
        return "none".to_string();
    }
    hashes
        .iter()
        .map(Hash::to_hex)
        .collect::<Vec<_>>()
        .join(",")
}

fn decode_hash_list(s: &str) -> Result<Vec<Hash>> {
    if s == "none" {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in s.split(',') {
        out.push(Hash::from_hex(part)?);
    }
    Ok(out)
}

fn join_caps(caps: &BTreeSet<String>) -> String {
    caps.iter().cloned().collect::<Vec<_>>().join(",")
}

fn parse_caps(s: &str) -> Result<BTreeSet<String>> {
    let mut set = BTreeSet::new();
    for part in s.split(',') {
        check_token(part, "cap")?;
        if !set.insert(part.to_string()) {
            return invalid("duplicate cap");
        }
    }
    Ok(set)
}

fn parse_role(s: &str) -> Result<Role> {
    match s {
        "viewer" => Ok(Role::Viewer),
        "editor" => Ok(Role::Editor),
        "admin" => Ok(Role::Admin),
        other => invalid(format!("unknown role {other:?}")),
    }
}

fn parse_level(s: &str) -> Result<Level> {
    match s {
        "none" => Ok(Level::None),
        "view" => Ok(Level::View),
        "edit" => Ok(Level::Edit),
        "admin" => Ok(Level::Admin),
        other => invalid(format!("unknown level {other:?}")),
    }
}

pub(crate) fn parse_u64(s: &str, label: &str) -> Result<u64> {
    s.parse::<u64>()
        .map_err(|_| crate::error::Error::Invalid(format!("invalid {label}: {s:?}")))
}

pub(crate) type ParsedSigned<'a> = (Vec<(&'a str, &'a str)>, String, [u8; 64]);

pub(crate) fn parse_signed_lines(bytes: &[u8]) -> Result<ParsedSigned<'_>> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| crate::error::Error::Corrupt("event is not valid UTF-8".into()))?;
    if !text.ends_with('\n') || text.contains('\r') {
        return corrupt("event must use LF line endings");
    }
    let mut raw_lines: Vec<&str> = text[..text.len() - 1].split('\n').collect();
    let Some(last) = raw_lines.pop() else {
        return corrupt("empty event");
    };
    let Some(sig_hex) = last.strip_prefix("sig = ") else {
        return corrupt("event must end with sig line");
    };
    let sig_vec = from_hex(sig_hex)?;
    let sig: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| crate::error::Error::Corrupt("signature must be 64 bytes".into()))?;
    let mut body = String::with_capacity(text.len());
    let mut kvs = Vec::with_capacity(raw_lines.len());
    for line in raw_lines {
        let Some((k, v)) = line.split_once(" = ") else {
            return corrupt(format!("malformed line {line:?}"));
        };
        if k.is_empty() || v.is_empty() || k.trim() != k || v.trim() != v {
            return corrupt(format!("non-canonical whitespace in {line:?}"));
        }
        kvs.push((k, v));
        body.push_str(line);
        body.push('\n');
    }
    Ok((kvs, body, sig))
}

pub(crate) fn next_value<'a>(
    lines: &[(&'a str, &'a str)],
    idx: &mut usize,
    key: &str,
) -> Result<&'a str> {
    let Some(&(k, v)) = lines.get(*idx) else {
        return invalid(format!("missing field {key}"));
    };
    if k != key {
        return invalid(format!("expected field {key}, found {k}"));
    }
    *idx += 1;
    Ok(v)
}

pub(crate) fn expect_kv(
    lines: &[(&str, &str)],
    idx: &mut usize,
    key: &str,
    expected: &str,
) -> Result<()> {
    let v = next_value(lines, idx, key)?;
    if v != expected {
        return invalid(format!("field {key}: expected {expected:?}, got {v:?}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KeySigner;
    use crate::error::Error;

    fn signer(seed: u8) -> KeySigner {
        KeySigner::from_bytes(&h(&[seed]).0).unwrap()
    }

    #[test]
    fn create_space_and_group_round_trip_and_tamper_rejection() {
        let alice = signer(1);
        let bob = signer(2);
        let (ev, bytes, sid) = CreateEvent::sign_space(
            IdentityId::Key(alice.public_key()),
            None,
            Heads::new(),
            [7; 16],
            1_766_134_800,
            &alice,
        )
        .unwrap();
        assert_eq!(sid.0, h(&bytes));
        assert_eq!(CreateEvent::decode_verified(&bytes).unwrap(), ev);

        // Tampering any byte fails verification.
        let mut bent = bytes.clone();
        bent[12] ^= 1;
        assert!(matches!(
            CreateEvent::decode_verified(&bent),
            Err(Error::Corrupt(_)) | Err(Error::Invalid(_))
        ));

        let (gev, gbytes, gid) = CreateEvent::sign_group(
            vec![bob.public_key(), alice.public_key()],
            None,
            [2; 16],
            10,
            &alice,
        )
        .unwrap();
        assert_eq!(gid, h(&gbytes));
        assert_eq!(CreateEvent::decode_verified(&gbytes).unwrap(), gev);
        // Whoever signs it owns it, and is not listed as well.
        assert_eq!(gev.owner, IdentityId::Key(alice.public_key()));
        assert_eq!(gev.admins, [bob.public_key()]);

        // No one creates a group for someone else.
        let mut theirs = gev;
        theirs.owner = IdentityId::Key(bob.public_key());
        theirs.admins.clear();
        let digest = domain_digest("create_group", theirs.encode_body().unwrap().as_bytes());
        theirs.sig = alice.sign(&digest.unwrap()).unwrap();
        let r = CreateEvent::decode_verified(&theirs.encode().unwrap());
        assert!(matches!(r, Err(Error::Invalid(_))));
    }

    #[test]
    fn access_events_round_trip_and_forbid_public_write_or_everyone_admin() {
        let alice = signer(1);
        let bob = signer(2);
        let space = SpaceId(h(b"space"));

        let ops = vec![
            RuleOp::SetAccessMode { explicit: true },
            RuleOp::MemberAdd {
                key: bob.public_key(),
                role: Role::Editor,
                meta: BTreeMap::from([("method".into(), "added".into())]),
            },
            RuleOp::MemberRemove {
                key: bob.public_key(),
            },
            RuleOp::RoleSet {
                key: bob.public_key(),
                role: Role::Viewer,
            },
            RuleOp::GuestSet {
                subject: Subject::MembersOf(SpaceId(h(b"other"))),
                level: Level::Edit,
                app_caps: BTreeSet::from(["participate".into()]),
            },
            RuleOp::GuestRemove {
                subject: Subject::Identity(IdentityId::Key(bob.public_key())),
            },
            RuleOp::SetEveryone {
                level: Level::View,
                app_caps: BTreeSet::from(["participate".into()]),
            },
            RuleOp::SetPublic { read_only: true },
            RuleOp::SetSigningMode(SigningMode::Anonymous),
            RuleOp::SetParent(Some(SpaceId(h(b"parent")))),
            RuleOp::MovedTo(SpaceId(h(b"copy"))),
            RuleOp::SetSyncPolicy(SyncPolicy {
                mode: SyncMode::Small {
                    max_bytes: 2_000_000,
                },
                members_only: true,
                rules: vec![
                    SyncRule {
                        include: false,
                        pattern: "videos".into(),
                    },
                    SyncRule {
                        include: true,
                        pattern: "videos/thumbs".into(),
                    },
                ],
            }),
            RuleOp::NameClaim {
                name: "kodama".into(),
                previous: Some("old-kodama".into()),
                grace_until: Some(1_800_000_000),
            },
            RuleOp::AdminRecover {
                reason: "key lost".into(),
            },
            RuleOp::SetAppMeta {
                key: "ai".into(),
                value: Some("hidden".into()),
            },
            RuleOp::SnapshotApprove {
                snapshot: h(b"held"),
            },
        ];

        for op in ops {
            let (ev, bytes, id) = AccessEvent::sign(space, vec![], 100, op, &alice).unwrap();
            assert_eq!(id, h(&bytes));
            assert_eq!(AccessEvent::decode_verified(&bytes).unwrap(), ev);
        }

        // Negative: Everyone cannot get Admin; Guests cannot get Admin or None.
        assert!(
            AccessEvent::sign(
                space,
                vec![],
                100,
                RuleOp::SetEveryone {
                    level: Level::Admin,
                    app_caps: BTreeSet::new(),
                },
                &alice,
            )
            .is_err()
        );
        assert!(
            AccessEvent::sign(
                space,
                vec![],
                100,
                RuleOp::GuestSet {
                    subject: Subject::Identity(IdentityId::Key(bob.public_key())),
                    level: Level::Admin,
                    app_caps: BTreeSet::new(),
                },
                &alice,
            )
            .is_err()
        );
        // Negative: crafted public_set with level = edit must fail decode.
        let fake_public = format!(
            "v = 3\nkind = access\nspace = {}\nparents = none\nat = 1\nop = public_set\nlevel = edit\nsigner = {}\nsig = {}\n",
            space.to_hex(),
            encode_npub(&alice.public_key()),
            to_hex(&[0; 64])
        );
        assert!(AccessEvent::decode_verified(fake_public.as_bytes()).is_err());
    }

    #[test]
    fn snapshot_record_contains_no_file_names_and_verifies() {
        let alice = signer(1);
        let space = SpaceId(h(b"space"));
        let changes = vec![change_id("secret-name.md", &h(b"version"))];
        let acc = h(b"access-head");
        let (rec, bytes, id) =
            SnapshotRecord::sign(space, vec![], vec![acc], Heads::new(), changes, 200, &alice)
                .unwrap();
        assert_eq!(id, h(&bytes));
        assert_eq!(SnapshotRecord::decode_verified(&bytes).unwrap(), rec);
        assert!(!String::from_utf8(bytes).unwrap().contains("secret-name"));

        // Wrong signature rejected.
        let mut bad = rec.clone();
        bad.sig[0] ^= 1;
        assert!(matches!(
            SnapshotRecord::decode_verified(&bad.encode()),
            Err(Error::Corrupt(_))
        ));
    }
}
