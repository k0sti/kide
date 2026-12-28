//! Core types for Kide Spaces.

use kide::auth::PeerKey;
use kide::hash::Hash;
use std::collections::{BTreeMap, BTreeSet};

/// Reserved folder inside a Space's Kide folder holding signed metadata.
pub const SETTINGS_DIR: &str = ".kide-space";
pub const CREATE_PATH: &str = ".kide-space/create.event";
pub const ACCESS_DIR: &str = ".kide-space/access";
pub const SNAPSHOTS_DIR: &str = ".kide-space/snapshots";
pub const DEVICES_DIR: &str = ".kide-space/devices";

/// Access-log heads by Space.
pub type Heads = BTreeMap<SpaceId, Vec<Hash>>;

/// Permanent Space identifier: SHA-256 of the owner's signed `create.event`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpaceId(pub Hash);

impl SpaceId {
    pub fn to_hex(&self) -> String {
        self.0.to_hex()
    }
}

/// Owning identity: either a single BIP-340 key or a group's founding creation hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityId {
    Key(PeerKey),
    Group(Hash),
}

/// Role within a Space or group identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    Viewer,
    Editor,
    Admin,
}

impl Role {
    pub fn level(self) -> Level {
        match self {
            Role::Viewer => Level::View,
            Role::Editor => Level::Edit,
            Role::Admin => Level::Admin,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Editor => "editor",
            Role::Admin => "admin",
        }
    }
}

/// Effective access level for an actor on a Space.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    #[default]
    None,
    View,
    Edit,
    Admin,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::None => "none",
            Level::View => "view",
            Level::Edit => "edit",
            Level::Admin => "admin",
        }
    }
}

/// Whether content changes require per-change-set author signatures.
/// Access rules in `.kide-space/access/` are always signed regardless of mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigningMode {
    Signed,
    Anonymous,
}

impl SigningMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SigningMode::Signed => "signed",
            SigningMode::Anonymous => "anonymous",
        }
    }
}

/// Caller asking for access to a Space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Actor {
    /// Unauthenticated visitor (only `Public` read-only spaces apply).
    Public,
    /// Authenticated peer. `in_everyone_scope` is true when the peer belongs
    /// to the Space's reachable scope (signed-in server or mesh share).
    Peer {
        key: PeerKey,
        in_everyone_scope: bool,
    },
}

/// Evaluated access result for an actor on a Space.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Access {
    pub level: Level,
    pub role: Option<Role>,
    pub is_guest: bool,
    pub via_everyone: bool,
    pub via_public: bool,
    /// True when a parent admin sees only name + admins of an excluded child.
    pub oversee_only: bool,
    /// Application-defined capabilities (e.g. Kota `participate`).
    pub app_caps: BTreeSet<String>,
}

impl Access {
    pub fn can_read(&self) -> bool {
        self.level >= Level::View
    }

    pub fn can_write(&self) -> bool {
        self.level >= Level::Edit
    }

    pub fn is_admin(&self) -> bool {
        self.level == Level::Admin
    }

    /// Narrows access (for an application's own restrictions); never widens.
    pub fn narrow_to(&self, max_level: Level, allowed_caps: Option<&BTreeSet<String>>) -> Access {
        let level = self.level.min(max_level);
        if level == Level::None {
            return Access::default();
        }
        let role = self.role.map(|r| match level {
            Level::Admin => r,
            Level::Edit => r.min(Role::Editor),
            Level::View | Level::None => Role::Viewer,
        });
        let app_caps = match allowed_caps {
            Some(allow) => self.app_caps.intersection(allow).cloned().collect(),
            None => self.app_caps.clone(),
        };
        Access {
            level,
            role,
            is_guest: self.is_guest,
            via_everyone: self.via_everyone,
            via_public: self.via_public,
            oversee_only: self.oversee_only,
            app_caps,
        }
    }
}

/// Subject of a guest grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    Identity(IdentityId),
    /// Dynamic set: current members of another Space.
    MembersOf(SpaceId),
}

/// Selective sync default mode for a Space or device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SyncMode {
    Manual,
    Small { max_bytes: u64 },
    All,
}

/// Ordered path glob rule in a Space's sync policy (compiles to Kide `Rules`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncRule {
    pub include: bool,
    pub pattern: String,
}

/// Space/folder selective sync policy stored in signed access events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncPolicy {
    pub mode: SyncMode,
    pub members_only: bool,
    pub rules: Vec<SyncRule>,
}

impl Default for SyncPolicy {
    fn default() -> Self {
        SyncPolicy {
            mode: SyncMode::All,
            members_only: false,
            rules: Vec::new(),
        }
    }
}

/// Local-only device narrowing (never synced into the Space).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSyncNarrowing {
    pub default_new: SyncMode,
    pub space_override: Option<bool>,
    pub max_bytes: Option<u64>,
    pub extra_excludes: Vec<String>,
}

impl Default for DeviceSyncNarrowing {
    fn default() -> Self {
        DeviceSyncNarrowing {
            default_new: SyncMode::All,
            space_override: None,
            max_bytes: None,
            extra_excludes: Vec::new(),
        }
    }
}

/// Compiled effective sync configuration for one `(actor, space, device)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveSync {
    pub enabled: bool,
    pub read_only: bool,
    pub max_bytes: Option<u64>,
    pub rules: Vec<SyncRule>,
}

/// Signed access/settings mutation operation in `.kide-space/access/<hash>.event`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleOp {
    SetAccessMode {
        explicit: bool,
    },
    MemberAdd {
        key: PeerKey,
        role: Role,
        meta: BTreeMap<String, String>,
    },
    MemberRemove {
        key: PeerKey,
    },
    RoleSet {
        key: PeerKey,
        role: Role,
    },
    GuestSet {
        subject: Subject,
        level: Level,
        app_caps: BTreeSet<String>,
    },
    GuestRemove {
        subject: Subject,
    },
    SetEveryone {
        level: Level,
        app_caps: BTreeSet<String>,
    },
    SetPublic {
        read_only: bool,
    },
    SetSigningMode(SigningMode),
    SetParent(Option<SpaceId>),
    /// The owner says that this Space goes on as another, which may be
    /// someone else's copy of it. No one's rights change.
    MovedTo(SpaceId),
    SetSyncPolicy(SyncPolicy),
    NameClaim {
        name: String,
        previous: Option<String>,
        grace_until: Option<u64>,
    },
    /// An admin of any Space above makes this one private, with themselves as
    /// an admin.
    AdminRecover {
        reason: String,
    },
    SetAppMeta {
        key: String,
        value: Option<String>,
    },
    /// Accepts a snapshot held because its author had lost write access.
    SnapshotApprove {
        snapshot: Hash,
    },
}

/// Parameters for creating a Space or group identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateSpace {
    pub owner: IdentityId,
    pub parent: Option<SpaceId>,
    pub nonce: [u8; 16],
    pub created_at: u64,
}

/// Current signed name claim resolved for a Space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameBinding {
    pub name: String,
    pub previous: Option<String>,
    pub grace_until: Option<u64>,
    pub at: u64,
    pub event: Hash,
}

/// Audit record for visible governance events (such as `AdminRecover`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub event: Hash,
    pub at: u64,
    pub signer: PeerKey,
    pub kind: String,
    pub detail: String,
}

/// Summary metadata of a Space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceInfo {
    pub id: SpaceId,
    pub owner: IdentityId,
    pub parent: Option<SpaceId>,
    pub name: Option<NameBinding>,
    pub signing_mode: SigningMode,
    pub explicit_access: bool,
    pub public_read: bool,
    pub everyone_level: Level,
    pub app_meta: BTreeMap<String, String>,
    /// Where it goes on (`RuleOp::MovedTo`). Several if the owner signed
    /// different ones apart: then none is to be followed unasked.
    pub moved_to: BTreeSet<SpaceId>,
}

/// Guest grant entry in an evaluated `AccessView`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestGrant {
    pub subject: Subject,
    pub level: Level,
    pub app_caps: BTreeSet<String>,
}

/// Member entry in an evaluated `AccessView`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberEntry {
    pub key: PeerKey,
    pub role: Role,
    pub meta: BTreeMap<String, String>,
}

/// Full effective access view (for `show_access` / inspection).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessView {
    pub space: SpaceId,
    pub explicit_access: bool,
    pub members: Vec<MemberEntry>,
    pub guests: Vec<GuestGrant>,
    pub everyone_level: Level,
    pub everyone_caps: BTreeSet<String>,
    pub public_read: bool,
    pub audit: Vec<AuditEntry>,
    pub heads: BTreeSet<Hash>,
}

/// Signed change-set record (`.kide-space/snapshots/<hash>.sig`).
/// It approves versions at paths, never a whole tree, so any peer may pass
/// them on, together with others' and with Kide's own merges of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub space: SpaceId,
    pub parents: Vec<Hash>,
    pub access_heads: Vec<Hash>,
    /// The other Spaces the author's right to write came from.
    pub context: Heads,
    /// `change_id` of every path and version it approves, ascending.
    pub changes: Vec<Hash>,
    pub at: u64,
    pub author: PeerKey,
    /// The author's device that signed, unless the author's own key did.
    pub device: Option<PeerKey>,
    pub sig: [u8; 64],
}

impl SnapshotRecord {
    /// The key that made the signature.
    pub fn key(&self) -> &PeerKey {
        self.device.as_ref().unwrap_or(&self.author)
    }
}
