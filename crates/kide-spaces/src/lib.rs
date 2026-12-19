//! Kide Spaces: optional identity-owned Spaces, access-rules DAG, signed
//! change-set verification, naming and selective sync above neutral Kide core.

pub mod crypto;
pub mod error;
pub mod format;
pub mod npub;
pub mod types;

pub use crypto::{KeySigner, Signer};
pub use error::{Error, Result};
pub use types::{
    ACCESS_DIR, Access, AccessView, Actor, AuditEntry, CREATE_PATH, CreateSpace,
    DeviceSyncNarrowing, EffectiveSync, GuestGrant, IdentityId, Level, MemberEntry, NameBinding,
    Role, RuleOp, SETTINGS_DIR, SNAPSHOTS_DIR, SigningMode, SnapshotRecord, SpaceId, SpaceInfo,
    Subject, SyncMode, SyncPolicy, SyncRule,
};
