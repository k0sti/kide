//! Kide Spaces: optional identity-owned Spaces, access-rules DAG, signed
//! change-set verification, naming and selective sync above neutral Kide core.

pub mod crypto;
pub mod dag;
pub mod error;
pub mod format;
pub mod npub;
pub mod sync;
pub mod types;

pub use crypto::{KeySigner, Signer};
pub use dag::{
    EvaluatedSpace, MAX_RESOLUTION_DEPTH, NoResolver, RawSpace, SpaceResolver, evaluate_access,
    evaluate_space, evaluate_space_at, matches_name, verify_snapshot_authorization,
};
pub use error::{Error, Result};
#[cfg(any(unix, windows))]
pub use sync::compile_kide_rules;
pub use sync::evaluate_sync;
pub use types::{
    ACCESS_DIR, Access, AccessView, Actor, AuditEntry, CREATE_PATH, CreateSpace,
    DeviceSyncNarrowing, EffectiveSync, GuestGrant, IdentityId, Level, MemberEntry, NameBinding,
    Role, RuleOp, SETTINGS_DIR, SNAPSHOTS_DIR, SigningMode, SnapshotRecord, SpaceId, SpaceInfo,
    Subject, SyncMode, SyncPolicy, SyncRule,
};
