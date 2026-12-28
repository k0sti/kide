//! Kide Spaces: optional identity-owned Spaces, access-rules DAG, signed
//! change-set verification, naming and selective sync above neutral Kide core.

#[cfg(test)]
extern crate self as kide_spaces; // for `tests/common`

pub mod crypto;
pub mod dag;
pub mod devices;
pub mod error;
#[cfg(test)]
mod flood_tests;
pub mod format;
mod grants;
pub mod hooks;
pub mod iface;
mod log;
pub mod npub;
#[cfg(any(unix, windows))]
mod review;
mod rings;
mod state;
pub mod store;
pub mod sync;
pub mod types;

pub use crypto::{DeviceSigner, KeySigner, Signer};
pub use dag::{EvaluatedSpace, MAX_EVENTS, MAX_RESOLUTION_DEPTH, matches_name};
pub use devices::DeviceScope;
pub use error::{Error, Result};
pub use hooks::{EveryoneScope, spaces_admission, spaces_fips_keys, spaces_read_rule};
pub use iface::Spaces;
#[cfg(any(unix, windows))]
pub use review::spaces_review_pull;
pub use store::{Approvals, KideSpaces, is_settings_path};
#[cfg(any(unix, windows))]
pub use sync::compile_kide_rules;
pub use sync::evaluate_sync;
pub use types::{
    ACCESS_DIR, Access, AccessView, Actor, AuditEntry, CREATE_PATH, CreateSpace, DEVICES_DIR,
    DeviceSyncNarrowing, EffectiveSync, GuestGrant, Heads, IdentityId, Level, MemberEntry,
    NameBinding, Role, RuleOp, SETTINGS_DIR, SNAPSHOTS_DIR, SigningMode, SnapshotRecord, SpaceId,
    SpaceInfo, Subject, SyncMode, SyncPolicy, SyncRule,
};
