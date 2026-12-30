//! Kide core hook adapters (`Admission`, `KeysAt`, `ReadRule`), with no change to
//! `kide`. The one for `Pulling::review` is in `review`.

use crate::iface::Spaces;
use crate::store::KideSpaces;
use crate::types::{ACCESS_DIR, Actor, DEVICES_DIR, SpaceId};
use kide::auth::PeerKey;
use kide::format::path::SNAPSHOTS;
use kide::protocol::{Admission, ReadRule};
use kide::transport::{KeysAt, fips};
use std::net::IpAddr;
use std::sync::Arc;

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

/// Builds the `KeysAt` of `kide::transport::Server::mutual` over FIPS: from
/// the address of a FIPS node, only the devices on that node that may read the
/// Space when they prove their key. Someone removed during a session is cut
/// off only with `spaces_read_rule` too, and even then may still fetch every
/// file listed in a folder the session had read; ending sessions, live ones
/// included, is up to the application.
pub fn spaces_fips_keys(
    spaces: Arc<KideSpaces>,
    space_id: SpaceId,
    everyone: EveryoneScope,
) -> Box<KeysAt> {
    Box::new(move |from: IpAddr| {
        let here = |node: &PeerKey| fips::address(node) == from;
        let devices = spaces.fips_devices(&space_id, &*everyone, &here);
        // A Space that can't be read here admits no one.
        devices.map_or(vec![], |d| d.into_keys().collect())
    })
}

/// Builds a Kide `ReadRule` from any `Spaces` backend.
/// - Unauthorized callers read nothing.
/// - Who reads only because the Space is public, with a key or without,
///   never reads who has access
///   (`.kide-space/access/`) or people's devices (`.kide-space/devices/`),
///   nor tree snapshots, which may hold both.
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
        let within = |dir: &str| {
            let rest = path.strip_prefix(dir);
            rest.is_some_and(|r| r.is_empty() || r.starts_with('/'))
        };
        // A tree snapshot may hold any file of the folder, those two too.
        let snapshot = path.starts_with(SNAPSHOTS);
        !acc.via_public || !(within(ACCESS_DIR) || within(DEVICES_DIR) || snapshot)
    })
}
