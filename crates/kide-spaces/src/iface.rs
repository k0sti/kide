//! Swappable `Spaces` trait and conformance suite.
//!
//! The trait is blocking, uses only the standard library and builds for
//! wasm32. `KideSpaces` implements it; an application with access rules of
//! its own can too.

use crate::crypto::Signer;
use crate::error::Result;
use crate::types::{
    Access, AccessView, Actor, CreateSpace, DeviceSyncNarrowing, EffectiveSync, IdentityId, RuleOp,
    SpaceId, SpaceInfo,
};
use kide::auth::PeerKey;
use kide::hash::Hash;

/// Swappable Spaces backend.
pub trait Spaces: Send + Sync {
    fn space(&self, id: &SpaceId) -> Result<SpaceInfo>;
    fn children(&self, parent: &SpaceId) -> Result<Vec<SpaceInfo>>;
    fn resolve_name(&self, owner: &IdentityId, name: &str, now: u64) -> Result<Option<SpaceId>>;
    fn access(&self, actor: &Actor, space: &SpaceId) -> Result<Access>;
    fn access_view(&self, actor: &Actor, space: &SpaceId) -> Result<AccessView>;

    fn create_space(&self, spec: CreateSpace, signer: &dyn Signer) -> Result<SpaceId>;
    fn create_group(
        &self,
        admins: Vec<PeerKey>,
        parent: Option<SpaceId>,
        nonce: [u8; 16],
        created_at: u64,
        signer: &dyn Signer,
    ) -> Result<SpaceId>;
    fn apply_rule(&self, space: &SpaceId, at: u64, op: RuleOp, signer: &dyn Signer)
    -> Result<Hash>;
    fn effective_sync(
        &self,
        actor: &Actor,
        space: &SpaceId,
        device: &DeviceSyncNarrowing,
    ) -> Result<EffectiveSync>;
}

/// Reusable conformance checks for any `Spaces` implementation .
pub mod conformance {
    use super::*;
    use crate::crypto::KeySigner;
    use crate::types::{Level, Role, SigningMode, Subject, SyncMode, SyncPolicy, SyncRule};
    use kide::hash::h;
    use std::collections::{BTreeMap, BTreeSet};

    fn key(seed: u8) -> KeySigner {
        KeySigner::from_bytes(&h(&[seed]).0).expect("non-zero seed key")
    }

    pub fn verify_spaces_backend(backend: &dyn Spaces) {
        let alice = key(1);
        let bob = key(2);
        let carol = key(3);
        let guest = key(4);

        // 1. Personal root Space.
        let personal = backend
            .create_space(
                CreateSpace {
                    owner: IdentityId::Key(alice.public_key()),
                    parent: None,
                    nonce: [1; 16],
                    created_at: 100,
                },
                &alice,
            )
            .expect("create personal");
        let a_peer = Actor::Peer {
            key: alice.public_key(),
            in_everyone_scope: true,
        };
        let b_peer = Actor::Peer {
            key: bob.public_key(),
            in_everyone_scope: true,
        };
        let c_peer = Actor::Peer {
            key: carol.public_key(),
            in_everyone_scope: false,
        };
        let g_peer = Actor::Peer {
            key: guest.public_key(),
            in_everyone_scope: false,
        };

        assert!(
            backend
                .access(&a_peer, &personal)
                .expect("alice")
                .is_admin()
        );
        assert_eq!(
            backend.access(&b_peer, &personal).expect("bob").level,
            Level::None
        );
        assert_eq!(
            backend
                .access(&Actor::Public, &personal)
                .expect("pub")
                .level,
            Level::None
        );

        // Non-admin cannot mutate.
        assert!(
            backend
                .apply_rule(&personal, 101, RuleOp::SetPublic { read_only: true }, &bob)
                .is_err()
        );

        // 2. Group root + inherited child + private explicit child + parent-admin recovery.
        let group = backend
            .create_group(
                vec![alice.public_key(), bob.public_key()],
                None,
                [2; 16],
                200,
                &alice,
            )
            .expect("create group");
        backend
            .apply_rule(
                &group,
                201,
                RuleOp::MemberAdd {
                    key: carol.public_key(),
                    role: Role::Editor,
                    meta: BTreeMap::new(),
                },
                &alice,
            )
            .expect("add carol");

        let inherited = backend
            .create_space(
                CreateSpace {
                    owner: IdentityId::Group(group.0),
                    parent: Some(group),
                    nonce: [3; 16],
                    created_at: 202,
                },
                &alice,
            )
            .expect("inherited child");
        assert!(
            backend
                .access(&b_peer, &inherited)
                .expect("b inh")
                .is_admin()
        );
        assert_eq!(
            backend.access(&c_peer, &inherited).expect("c inh").level,
            Level::Edit
        );

        let private_child = backend
            .create_space(
                CreateSpace {
                    owner: IdentityId::Group(group.0),
                    parent: Some(group),
                    nonce: [4; 16],
                    created_at: 203,
                },
                &alice,
            )
            .expect("private child");
        backend
            .apply_rule(
                &private_child,
                204,
                RuleOp::SetAccessMode { explicit: true },
                &alice,
            )
            .expect("explicit");
        backend
            .apply_rule(
                &private_child,
                205,
                RuleOp::MemberAdd {
                    key: carol.public_key(),
                    role: Role::Editor,
                    meta: BTreeMap::new(),
                },
                &alice,
            )
            .expect("add carol to child");
        let b_priv = backend.access(&b_peer, &private_child).expect("b priv");
        assert!(!b_priv.can_read());
        assert!(b_priv.oversee_only);

        // Parent admin B recovers visibly.
        backend
            .apply_rule(
                &private_child,
                206,
                RuleOp::AdminRecover {
                    reason: "recovery check".into(),
                },
                &bob,
            )
            .expect("recover");
        assert!(
            backend
                .access(&b_peer, &private_child)
                .expect("b recovered")
                .is_admin()
        );
        let view = backend.access_view(&b_peer, &private_child).expect("view");
        assert_eq!(view.audit.len(), 1);

        // 3. Guest on child without joining parent.
        backend
            .apply_rule(
                &private_child,
                207,
                RuleOp::GuestSet {
                    subject: Subject::Identity(IdentityId::Key(guest.public_key())),
                    level: Level::Edit,
                    app_caps: BTreeSet::new(),
                },
                &alice,
            )
            .expect("guest set");
        assert_eq!(
            backend.access(&g_peer, &group).expect("g parent").level,
            Level::None
        );
        let g_child = backend.access(&g_peer, &private_child).expect("g child");
        assert_eq!(g_child.level, Level::Edit);
        assert!(g_child.is_guest);

        // 4. Everyone vs Public (read-only).
        backend
            .apply_rule(
                &inherited,
                208,
                RuleOp::SetEveryone {
                    level: Level::View,
                    app_caps: BTreeSet::new(),
                },
                &alice,
            )
            .expect("everyone");
        assert_eq!(
            backend
                .access(&Actor::Public, &inherited)
                .expect("pub off")
                .level,
            Level::None
        );
        let outside_in_scope = Actor::Peer {
            key: guest.public_key(),
            in_everyone_scope: true,
        };
        assert_eq!(
            backend
                .access(&outside_in_scope, &inherited)
                .expect("ev")
                .level,
            Level::View
        );

        backend
            .apply_rule(
                &inherited,
                209,
                RuleOp::SetPublic { read_only: true },
                &alice,
            )
            .expect("public on");
        let pub_acc = backend.access(&Actor::Public, &inherited).expect("pub on");
        assert_eq!(pub_acc.level, Level::View);
        assert!(!pub_acc.can_write());

        // 5. Naming & rename grace period.
        backend
            .apply_rule(
                &inherited,
                210,
                RuleOp::NameClaim {
                    name: "v1".into(),
                    previous: None,
                    grace_until: None,
                },
                &alice,
            )
            .expect("name v1");
        assert_eq!(
            backend
                .resolve_name(&IdentityId::Group(group.0), "v1", 211)
                .expect("res v1"),
            Some(inherited)
        );
        backend
            .apply_rule(
                &inherited,
                212,
                RuleOp::NameClaim {
                    name: "v2".into(),
                    previous: Some("v1".into()),
                    grace_until: Some(300),
                },
                &alice,
            )
            .expect("rename v2");
        assert_eq!(
            backend
                .resolve_name(&IdentityId::Group(group.0), "v1", 250)
                .expect("grace active"),
            Some(inherited)
        );
        assert_eq!(
            backend
                .resolve_name(&IdentityId::Group(group.0), "v1", 301)
                .expect("grace expired"),
            None
        );

        // 6. Selective sync narrowing & signing mode.
        backend
            .apply_rule(
                &inherited,
                213,
                RuleOp::SetSigningMode(SigningMode::Anonymous),
                &alice,
            )
            .expect("anon");
        assert_eq!(
            backend.space(&inherited).expect("info").signing_mode,
            SigningMode::Anonymous
        );
        backend
            .apply_rule(
                &inherited,
                214,
                RuleOp::SetSyncPolicy(SyncPolicy {
                    mode: SyncMode::All,
                    members_only: false,
                    rules: vec![SyncRule {
                        include: false,
                        pattern: "tmp".into(),
                    }],
                }),
                &alice,
            )
            .expect("sync policy");
        let eff = backend
            .effective_sync(
                &c_peer,
                &inherited,
                &DeviceSyncNarrowing {
                    extra_excludes: vec!["videos".into()],
                    ..DeviceSyncNarrowing::default()
                },
            )
            .expect("eff sync");
        assert!(eff.enabled);
        assert!(!eff.read_only);
        assert!(
            eff.rules
                .iter()
                .any(|r| !r.include && r.pattern == "videos")
        );
    }
}
