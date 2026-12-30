//! Access rules under attack and concurrency, without folders.

use kide::hash::{Hash, h};
use kide_spaces::devices::accept;
use kide_spaces::format::AccessEvent;
use kide_spaces::{
    Actor, CreateSpace, DeviceScope, DeviceSigner, Error, Heads, IdentityId, KeySigner, KideSpaces,
    Level, Role, RuleOp, Signer, SigningMode, SnapshotRecord, SpaceId, Spaces, Subject,
};
use std::collections::{BTreeMap, BTreeSet};

fn signer(seed: u32) -> KeySigner {
    KeySigner::from_bytes(&h(&seed.to_le_bytes()).0).unwrap()
}

fn add(k: &dyn Signer, role: Role) -> RuleOp {
    RuleOp::MemberAdd {
        key: k.public_key(),
        role,
        meta: BTreeMap::new(),
    }
}

fn remove(k: &dyn Signer) -> RuleOp {
    RuleOp::MemberRemove {
        key: k.public_key(),
    }
}

const PRIVATE: RuleOp = RuleOp::SetAccessMode { explicit: true };

fn level(sp: &KideSpaces, space: &SpaceId, k: &dyn Signer) -> Level {
    let actor = Actor::Peer {
        key: k.public_key(),
        in_everyone_scope: false,
    };
    sp.access(&actor, space).unwrap().level
}

fn group(sp: &KideSpaces, admins: &[&KeySigner]) -> SpaceId {
    let keys = admins.iter().map(|k| k.public_key()).collect();
    sp.create_group(keys, None, [1; 16], 1, admins[0]).unwrap()
}

fn child(sp: &KideSpaces, g: SpaceId, by: &dyn Signer) -> SpaceId {
    let spec = CreateSpace {
        owner: IdentityId::Group(g.0),
        parent: Some(g),
        nonce: [2; 16],
        created_at: 3,
    };
    sp.create_space(spec, by).unwrap()
}

/// An event signed on top of `parents`, whatever came after them.
fn event(space: SpaceId, parents: &[Hash], op: RuleOp, by: &dyn Signer) -> Vec<u8> {
    let r = AccessEvent::sign(space, parents.to_vec(), 9999, op, by);
    r.unwrap().1
}

/// Copies what `from` knows of `spaces` to `to`.
fn copy(from: &KideSpaces, to: &KideSpaces, spaces: &[SpaceId]) {
    for s in spaces {
        to.ingest_create(&from.export_create(s).unwrap()).unwrap();
        let mut left: Vec<Vec<u8>> = from
            .export_access_events(s)
            .unwrap()
            .into_values()
            .collect();
        while !left.is_empty() {
            let n = left.len();
            left.retain(|b| to.ingest_access_event(b).is_err());
            assert!(left.len() < n, "events that cannot be taken");
        }
    }
}

fn device(sp: &KideSpaces, person: &KeySigner, key: u32, scope: DeviceScope) -> DeviceSigner {
    let d = DeviceSigner {
        key: signer(key),
        person: person.public_key(),
    };
    let fips = Some(signer(key + 1000).public_key());
    let ok = accept(&d.person, fips, scope, &d).unwrap();
    sp.add_device(d.public_key(), fips, scope, ok, 5, person)
        .unwrap();
    d
}

#[test]
fn a_removed_admin_cannot_backdate() {
    let (a, b, x) = (signer(1), signer(2), signer(3));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b]);
    let e0 = sp.apply_rule(&g, 2, add(&signer(9), Role::Viewer), &a);
    let e0 = e0.unwrap();
    sp.apply_rule(&g, 3, remove(&b), &a).unwrap();
    // Signed after the removal, citing only what came before it.
    let puppet = event(g, &[e0], add(&x, Role::Admin), &b);
    let id = sp.ingest_access_event(&puppet).unwrap();
    assert!(sp.evaluated(&g).unwrap().void_events.contains(&id));
    assert_eq!(level(&sp, &g, &x), Level::None);
    // Nor through what the puppet then signs.
    let _ = sp.ingest_access_event(&event(g, &[id], add(&b, Role::Admin), &x));
    assert_eq!(level(&sp, &g, &b), Level::None);
    // Later events do not build on it, so they never bring it back.
    sp.apply_rule(&g, 4, add(&signer(8), Role::Viewer), &a)
        .unwrap();
    assert_eq!(level(&sp, &g, &x), Level::None);
}

#[test]
fn removing_a_parent_admin_keeps_what_they_did_in_a_child() {
    let (a, b, d) = (signer(1), signer(2), signer(4));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b]);
    sp.apply_rule(&g, 2, add(&d, Role::Editor), &a).unwrap();
    let c = child(&sp, g, &a);
    sp.apply_rule(&c, 4, PRIVATE, &b).unwrap();
    sp.apply_rule(&c, 5, add(&a, Role::Admin), &b).unwrap();
    let heads = sp.evaluated(&c).unwrap().heads.clone();
    sp.apply_rule(&g, 6, remove(&b), &a).unwrap();
    assert_eq!(level(&sp, &c, &d), Level::None, "still private");
    assert_eq!(level(&sp, &c, &a), Level::Admin);
    assert_eq!(sp.evaluated(&c).unwrap().heads, heads);
}

#[test]
fn a_removed_parent_admin_cannot_backdate_into_a_child() {
    let (a, b, x) = (signer(1), signer(2), signer(3));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b]);
    let c = child(&sp, g, &a);
    let before = sp.evaluated(&g).unwrap().heads.iter().copied().collect();
    sp.apply_rule(&g, 6, remove(&b), &a).unwrap();
    let cited = Heads::from([(g, before)]);
    let r = AccessEvent::sign_with(c, vec![], cited, Heads::new(), 1, PRIVATE, &b).unwrap();
    sp.ingest_access_event(&r.1).unwrap();
    let ev = event(c, &[r.2], add(&x, Role::Admin), &b);
    sp.ingest_access_event(&ev).unwrap();
    assert_eq!(level(&sp, &c, &b), Level::None);
    assert_eq!(level(&sp, &c, &x), Level::None);

    // It may have been private all along, so it is until an admin says.
    assert_eq!(level(&sp, &c, &a), Level::None);
    let recover = RuleOp::AdminRecover {
        reason: "locked out".into(),
    };
    sp.apply_rule(&c, 7, recover, &a).unwrap();
    let open = RuleOp::SetAccessMode { explicit: false };
    let e = sp.apply_rule(&c, 8, open, &a).unwrap();
    let everyone = signer(5);
    sp.apply_rule(&g, 9, add(&everyone, Role::Viewer), &a)
        .unwrap();
    assert_eq!(level(&sp, &c, &everyone), Level::View);
    // And it does not work twice: `e` cites the removal.
    let cited = Heads::from([(g, vec![])]);
    let r = AccessEvent::sign_with(c, vec![e], cited, Heads::new(), 1, PRIVATE, &b).unwrap();
    assert!(sp.ingest_access_event(&r.1).is_err());
    assert_eq!(level(&sp, &c, &everyone), Level::View);
}

#[test]
fn of_admins_who_remove_each_other_the_one_above_stays() {
    for order in [[0, 1], [1, 0]] {
        let (a, b, v) = (signer(1), signer(2), signer(3));
        let sp = KideSpaces::new();
        let g = group(&sp, &[&a, &b]);
        sp.apply_rule(&g, 2, add(&v, Role::Viewer), &a).unwrap();
        let h0 = sp.apply_rule(&g, 3, remove(&v), &a).unwrap();
        let both = [
            event(g, &[h0], remove(&b), &a),
            event(g, &[h0], remove(&a), &b),
        ];
        for i in order {
            assert_eq!(sp.ingest_access_event(&both[i]).is_ok(), i == 0);
        }
        assert_eq!(level(&sp, &g, &a), Level::Admin, "the creator");
        assert_eq!(level(&sp, &g, &b), Level::None);
        assert_eq!(level(&sp, &g, &v), Level::None, "removed before");
    }
}

#[test]
fn a_space_never_loses_its_last_admin() {
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b]);
    let c = child(&sp, g, &a);
    sp.apply_rule(&c, 2, PRIVATE, &a).unwrap();
    let h0 = sp.apply_rule(&c, 2, add(&b, Role::Admin), &a).unwrap();
    // Each steps down without knowing of the other.
    for k in [&a, &b] {
        let ev = event(c, &[h0], remove(k), k);
        sp.ingest_access_event(&ev).unwrap();
    }
    assert_eq!(level(&sp, &c, &a), Level::Admin);
    assert_eq!(level(&sp, &c, &b), Level::None);
    for op in [remove(&a), add(&a, Role::Viewer)] {
        assert!(matches!(
            sp.apply_rule(&c, 5, op, &a),
            Err(Error::Denied(_))
        ));
    }
}

#[test]
fn everyone_only_views_a_signed_space() {
    let (a, stranger) = (signer(1), signer(77));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a]);
    let edit = RuleOp::SetEveryone {
        level: Level::Edit,
        app_caps: BTreeSet::new(),
    };
    assert!(sp.apply_rule(&g, 2, edit.clone(), &a).is_err());
    let mode = RuleOp::SetSigningMode;
    sp.apply_rule(&g, 3, mode(SigningMode::Anonymous), &a)
        .unwrap();
    let e = sp.apply_rule(&g, 4, edit, &a).unwrap();
    assert_eq!(sp.evaluated(&g).unwrap().everyone_level, Level::Edit);
    // Being in scope is known of a peer at the door, never of an author.
    let changes = vec![h(b"t")];
    let r = SnapshotRecord::sign(g, vec![], vec![e], Heads::new(), changes, 5, &stranger);
    assert!(sp.ingest_snapshot(&r.unwrap().1).is_err());
    sp.apply_rule(&g, 6, mode(SigningMode::Signed), &a).unwrap();
    assert_eq!(sp.evaluated(&g).unwrap().everyone_level, Level::View);
}

#[test]
fn a_device_acts_within_its_scope() {
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a]);
    let phone = device(&sp, &a, 20, DeviceScope::Write);
    let laptop = device(&sp, &a, 21, DeviceScope::Admin);
    let tv = device(&sp, &a, 22, DeviceScope::Read);
    assert_eq!(level(&sp, &g, &tv), Level::View);
    assert_eq!(level(&sp, &g, &phone), Level::Edit);
    assert_eq!(level(&sp, &g, &laptop), Level::Admin);
    let op = add(&b, Role::Editor);
    assert!(matches!(
        sp.apply_rule(&g, 6, op.clone(), &phone),
        Err(Error::Denied(_))
    ));
    sp.apply_rule(&g, 6, op, &laptop).unwrap();
    assert_eq!(level(&sp, &g, &b), Level::Edit);
    assert_eq!(sp.fips_devices(&g, &|_| false, &|_| true).unwrap().len(), 3);

    // No device adds or removes devices, or founds a Space.
    assert!(sp.remove_device(phone.public_key(), 7, &laptop).is_err());
    let keys = vec![a.public_key()];
    assert!(sp.create_group(keys, None, [3; 16], 7, &laptop).is_err());

    sp.remove_device(tv.public_key(), 7, &a).unwrap();
    assert_eq!(level(&sp, &g, &tv), Level::None);
    assert_eq!(sp.fips_devices(&g, &|_| false, &|_| true).unwrap().len(), 2);
    let ok = accept(&a.public_key(), None, DeviceScope::Read, &tv).unwrap();
    let again = sp.add_device(tv.public_key(), None, DeviceScope::Read, ok, 8, &a);
    assert!(again.is_err(), "a removed key stays removed");
}

#[test]
fn a_removed_device_keeps_its_past_and_loses_its_future() {
    let (a, b, x) = (signer(1), signer(2), signer(3));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a]);
    let laptop = device(&sp, &a, 21, DeviceScope::Admin);
    let e = sp
        .apply_rule(&g, 6, add(&b, Role::Editor), &laptop)
        .unwrap();
    sp.remove_device(laptop.public_key(), 7, &a).unwrap();
    assert_eq!(level(&sp, &g, &b), Level::Edit);
    let late = event(g, &[e], add(&x, Role::Admin), &laptop);
    sp.ingest_access_event(&late).unwrap();
    assert_eq!(level(&sp, &g, &x), Level::None);
    // The person's own later event covers nothing it does not build on.
    sp.apply_rule(&g, 8, add(&signer(9), Role::Viewer), &a)
        .unwrap();
    assert_eq!(level(&sp, &g, &x), Level::None);
}

#[test]
fn a_device_claimed_by_two_people_or_on_a_fork_does_not_count() {
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b]);
    let d = device(&sp, &a, 20, DeviceScope::Admin);
    let e = sp.apply_rule(&g, 6, add(&signer(9), Role::Viewer), &d);
    e.unwrap();
    let ok = accept(&b.public_key(), None, DeviceScope::Admin, &d).unwrap();
    sp.add_device(d.public_key(), None, DeviceScope::Admin, ok, 7, &b)
        .unwrap();
    assert_eq!(level(&sp, &g, &d), Level::None, "claimed twice");
    assert_eq!(level(&sp, &g, &a), Level::Admin, "the Space still works");

    // Two peers extend one list without knowing of each other.
    let c = signer(5);
    let (p, q) = (KideSpaces::new(), KideSpaces::new());
    let first = device(&p, &c, 30, DeviceScope::Write);
    q.ingest_devices(p.export_devices(&c.public_key()).values())
        .unwrap();
    let second = device(&p, &c, 31, DeviceScope::Write);
    let third = device(&q, &c, 32, DeviceScope::Write);
    for from in [&p, &q] {
        let list = from.export_devices(&c.public_key());
        sp.ingest_devices(list.values()).unwrap();
        assert_eq!(sp.ingest_devices(list.values()), Ok(()), "again");
        // A gap in one list holds up no other.
        let (x, y) = (signer(40), signer(41));
        let other = KideSpaces::new();
        for (n, person) in [(42, &x), (43, &x), (44, &y), (45, &y)] {
            device(&other, person, n, DeviceScope::Write);
        }
        let xs = other.export_devices(&x.public_key());
        let mut all: Vec<_> = other
            .export_devices(&y.public_key())
            .into_values()
            .collect();
        let alone = KideSpaces::new();
        all.retain(|b| alone.ingest_device(b).is_err());
        all.extend(xs.values().cloned());
        let to = KideSpaces::new();
        assert!(to.ingest_devices(&all).is_err());
        assert_eq!(to.export_devices(&x.public_key()), xs);
    }
    sp.apply_rule(&g, 9, add(&c, Role::Editor), &a).unwrap();
    assert_eq!(level(&sp, &g, &first), Level::Edit);
    assert_eq!(level(&sp, &g, &second), Level::None);
    assert_eq!(level(&sp, &g, &third), Level::None);
    // Removing still works.
    sp.remove_device(first.public_key(), 10, &c).unwrap();
    assert_eq!(level(&sp, &g, &first), Level::None);
}

/// Every order of arrival gives the same policy.
#[test]
fn peers_converge_whatever_the_order() {
    let keys: Vec<KeySigner> = (1..6).map(signer).collect();
    let peers: Vec<KideSpaces> = (0..3).map(|_| KideSpaces::new()).collect();
    let g = group(&peers[0], &[&keys[0], &keys[1], &keys[2]]);
    copy(&peers[0], &peers[1], &[g]);
    copy(&peers[0], &peers[2], &[g]);
    let mut x = 7u32;
    let mut next = |n: usize| {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        (x >> 16) as usize % n
    };
    for at in 0..120 {
        let (p, by, k) = (&peers[next(3)], &keys[next(5)], &keys[next(5)]);
        let role = [Role::Viewer, Role::Editor, Role::Admin][next(3)];
        let op = match next(5) {
            0 => remove(k),
            1 => RuleOp::SetPublic {
                read_only: next(2) == 0,
            },
            2 => RuleOp::RoleSet {
                key: k.public_key(),
                role,
            },
            _ => add(k, role),
        };
        let _ = p.apply_rule(&g, at, op, by);
        if next(6) == 0 {
            copy(p, &peers[next(3)], &[g]);
        }
    }
    for (i, j) in [(0, 1), (1, 2), (2, 0), (0, 1), (1, 2)] {
        copy(&peers[i], &peers[j], &[g]);
    }
    let all: Vec<_> = peers.iter().map(|p| p.evaluated(&g).unwrap()).collect();
    assert!(all[0].valid_events.len() > 20 && !all[0].void_events.is_empty());
    assert_eq!(all[0], all[1]);
    assert_eq!(all[1], all[2]);
    let admin = |(r, _): &(Role, _)| *r == Role::Admin;
    assert!(all[0].members.values().any(admin));
}

/// The old evaluator took 330 ms for one check at 200 events.
#[test]
fn access_checks_stay_cheap() {
    let a = signer(1);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a]);
    for n in 100..180 {
        sp.apply_rule(&g, 2, add(&signer(n), Role::Viewer), &a)
            .unwrap();
    }
    let start = std::time::Instant::now();
    for _ in 0..1000 {
        assert_eq!(level(&sp, &g, &a), Level::Admin);
    }
    let each = start.elapsed() / 1000;
    assert!(each.as_millis() < 5, "{each:?} per check");
}

#[test]
fn a_concurrent_removal_or_lower_role_wins() {
    let (a, b, c) = (signer(1), signer(2), signer(3));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b]);
    let put = |parents: &[Hash], op, by| {
        let bytes = event(g, parents, op, by);
        sp.ingest_access_event(&bytes).unwrap()
    };
    let one = put(&[], add(&c, Role::Editor), &a);
    let two = put(&[], remove(&c), &b);
    assert_eq!(level(&sp, &g, &c), Level::None);
    put(&[one, two], add(&c, Role::Editor), &a);
    put(&[one, two], add(&c, Role::Viewer), &b);
    assert_eq!(level(&sp, &g, &c), Level::View);
}

#[test]
fn only_admins_change_access_or_recover() {
    let (a, c, x) = (signer(1), signer(3), signer(9));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a]);
    sp.apply_rule(&g, 2, add(&c, Role::Editor), &a).unwrap();
    let s = child(&sp, g, &a);
    let recover = RuleOp::AdminRecover {
        reason: "spoof".into(),
    };
    for op in [recover, PRIVATE, add(&x, Role::Admin)] {
        for by in [&c, &x] {
            let r = sp.apply_rule(&s, 4, op.clone(), by);
            assert!(matches!(r, Err(Error::Denied(_))), "{r:?}");
        }
    }
    assert!(sp.evaluated(&s).unwrap().valid_events.is_empty());
}

#[test]
fn circles_of_guests_or_parents_grant_nothing() {
    let (a, x) = (signer(1), signer(9));
    let sp = KideSpaces::new();
    let own = |nonce| CreateSpace {
        owner: IdentityId::Key(a.public_key()),
        parent: None,
        nonce: [nonce; 16],
        created_at: 1,
    };
    let (s, t) = (
        sp.create_space(own(1), &a).unwrap(),
        sp.create_space(own(2), &a).unwrap(),
    );
    let guests = |of| RuleOp::GuestSet {
        subject: Subject::MembersOf(of),
        level: Level::View,
        app_caps: BTreeSet::new(),
    };
    sp.apply_rule(&s, 2, guests(t), &a).unwrap();
    sp.apply_rule(&t, 2, guests(s), &a).unwrap();
    assert_eq!(level(&sp, &s, &x), Level::None);
    // No one closes a circle knowingly, but two peers may at once.
    let other = KideSpaces::new();
    copy(&sp, &other, &[s, t]);
    let under = |p| RuleOp::SetParent(Some(p));
    sp.apply_rule(&s, 3, under(t), &a).unwrap();
    assert!(sp.apply_rule(&t, 3, under(s), &a).is_err());
    other.apply_rule(&t, 3, under(s), &a).unwrap();
    copy(&other, &sp, &[s, t]);
    for space in [s, t] {
        assert_eq!(level(&sp, &space, &x), Level::None);
        assert_eq!(level(&sp, &space, &a), Level::Admin, "its owner");
    }
    sp.apply_rule(&t, 4, RuleOp::SetParent(None), &a).unwrap();
    assert_eq!(sp.evaluated(&t).unwrap().parent, None);
}
