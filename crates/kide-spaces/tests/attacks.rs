//! What someone who lost access, or never had it, may try: each test is an
//! attack that must fail. Most are from an independent review.

use kide::hash::{Hash, h};
use kide_spaces::devices::accept;
use kide_spaces::devices::{DeviceOp, DeviceRecord};
use kide_spaces::format::AccessEvent;
use kide_spaces::*;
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
const INHERIT: RuleOp = RuleOp::SetAccessMode { explicit: false };
fn lv(sp: &KideSpaces, s: &SpaceId, k: &dyn Signer) -> Result<Level> {
    sp.access(
        &Actor::Peer {
            key: k.public_key(),
            in_everyone_scope: false,
        },
        s,
    )
    .map(|a| a.level)
}
fn group(sp: &KideSpaces, admins: &[&KeySigner], n: u8) -> SpaceId {
    sp.create_group(
        admins.iter().map(|k| k.public_key()).collect(),
        None,
        [n; 16],
        1,
        admins[0],
    )
    .unwrap()
}
fn child(sp: &KideSpaces, g: SpaceId, by: &dyn Signer) -> SpaceId {
    sp.create_space(
        CreateSpace {
            owner: IdentityId::Group(g.0),
            parent: Some(g),
            nonce: [2; 16],
            created_at: 3,
        },
        by,
    )
    .unwrap()
}
fn own(sp: &KideSpaces, a: &KeySigner, n: u8) -> SpaceId {
    sp.create_space(
        CreateSpace {
            owner: IdentityId::Key(a.public_key()),
            parent: None,
            nonce: [n; 16],
            created_at: 3,
        },
        a,
    )
    .unwrap()
}
fn heads(sp: &KideSpaces, s: &SpaceId) -> Vec<Hash> {
    sp.evaluated(s).unwrap().heads.iter().copied().collect()
}
fn ev(s: SpaceId, p: &[Hash], cx: Heads, op: RuleOp, by: &dyn Signer) -> (Vec<u8>, Hash) {
    let r = AccessEvent::sign_with(s, p.to_vec(), cx, Heads::new(), 9999, op, by).unwrap();
    (r.1, r.2)
}
fn device(sp: &KideSpaces, person: &KeySigner, key: u32) -> DeviceSigner {
    let d = DeviceSigner {
        key: signer(key),
        person: person.public_key(),
    };
    let ok = accept(&d.person, None, DeviceScope::Admin, &d).unwrap();
    sp.add_device(d.public_key(), None, DeviceScope::Admin, ok, 5, person)
        .unwrap();
    d
}

/// removed editor releases own late snapshot by own device-removal record
#[test]
fn no_one_releases_their_own_snapshots() {
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let e0 = sp.apply_rule(&g, 2, add(&b, Role::Editor), &a).unwrap();
    sp.apply_rule(&g, 3, remove(&b), &a).unwrap();
    let ch = h(b"evil");
    let s = SnapshotRecord::sign(g, vec![], vec![e0], Heads::new(), vec![ch], 9, &b).unwrap();
    sp.ingest_snapshot(&s.1).unwrap();
    assert!(!sp.approvals(&g).unwrap().changes.contains(&ch));
    let seen = Heads::from([(g, vec![s.2])]);
    let r = DeviceRecord::sign(
        signer(77).public_key(),
        DeviceOp::Remove { seen },
        None,
        9,
        &b,
    )
    .unwrap();
    sp.ingest_device(&r.1).unwrap();
    assert!(
        !sp.approvals(&g).unwrap().changes.contains(&ch),
        "removed editor's late content is in force"
    );
}

/// removed parent admin releases own late access events
#[test]
fn no_one_releases_their_own_events() {
    let (a, b, x) = (signer(1), signer(2), signer(3));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let c = child(&sp, g, &a);
    let old = Heads::from([(g, heads(&sp, &g))]);
    sp.apply_rule(&g, 6, remove(&b), &a).unwrap();
    let e1 = ev(c, &[], old, PRIVATE, &b);
    let e2 = ev(c, &[e1.1], Heads::new(), add(&x, Role::Admin), &b);
    sp.ingest_access_event(&e1.0).unwrap();
    sp.ingest_access_event(&e2.0).unwrap();
    assert_eq!(lv(&sp, &c, &x), Ok(Level::None));
    let seen = Heads::from([(c, vec![e2.1])]);
    let r = DeviceRecord::sign(
        signer(77).public_key(),
        DeviceOp::Remove { seen },
        None,
        9,
        &b,
    )
    .unwrap();
    sp.ingest_device(&r.1).unwrap();
    assert_eq!(
        (lv(&sp, &c, &b), lv(&sp, &c, &x)),
        (Ok(Level::None), Ok(Level::None))
    );
}

/// admin of a guest set (view only) releases held snapshots of its host Space
#[test]
fn a_viewing_group_releases_nothing() {
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let t = group(&sp, &[&b], 9);
    sp.apply_rule(
        &g,
        2,
        RuleOp::GuestSet {
            subject: Subject::MembersOf(t),
            level: Level::View,
            app_caps: BTreeSet::new(),
        },
        &a,
    )
    .unwrap();
    let e0 = sp.apply_rule(&g, 2, add(&b, Role::Editor), &a).unwrap();
    sp.apply_rule(&g, 3, remove(&b), &a).unwrap();
    let ch = h(b"evil");
    let s = SnapshotRecord::sign(g, vec![], vec![e0], Heads::new(), vec![ch], 9, &b).unwrap();
    sp.ingest_snapshot(&s.1).unwrap();
    assert!(!sp.approvals(&g).unwrap().changes.contains(&ch));
    let seen = Heads::from([(g, vec![s.2])]);
    let e = AccessEvent::sign_with(
        t,
        vec![],
        Heads::new(),
        seen,
        9,
        RuleOp::SetPublic { read_only: false },
        &b,
    )
    .unwrap();
    sp.ingest_access_event(&e.1).unwrap();
    assert!(
        !sp.approvals(&g).unwrap().changes.contains(&ch),
        "viewer guest released it"
    );
}

/// own list dropped: a former list admin brings it back
#[test]
fn a_dropped_list_does_not_come_back() {
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let s = own(&sp, &a, 1);
    sp.apply_rule(&s, 2, PRIVATE, &a).unwrap();
    let e = sp.apply_rule(&s, 3, add(&b, Role::Admin), &a).unwrap();
    sp.apply_rule(&s, 4, INHERIT, &a).unwrap();
    assert_eq!(lv(&sp, &s, &b), Ok(Level::None));
    sp.ingest_access_event(&ev(s, &[e], Heads::new(), PRIVATE, &b).0)
        .unwrap();
    assert_eq!(lv(&sp, &s, &b), Ok(Level::None));
}

/// moved to another parent: admins of the old one come back
#[test]
fn admins_of_the_old_parent_do_not_come_back() {
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g1 = group(&sp, &[&a, &b], 1);
    let g2 = group(&sp, &[&a], 5);
    let c = child(&sp, g1, &a);
    let old = Heads::from([(g1, heads(&sp, &g1))]);
    sp.apply_rule(&c, 6, RuleOp::SetParent(Some(g2)), &a)
        .unwrap();
    assert_eq!(lv(&sp, &c, &b), Ok(Level::None));
    let late = ev(c, &[], old.clone(), PRIVATE, &b);
    sp.ingest_access_event(&late.0).unwrap();
    assert_eq!(lv(&sp, &c, &b), Ok(Level::None));
}

/// a removed admin device shuts everyone out, as often as it likes
#[test]
fn a_removed_device_locks_no_one_out() {
    let (a, v) = (signer(1), signer(4));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    sp.apply_rule(&g, 2, add(&v, Role::Editor), &a).unwrap();
    let c = child(&sp, g, &a);
    let d = device(&sp, &a, 20);
    sp.remove_device(d.public_key(), 7, &a).unwrap();
    let mut bricked = 0;
    for _ in 0..5 {
        let cx = Heads::from([(g, heads(&sp, &g))]);
        sp.ingest_access_event(&ev(c, &heads(&sp, &c), cx, PRIVATE, &d).0)
            .unwrap();
        if lv(&sp, &c, &a) == Ok(Level::None) && lv(&sp, &c, &v) == Ok(Level::None) {
            bricked += 1;
        }
        let _ = sp.apply_rule(&c, 8, INHERIT, &a);
    }
    assert_eq!(bricked, 0);
}

/// G cannot be evaluated: what its removal voided in C counts again
fn lose_a_parent_event(dir: &std::path::Path) {
    let (a, b, x) = (signer(1), signer(2), signer(3));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let c = child(&sp, g, &a);
    let old = Heads::from([(g, heads(&sp, &g))]);
    let rm = sp.apply_rule(&g, 6, remove(&b), &a).unwrap();
    sp.apply_rule(&g, 7, add(&signer(8), Role::Viewer), &a)
        .unwrap();
    let e1 = ev(c, &[], old, PRIVATE, &b);
    let e2 = ev(c, &[e1.1], Heads::new(), add(&x, Role::Admin), &b);
    sp.ingest_access_event(&e1.0).unwrap();
    sp.ingest_access_event(&e2.0).unwrap();
    assert_eq!(lv(&sp, &c, &x), Ok(Level::None));
    sp.attach_folder(&g, &dir.join("g")).unwrap();
    sp.attach_folder(&c, &dir.join("c")).unwrap();
    std::fs::remove_file(
        dir.join("g")
            .join(ACCESS_DIR)
            .join(format!("{}.event", rm.to_hex())),
    )
    .unwrap();
    let re = KideSpaces::new();
    re.load_folder(&dir.join("g")).unwrap();
    re.load_folder(&dir.join("c")).unwrap();
    assert_ne!(lv(&re, &c, &x), Ok(Level::Admin));
}
#[test]
fn a_missing_parent_event_opens_nothing() {
    let d = std::env::temp_dir().join(format!("adv7-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let r = std::panic::catch_unwind(|| lose_a_parent_event(&d));
    let _ = std::fs::remove_dir_all(&d);
    r.unwrap();
}

/// a failed load leaves the founding policy in place
#[test]
fn a_failed_load_leaves_no_half_policy() {
    let dir = std::env::temp_dir().join(format!("adv8-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    device(&sp, &a, 20);
    let first = *sp.export_devices(&a.public_key()).keys().next().unwrap();
    device(&sp, &a, 21);
    sp.apply_rule(&g, 6, remove(&b), &a).unwrap();
    sp.attach_folder(&g, &dir).unwrap();
    let p = dir
        .join(DEVICES_DIR)
        .join(kide::hash::to_hex(&a.public_key()))
        .join(format!("{}.event", first.to_hex()));
    std::fs::remove_file(p).unwrap();
    let re = KideSpaces::new();
    let _ = re.load_folder(&dir);
    let l = lv(&re, &g, &b);
    let _ = std::fs::remove_dir_all(&dir);
    assert_ne!(l, Ok(Level::Admin));
}

/// one author whose access is unknown stops all content
#[test]
fn an_unknown_author_holds_up_only_themselves() {
    let (a, b, t) = (signer(1), signer(2), signer(6));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let tt = group(&sp, &[&t], 9);
    sp.apply_rule(
        &g,
        2,
        RuleOp::GuestSet {
            subject: Subject::MembersOf(tt),
            level: Level::View,
            app_caps: BTreeSet::new(),
        },
        &a,
    )
    .unwrap();
    let e0 = sp.apply_rule(&g, 2, add(&b, Role::Editor), &a).unwrap();
    let sb = SnapshotRecord::sign(g, vec![], vec![e0], Heads::new(), vec![h(b"1")], 9, &b).unwrap();
    let sa = SnapshotRecord::sign(g, vec![], vec![e0], Heads::new(), vec![h(b"2")], 9, &a).unwrap();
    // a peer that cannot read T
    let q = KideSpaces::new();
    q.ingest_create(&sp.export_create(&g).unwrap()).unwrap();
    let mut evs: Vec<_> = sp.export_access_events(&g).unwrap().into_values().collect();
    for _ in 0..3 {
        evs.retain(|e| q.ingest_access_event(e).is_err());
    }
    q.ingest_snapshot(&sb.1).unwrap();
    q.ingest_snapshot(&sa.1).unwrap();
    assert!(q.approvals(&g).is_ok());
    sp.apply_rule(&g, 3, remove(&b), &a).unwrap();
    for e in sp.export_access_events(&g).unwrap().values() {
        let _ = q.ingest_access_event(e);
    }
    let r = q.approvals(&g);
    assert!(r.is_ok(), "{r:?}");
}

/// a void event cited by an accomplice's snapshot stops all signing
#[test]
fn void_heads_do_not_stop_signing() {
    let (a, b, e, carol) = (signer(1), signer(2), signer(5), signer(6));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    sp.apply_rule(&g, 2, add(&e, Role::Editor), &a).unwrap();
    sp.apply_rule(&g, 2, add(&carol, Role::Editor), &a).unwrap();
    let c = child(&sp, g, &a);
    let old = Heads::from([(g, heads(&sp, &g))]);
    sp.apply_rule(&g, 6, remove(&b), &a).unwrap();
    let e1 = ev(c, &[], old, PRIVATE, &b);
    let e2 = ev(c, &[e1.1], Heads::new(), add(&e, Role::Editor), &b);
    sp.ingest_access_event(&e1.0).unwrap();
    sp.ingest_access_event(&e2.0).unwrap();
    // an admin repairs what is known to be possible
    sp.apply_rule(&c, 7, RuleOp::AdminRecover { reason: "r".into() }, &a)
        .unwrap();
    sp.apply_rule(&c, 8, INHERIT, &a).unwrap();
    assert_eq!(lv(&sp, &c, &carol), Ok(Level::Edit));
    let p =
        SnapshotRecord::sign(c, vec![], vec![e2.1], Heads::new(), vec![h(b"x")], 9, &e).unwrap();
    sp.ingest_snapshot(&p.1).unwrap();
    let entry = kide::format::manifest::PathEntry {
        path: "n.md".into(),
        version: h(b"v"),
        size: 1,
        mtime: 1,
    };
    for k in [&carol, &a] {
        sp.sign_snapshot(&c, std::slice::from_ref(&entry), 10, k)
            .unwrap();
    }
    // removing the accomplice does not help
    sp.apply_rule(&g, 11, remove(&e), &a).unwrap();
    let entry = kide::format::manifest::PathEntry {
        path: "n2.md".into(),
        version: h(b"v2"),
        size: 1,
        mtime: 1,
    };
    let r = sp.sign_snapshot(&c, &[entry], 10, &carol).map(|_| ());
    assert!(r.is_ok(), "{r:?}");
}

/// Backdated events of a removed admin: few are kept, each of a bounded size.
#[test]
fn void_events_are_limited() {
    if std::env::var_os("KIDE_FULL").is_none() {
        return;
    }
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    sp.apply_rule(&g, 6, remove(&b), &a).unwrap();
    let meta = |n: usize| RuleOp::SetAppMeta {
        key: "k".into(),
        value: Some("x".repeat(n)),
    };
    let big = ev(g, &[], Heads::new(), meta(1 << 20), &b);
    assert!(sp.ingest_access_event(&big.0).is_err());
    let one = ev(g, &[], Heads::new(), meta(1000), &b);
    sp.ingest_access_event(&one.0).unwrap();
    let (mut parents, mut last) = (vec![one.1], vec![]);
    for i in 0..700u32 {
        let e = ev(
            g,
            &parents,
            Heads::new(),
            add(&signer(1000 + i), Role::Viewer),
            &b,
        );
        if sp.ingest_access_event(&e.0).is_err() {
            break;
        }
        last.push(e.1);
        // Pairs, so that states are settled again at each step.
        if last.len() == 2 {
            parents = std::mem::take(&mut last);
        }
    }
    let e = sp.evaluated(&g).unwrap();
    assert!(
        (400..=512).contains(&e.void_events.len()),
        "{}",
        e.void_events.len()
    );
    // The Space goes on.
    let c = signer(5);
    sp.apply_rule(&g, 7, add(&c, Role::Editor), &a).unwrap();
    assert_eq!(lv(&sp, &g, &c), Ok(Level::Edit));
}

/// Held snapshots of a removed editor are limited too.
#[test]
fn held_snapshots_are_limited() {
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let e0 = sp.apply_rule(&g, 2, add(&b, Role::Editor), &a).unwrap();
    sp.apply_rule(&g, 3, remove(&b), &a).unwrap();
    let sign = |i: u32| {
        let change = vec![h(&i.to_le_bytes())];
        SnapshotRecord::sign(g, vec![], vec![e0], Heads::new(), change, 9, &b)
            .unwrap()
            .1
    };
    let taken = (0..300).filter(|i| sp.ingest_snapshot(&sign(*i)).is_ok());
    assert_eq!(taken.count(), 256);
    assert_eq!(sp.approvals(&g).unwrap().held.len(), 256);
}

/// a Space that can never be evaluated breaks listing children
#[test]
fn a_forged_child_does_not_break_the_list() {
    let (a, m) = (signer(1), signer(9));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    child(&sp, g, &a);
    let q = KideSpaces::new();
    let forged = kide_spaces::format::CreateEvent::sign_space(
        IdentityId::Group(g.0),
        None,
        Heads::from([(g, vec![])]),
        [7; 16],
        1,
        &m,
    )
    .unwrap();
    q.ingest_create(&forged.1).unwrap();
    q.ingest_create(&sp.export_create(&g).unwrap()).unwrap();
    let r = q.children(&g);
    assert!(r.is_ok(), "{r:?}");
}
/// whoever holds a device key undoes all it ever signed, for good
#[test]
fn a_second_claim_does_not_void_the_past() {
    let (a, b, m) = (signer(1), signer(2), signer(66));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let d = device(&sp, &a, 20);
    sp.apply_rule(&g, 6, add(&b, Role::Editor), &d).unwrap();
    sp.remove_device(d.public_key(), 7, &a).unwrap();
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let d = device(&sp, &a, 20);
    sp.apply_rule(&g, 6, add(&b, Role::Editor), &d).unwrap();
    let ok = accept(&m.public_key(), None, DeviceScope::Read, &d).unwrap();
    sp.add_device(d.public_key(), None, DeviceScope::Read, ok, 5, &m)
        .unwrap();
    sp.remove_device(d.public_key(), 7, &a).unwrap();
    assert_eq!(lv(&sp, &g, &b), Ok(Level::Edit));
}
/// guest on trust: a creator removed from the parent stays admin
#[test]
fn a_creator_is_not_trusted_forever() {
    let (a, b, guest) = (signer(1), signer(2), signer(7));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let c = child(&sp, g, &b);
    let gs = |k: &KeySigner| RuleOp::GuestSet {
        subject: Subject::Identity(IdentityId::Key(k.public_key())),
        level: Level::Edit,
        app_caps: BTreeSet::new(),
    };
    sp.apply_rule(&g, 3, remove(&b), &a).unwrap();
    let e = sp.apply_rule(&c, 4, gs(&guest), &a).unwrap();
    let q = KideSpaces::new();
    q.ingest_create(&sp.export_create(&c).unwrap()).unwrap();
    q.trust_access(&c, &[e], &[a.public_key()]).unwrap();
    for x in sp.export_access_events(&c).unwrap().values() {
        q.ingest_access_event(x).unwrap();
    }
    let s =
        SnapshotRecord::sign(c, vec![], vec![e], Heads::new(), vec![h(b"evil")], 9, &b).unwrap();
    assert!(q.ingest_snapshot(&s.1).is_err());
    assert_eq!(lv(&q, &c, &a), Ok(Level::Edit), "named by the invitation");
    assert!(lv(&q, &c, &b).is_err(), "unknown");
}

/// A late event does not vouch for another through its own `seen` list.
#[test]
fn void_events_release_nothing() {
    let (a, b, x) = (signer(1), signer(2), signer(3));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let c = child(&sp, g, &a);
    let old = Heads::from([(g, heads(&sp, &g))]);
    sp.apply_rule(&g, 6, remove(&b), &a).unwrap();
    let e1 = ev(c, &[], old.clone(), add(&x, Role::Admin), &b);
    let e2 = ev(c, &[e1.1], old.clone(), PRIVATE, &b);
    let seen = Heads::from([(c, vec![e2.1])]);
    let public = RuleOp::SetPublic { read_only: false };
    let e3 = AccessEvent::sign_with(c, vec![], old, seen, 9, public, &b).unwrap();
    for e in [&e1.0, &e2.0, &e3.1] {
        sp.ingest_access_event(e).unwrap();
    }
    assert_eq!(sp.evaluated(&c).unwrap().void_events.len(), 3);
    assert_eq!(lv(&sp, &c, &x), Ok(Level::None));
}

/// An admin whom only void events made one cannot lock everyone out, again
/// and again, on top of each repair.
#[test]
fn a_puppet_locks_no_one_out() {
    let (a, x) = (signer(1), signer(3));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let c = child(&sp, g, &a);
    let d = device(&sp, &a, 20);
    sp.remove_device(d.public_key(), 7, &a).unwrap();
    for _ in 0..3 {
        let cx = Heads::from([(g, heads(&sp, &g))]);
        let e1 = ev(c, &heads(&sp, &c), cx.clone(), add(&x, Role::Admin), &d);
        let e2 = ev(c, &[e1.1], cx.clone(), PRIVATE, &d);
        let e3 = ev(c, &[e2.1], cx, INHERIT, &x);
        let e4 = ev(c, &[e2.1], Heads::new(), PRIVATE, &x);
        for e in [&e1.0, &e2.0, &e3.0, &e4.0] {
            let _ = sp.ingest_access_event(e);
        }
        assert_eq!(lv(&sp, &c, &a), Ok(Level::Admin));
        assert_eq!(lv(&sp, &c, &x), Ok(Level::None));
        let name = RuleOp::SetPublic { read_only: false };
        sp.apply_rule(&c, 8, name, &a).unwrap();
    }
}

/// Moved away from a junior admin's reach, who backdates another move.
#[test]
fn a_backdated_move_does_not_win() {
    let (a, b, v) = (signer(1), signer(2), signer(4));
    let sp = KideSpaces::new();
    let g1 = group(&sp, &[&a], 1);
    sp.apply_rule(&g1, 2, add(&b, Role::Admin), &a).unwrap();
    let g2 = group(&sp, &[&a], 5);
    // One leaves the senior admin out, the other does not.
    let (evil, sly) = (group(&sp, &[&b], 9), group(&sp, &[&b, &a], 10));
    let c = child(&sp, g1, &a);
    let cx = Heads::from([(g1, heads(&sp, &g1)), (evil, vec![]), (sly, vec![])]);
    for i in 0..3 {
        let e = RuleOp::SetAppMeta {
            key: format!("k{i}"),
            value: Some("v".into()),
        };
        sp.apply_rule(&c, 4, e, &a).unwrap();
    }
    let to = |p| RuleOp::SetParent(Some(p));
    sp.apply_rule(&c, 6, to(g2), &a).unwrap();
    sp.apply_rule(&g2, 7, add(&v, Role::Editor), &a).unwrap();
    sp.apply_rule(&c, 8, RuleOp::SetPublic { read_only: false }, &a)
        .unwrap();
    let out = ev(c, &[], cx.clone(), to(evil), &b);
    assert!(sp.ingest_access_event(&out.0).is_err());
    sp.ingest_access_event(&ev(c, &[], cx, to(sly), &b).0)
        .unwrap();
    let e = sp.evaluated(&c).unwrap();
    assert_eq!((e.parent, e.void_events.len()), (Some(g2), 1));
    assert_eq!(lv(&sp, &c, &b), Ok(Level::None));
    assert_eq!(lv(&sp, &c, &v), Ok(Level::Edit));
}

/// What an admin did stands when they leave the parent it was moved from.
#[test]
fn an_honest_move_stands() {
    let (a, b, v) = (signer(1), signer(2), signer(4));
    let sp = KideSpaces::new();
    let g1 = group(&sp, &[&a, &b], 1);
    let g2 = group(&sp, &[&a, &b], 5);
    sp.apply_rule(&g2, 2, add(&v, Role::Viewer), &a).unwrap();
    let c = child(&sp, g1, &a);
    let to = RuleOp::SetParent(Some(g2));
    sp.apply_rule(&c, 6, to, &b).unwrap();
    sp.apply_rule(&g1, 7, remove(&b), &a).unwrap();
    assert_eq!(sp.evaluated(&c).unwrap().parent, Some(g2));
    assert_eq!(lv(&sp, &c, &v), Ok(Level::View));
}

/// Peers that change a group and Spaces under it at the same time agree in
/// the end, whatever arrived first.
#[test]
fn peers_agree_on_spaces_that_move_and_close() {
    let (mut void, mut moved) = (0, 0);
    for seed in 0..12u32 {
        let keys: Vec<KeySigner> = (1..5).map(signer).collect();
        let peers: Vec<KideSpaces> = (0..3).map(|_| KideSpaces::new()).collect();
        let g1 = group(&peers[0], &[&keys[0], &keys[1]], 1);
        let g2 = group(&peers[0], &[&keys[0], &keys[2]], 5);
        let c = child(&peers[0], g1, &keys[0]);
        let all = [g1, g2, c];
        let pass = |from: &KideSpaces, to: &KideSpaces| {
            for s in &all {
                to.ingest_create(&from.export_create(s).unwrap()).unwrap();
            }
            let events = all
                .iter()
                .flat_map(|s| from.export_access_events(s).unwrap());
            let mut left: Vec<Vec<u8>> = events.map(|(_, e)| e).collect();
            for _ in 0..60 {
                left.retain(|e| to.ingest_access_event(e).is_err());
            }
            assert!(left.is_empty(), "seed {seed}: {} refused", left.len());
        };
        pass(&peers[0], &peers[1]);
        pass(&peers[0], &peers[2]);
        let mut x = seed * 7919 + 7;
        let mut next = |n: usize| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 16) as usize % n
        };
        for at in 0..60 {
            let (p, by, k) = (&peers[next(3)], &keys[next(4)], &keys[next(4)]);
            let role = [Role::Editor, Role::Admin][next(2)];
            let (space, op) = match next(9) {
                0 => (all[next(2)], remove(k)),
                1 | 2 => (all[next(2)], add(k, role)),
                3 => (c, PRIVATE),
                4 => (c, INHERIT),
                5 | 6 => (c, RuleOp::SetParent(Some(all[next(2)]))),
                7 => (c, RuleOp::AdminRecover { reason: "r".into() }),
                _ => (c, add(k, role)),
            };
            let _ = p.apply_rule(&space, at, op, by);
            if next(6) == 0 {
                pass(p, &peers[next(3)]);
            }
        }
        for (i, j) in [(0, 1), (1, 2), (2, 0), (0, 1)] {
            pass(&peers[i], &peers[j]);
        }
        for s in &all {
            let all: Vec<_> = peers.iter().map(|p| p.evaluated(s).unwrap()).collect();
            assert_eq!(all[0], all[1], "seed {seed}");
            assert_eq!(all[1], all[2], "seed {seed}");
        }
        let e = peers[0].evaluated(&c).unwrap();
        void += e.void_events.len();
        moved += usize::from(e.parent != Some(g1));
    }
    assert!(void > 12 && moved > 1, "{void} void, {moved} moved");
}
