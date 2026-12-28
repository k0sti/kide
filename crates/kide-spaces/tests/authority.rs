//! Who has authority when, across Spaces that move, close and circle. Most
//! tests are attacks that an independent review found to work.

use kide::hash::{Hash, h};
use kide_spaces::devices::DeviceRecord;
use kide_spaces::devices::accept;
use kide_spaces::format::AccessEvent;
use kide_spaces::*;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;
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

fn to(p: Option<SpaceId>) -> RuleOp {
    RuleOp::SetParent(p)
}
fn cx(sp: &KideSpaces, s: &[SpaceId]) -> Heads {
    s.iter().map(|s| (*s, heads(sp, s))).collect()
}
fn meta(k: u32) -> RuleOp {
    RuleOp::SetAppMeta {
        key: format!("k{k}"),
        value: Some("v".into()),
    }
}

/// Moving a personal Space under a group shares it: the owner stays.
#[test]
fn the_owner_of_a_personal_space_stays() {
    let (a, k, v) = (signer(1), signer(2), signer(3));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &k], 1);
    sp.apply_rule(&g, 2, add(&v, Role::Editor), &a).unwrap();
    let c = own(&sp, &k, 7);
    sp.apply_rule(&c, 4, to(Some(g)), &k).unwrap();
    assert_eq!(lv(&sp, &c, &v), Ok(Level::Edit));
    sp.apply_rule(&g, 6, remove(&k), &a).unwrap();
    assert_eq!(lv(&sp, &c, &k), Ok(Level::Admin));
    sp.apply_rule(&c, 7, PRIVATE, &a).unwrap();
    for op in [remove(&k), add(&k, Role::Viewer)] {
        assert!(sp.apply_rule(&c, 8, op, &a).is_err());
    }
    assert_eq!(lv(&sp, &c, &k), Ok(Level::Admin));
    sp.apply_rule(&c, 9, remove(&a), &k).unwrap();
    assert_eq!(lv(&sp, &c, &a), Ok(Level::None));
}

/// Signatures do not tell what came first, so no one is told that a senior
/// admin is gone who could still come back.
#[test]
fn no_one_removes_a_more_senior_admin() {
    let (a, b, d) = (signer(1), signer(2), signer(3));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    sp.apply_rule(&g, 2, add(&b, Role::Admin), &a).unwrap();
    sp.apply_rule(&g, 3, add(&d, Role::Admin), &a).unwrap();
    for op in [
        remove(&a),
        add(&a, Role::Viewer),
        RuleOp::RoleSet {
            key: a.public_key(),
            role: Role::Editor,
        },
    ] {
        assert!(sp.apply_rule(&g, 4, op, &b).is_err());
    }
    assert!(
        sp.apply_rule(&g, 4, remove(&b), &d).is_err(),
        "b came first"
    );
    // Nor by taking away what the rights rest on.
    let c = child(&sp, g, &a);
    let theirs = sp
        .create_group(vec![b.public_key()], None, [9; 16], 1, &b)
        .unwrap();
    assert!(sp.apply_rule(&c, 5, to(Some(theirs)), &b).is_err());
    let t = child(&sp, theirs, &b);
    sp.apply_rule(&t, 5, PRIVATE, &b).unwrap();
    sp.apply_rule(&t, 6, add(&d, Role::Admin), &b).unwrap();
    assert!(sp.apply_rule(&t, 7, remove(&b), &d).is_err());
    // Seniors remove juniors, and anyone leaves.
    sp.apply_rule(&g, 8, remove(&d), &b).unwrap();
    sp.apply_rule(&g, 9, remove(&b), &b).unwrap();
    assert_eq!(
        (lv(&sp, &g, &a), lv(&sp, &g, &b)),
        (Ok(Level::Admin), Ok(Level::None))
    );
}

/// Had the removal of the founder been let in, a backdated one would undo it.
#[test]
fn a_founder_does_not_return_because_they_never_left() {
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&b], 1);
    let e = sp.apply_rule(&g, 2, add(&a, Role::Admin), &b).unwrap();
    assert!(sp.apply_rule(&g, 3, remove(&b), &a).is_err());
    sp.apply_rule(&g, 4, meta(1), &a).unwrap();
    assert_eq!(lv(&sp, &g, &b), Ok(Level::Admin));
    let late = ev(g, &[e], Heads::new(), remove(&a), &b);
    sp.ingest_access_event(&late.0).unwrap();
    assert_eq!(
        (lv(&sp, &g, &a), lv(&sp, &g, &b)),
        (Ok(Level::None), Ok(Level::Admin))
    );
}

/// An admin of the parent recovers a private Space from someone who made it
/// private and has left the parent since.
#[test]
fn a_parent_admin_outranks_who_is_only_on_the_list() {
    let (a, b, d) = (signer(1), signer(2), signer(3));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    sp.apply_rule(&g, 2, add(&b, Role::Admin), &a).unwrap();
    sp.apply_rule(&g, 3, add(&d, Role::Admin), &a).unwrap();
    let c = child(&sp, g, &a);
    sp.apply_rule(&c, 4, PRIVATE, &b).unwrap();
    sp.apply_rule(&g, 5, remove(&b), &a).unwrap();
    assert_eq!(lv(&sp, &c, &b), Ok(Level::Admin));
    sp.apply_rule(
        &c,
        6,
        RuleOp::AdminRecover {
            reason: "left".into(),
        },
        &d,
    )
    .unwrap();
    sp.apply_rule(&c, 7, remove(&b), &d).unwrap();
    assert_eq!(
        (lv(&sp, &c, &b), lv(&sp, &c, &d)),
        (Ok(Level::None), Ok(Level::Admin))
    );
}

/// b was on c's own list; it was dropped while b was still in the parent.
#[test]
fn private_era_admin_returns() {
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let c = child(&sp, g, &a);
    sp.apply_rule(&c, 2, PRIVATE, &a).unwrap();
    let e = sp.apply_rule(&c, 3, add(&b, Role::Admin), &a).unwrap();
    sp.apply_rule(&c, 4, INHERIT, &a).unwrap();
    sp.apply_rule(&g, 5, remove(&b), &a).unwrap();
    assert_eq!(lv(&sp, &c, &b), Ok(Level::None));
    sp.ingest_access_event(&ev(c, &[e], Heads::new(), PRIVATE, &b).0)
        .unwrap();
    assert_eq!(lv(&sp, &c, &b), Ok(Level::None));
}

/// c moved g1 -> g2 while b was admin of both; b is removed from g2 only.
#[test]
fn former_parent_admin_returns() {
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g1 = group(&sp, &[&a, &b], 1);
    let g2 = group(&sp, &[&a, &b], 5);
    let c = child(&sp, g1, &a);
    let old = cx(&sp, &[g1]);
    sp.apply_rule(&c, 4, to(Some(g2)), &a).unwrap();
    sp.apply_rule(&g2, 5, remove(&b), &a).unwrap();
    assert_eq!(lv(&sp, &c, &b), Ok(Level::None));
    let e = ev(c, &[], old, PRIVATE, &b);
    sp.ingest_access_event(&e.0).unwrap();
    assert_eq!(lv(&sp, &c, &b), Ok(Level::None));
}

/// b, removed from g and from c's own list, makes itself senior with a void event.
#[test]
fn void_event_gives_seniority() {
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let c = child(&sp, g, &a);
    let old = cx(&sp, &[g]);
    sp.apply_rule(&c, 2, meta(1), &a).unwrap();
    sp.apply_rule(&c, 2, PRIVATE, &a).unwrap();
    let e = sp.apply_rule(&c, 3, add(&b, Role::Admin), &a).unwrap();
    sp.apply_rule(&c, 4, remove(&b), &a).unwrap();
    sp.apply_rule(&g, 5, remove(&b), &a).unwrap();
    let out = ev(c, &[e], Heads::new(), remove(&a), &b);
    assert!(sp.ingest_access_event(&out.0).is_err(), "control");
    let e1 = ev(c, &[], old, PRIVATE, &b);
    sp.ingest_access_event(&e1.0).unwrap();
    let out = ev(c, &[e, e1.1], Heads::new(), remove(&a), &b);
    assert!(sp.ingest_access_event(&out.0).is_err());
    assert_eq!(
        (lv(&sp, &c, &b), lv(&sp, &c, &a)),
        (Ok(Level::None), Ok(Level::Admin))
    );
}

/// A live event on top of a void one: what cites both is judged with the void one in force.
#[test]
fn void_ancestor_stops_a_senior_admin() {
    let (a, b, d, f) = (signer(1), signer(2), signer(3), signer(4));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    sp.apply_rule(&g, 2, add(&b, Role::Admin), &a).unwrap();
    sp.apply_rule(&g, 3, add(&d, Role::Admin), &a).unwrap();
    let e = sp.apply_rule(&g, 3, add(&f, Role::Admin), &a).unwrap();
    // b's late event reaches f before a's removal of b does
    let bad = ev(g, &[e], Heads::new(), remove(&d), &b);
    let x = ev(g, &[bad.1], Heads::new(), meta(1), &f);
    sp.apply_rule(&g, 4, remove(&b), &a).unwrap();
    sp.ingest_access_event(&bad.0).unwrap();
    sp.ingest_access_event(&x.0).unwrap();
    assert_eq!(
        (lv(&sp, &g, &d), lv(&sp, &g, &b)),
        (Ok(Level::Admin), Ok(Level::None))
    );
    let r = sp.apply_rule(&g, 5, meta(2), &d);
    assert!(r.is_ok(), "an admin cannot act: {r:?}");
}

/// Puppets of a removed admin, each with its own limit, fill the log.
#[test]
fn puppets_fill_the_log() {
    if std::env::var_os("KIDE_FULL").is_none() {
        return;
    }
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    sp.apply_rule(&g, 6, remove(&b), &a).unwrap();
    'all: for p in 0..40u32 {
        let x = signer(1000 + p);
        let e = ev(g, &[], Heads::new(), add(&x, Role::Admin), &b);
        sp.ingest_access_event(&e.0).unwrap();
        for i in 0..120 {
            let junk = ev(g, &[e.1], Heads::new(), meta(i), &x);
            if sp.ingest_access_event(&junk.0).is_err() {
                break 'all;
            }
        }
    }
    assert!(sp.evaluated(&g).unwrap().void_events.len() <= 512);
    let r = sp.apply_rule(&g, 7, add(&signer(5), Role::Editor), &a);
    assert!(r.is_ok(), "{r:?}");
}

/// a peer flooded first and one that was not differ for good
#[test]
fn dropped_event_splits_peers() {
    let (a, b, d, v) = (signer(1), signer(2), signer(3), signer(4));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b, &d], 1);
    let c = child(&sp, g, &a);
    let copy = || {
        let q = KideSpaces::new();
        for s in [g, c] {
            q.ingest_create(&sp.export_create(&s).unwrap()).unwrap();
        }
        q
    };
    let (p, q) = (copy(), copy());
    let x = ev(g, &[], Heads::new(), meta(999), &b);
    // d knows x, not yet the removal, and works in c.
    let honest = ev(
        c,
        &[],
        Heads::from([(g, vec![x.1])]),
        add(&v, Role::Editor),
        &d,
    );
    let rm = ev(g, &[], Heads::new(), remove(&b), &a);
    for s in [&p, &q] {
        s.ingest_access_event(&rm.0).unwrap();
    }
    let flood: Vec<_> = (0..128)
        .map(|i| ev(g, &[], Heads::new(), meta(i), &b).0)
        .collect();
    for e in &flood {
        p.ingest_access_event(e).unwrap();
    }
    q.ingest_access_event(&x.0).unwrap();
    q.ingest_access_event(&honest.0).unwrap();
    // exchange, several times, in both directions
    for _ in 0..4 {
        for (from, to) in [(&p, &q), (&q, &p)] {
            for s in [g, c] {
                for e in from.export_access_events(&s).unwrap().values() {
                    let _ = to.ingest_access_event(e);
                }
            }
        }
    }
    let m = |s: &KideSpaces| {
        s.evaluated(&c)
            .unwrap()
            .members
            .contains_key(&v.public_key())
    };
    assert_eq!((m(&q), m(&p)), (true, true));
}

/// one person whose access is unknown stops mesh admission of all
#[test]
fn fips_devices_with_an_unreadable_guest_set() {
    let (a, b, t) = (signer(1), signer(2), signer(6));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let tt = group(&sp, &[&t], 9);
    let set = |s| RuleOp::GuestSet {
        subject: Subject::MembersOf(s),
        level: Level::View,
        app_caps: BTreeSet::new(),
    };
    sp.apply_rule(&g, 2, set(tt), &a).unwrap();
    sp.apply_rule(&g, 2, add(&b, Role::Editor), &a).unwrap();
    sp.apply_rule(&g, 3, remove(&b), &a).unwrap();
    let q = KideSpaces::new();
    q.ingest_create(&sp.export_create(&g).unwrap()).unwrap();
    let mut evs: Vec<_> = sp.export_access_events(&g).unwrap().into_values().collect();
    for _ in 0..4 {
        evs.retain(|e| q.ingest_access_event(e).is_err());
    }
    let dev = |p: &KeySigner, k: u32| {
        let d = DeviceSigner {
            key: signer(k),
            person: p.public_key(),
        };
        let f = Some(signer(k + 100).public_key());
        let ok = accept(&d.person, f, DeviceScope::Admin, &d).unwrap();
        q.add_device(d.public_key(), f, DeviceScope::Admin, ok, 5, p)
            .unwrap();
    };
    dev(&a, 20);
    assert_eq!(q.fips_devices(&g, &|_| false, &|_| true).unwrap().len(), 1);
    dev(&b, 21);
    let r = q.fips_devices(&g, &|_| false, &|_| true);
    assert!(r.is_ok(), "{r:?}");
}

/// a Space no one of the group made is listed as the group's
#[test]
fn forged_child_is_listed() {
    let (a, m) = (signer(1), signer(9));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let forged = kide_spaces::format::CreateEvent::sign_space(
        IdentityId::Group(g.0),
        Some(g),
        Heads::from([(g, vec![h(b"nothing")])]),
        [7; 16],
        1,
        &m,
    )
    .unwrap();
    let r = sp.ingest_create(&forged.1);
    assert!(sp.children(&g).unwrap().is_empty(), "{r:?}");
}

/// circle of the attacker's own Spaces, each with some events
#[test]
fn circle_cost() {
    for (len, n) in [(2usize, 10u32), (3, 10), (4, 20), (4, 40), (5, 10), (5, 20)] {
        let m = signer(9);
        let sp = KideSpaces::new();
        let s: Vec<SpaceId> = (0..len as u8).map(|i| own(&sp, &m, i + 1)).collect();
        let mut hs = vec![];
        for (i, x) in s.iter().enumerate() {
            let e = ev(*x, &[], Heads::new(), to(Some(s[(i + 1) % len])), &m);
            sp.ingest_access_event(&e.0).unwrap();
            hs.push((*x, vec![e.1]));
        }
        let all: Heads = hs.iter().cloned().collect();
        for (x, top) in &hs {
            for i in 0..n {
                sp.ingest_access_event(&ev(*x, top, all.clone(), meta(i), &m).0)
                    .unwrap();
            }
        }
        let t = Instant::now();
        let r = sp
            .access(
                &Actor::Peer {
                    key: m.public_key(),
                    in_everyone_scope: false,
                },
                &s[0],
            )
            .map(|a| a.level);
        assert_eq!(r, Ok(Level::Admin));
        assert!(
            t.elapsed().as_millis() < 500,
            "{len} x {n}: {:?}",
            t.elapsed()
        );
    }
}

/// one removed editor's junk keeps another's offline work out
#[test]
fn held_quota_is_shared() {
    if std::env::var_os("KIDE_FULL").is_none() {
        return;
    }
    let (a, b, d) = (signer(1), signer(2), signer(3));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    sp.apply_rule(&g, 2, add(&b, Role::Editor), &a).unwrap();
    let e0 = sp.apply_rule(&g, 2, add(&d, Role::Editor), &a).unwrap();
    sp.apply_rule(&g, 3, remove(&b), &a).unwrap();
    sp.apply_rule(&g, 3, remove(&d), &a).unwrap();
    let mut i = 0u32;
    let mut snap = |by: &KeySigner, n: u32| {
        let ch = (0..n)
            .map(|_| {
                i += 1;
                h(&i.to_le_bytes())
            })
            .collect();
        SnapshotRecord::sign(g, vec![], vec![e0], Heads::new(), ch, 9, by)
            .unwrap()
            .1
    };
    for _ in 0..200 {
        if sp.ingest_snapshot(&snap(&b, 14000)).is_err() {
            break;
        }
    }
    for n in [1000, 100, 10, 1] {
        while sp.ingest_snapshot(&snap(&b, n)).is_ok() {}
    }
    let r = sp.ingest_snapshot(&snap(&d, 1));
    assert!(r.is_ok(), "{r:?}");
}

/// events with bytes changed: no panic
#[test]
fn mutations_do_not_panic() {
    if std::env::var_os("KIDE_FULL").is_none() {
        return;
    }
    let (a, b) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let e = sp.apply_rule(&g, 2, add(&b, Role::Editor), &a).unwrap();
    // the same parent twice, and a signed list out of order
    let r =
        AccessEvent::sign_with(g, vec![e], cx(&sp, &[g]), cx(&sp, &[g]), 3, meta(1), &a).unwrap();
    let s = SnapshotRecord::sign(
        g,
        vec![h(b"x")],
        vec![e],
        cx(&sp, &[g]),
        vec![h(b"1")],
        9,
        &a,
    )
    .unwrap();
    let c = sp.export_create(&g).unwrap();
    let mut x = 7u32;
    let mut next = |n: usize| {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        (x >> 8) as usize % n
    };
    for base in [&r.1, &s.1, &c] {
        for _ in 0..20000 {
            let mut m = base.clone();
            for _ in 0..1 + next(3) {
                let i = next(m.len());
                match next(3) {
                    0 => {
                        m.remove(i);
                    }
                    1 => m.insert(i, next(256) as u8),
                    _ => m[i] = b" =\n,:0\xc3"[next(7)],
                }
            }
            let _ = AccessEvent::decode_verified(&m);
            let _ = SnapshotRecord::decode_verified(&m);
            let _ = DeviceRecord::decode_verified(&m);
            let _ = kide_spaces::format::CreateEvent::decode_verified(&m);
        }
    }
}

/// Backdated events with any parents, cited state and `seen`, on peers that
/// get them in different orders.
#[test]
fn adversarial_orders_converge() {
    if std::env::var_os("KIDE_FULL").is_none() {
        return;
    }
    let (mut voids, mut bad) = (0, vec![]);
    for seed in 0..150u32 {
        let mut x = seed * 7919 + 13;
        let mut next = move |n: usize| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 16) as usize % n
        };
        let keys: Vec<KeySigner> = (1..5).map(signer).collect();
        let m = KideSpaces::new();
        let g1 = group(&m, &[&keys[0], &keys[1]], 1);
        let g2 = group(&m, &[&keys[0], &keys[2]], 5);
        let c = child(&m, g1, &keys[0]);
        let d = own(&m, &keys[3], 8);
        let all = [g1, g2, c, d];
        let dev = device(&m, &keys[1], 20);
        let mut made: Vec<(SpaceId, Hash)> = vec![];
        for at in 0..70u64 {
            let s = all[[0, 1, 2, 2, 2, 3][next(6)]];
            let mine: Vec<Hash> = made.iter().filter(|e| e.0 == s).map(|e| e.1).collect();
            let pick = |v: &[Hash], next: &mut dyn FnMut(usize) -> usize| -> Vec<Hash> {
                (0..next(3))
                    .filter(|_| !v.is_empty())
                    .map(|_| v[next(v.len())])
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect()
            };
            let parents = if next(2) == 0 {
                m.evaluated(&s)
                    .map(|e| e.heads.iter().copied().collect())
                    .unwrap_or_default()
            } else {
                pick(&mine, &mut next)
            };
            let mut ctx = Heads::new();
            let mut seen = Heads::new();
            for o in all {
                let v: Vec<Hash> = made.iter().filter(|e| e.0 == o).map(|e| e.1).collect();
                if o != s {
                    let now = m
                        .evaluated(&o)
                        .map(|e| e.heads.iter().copied().collect())
                        .unwrap_or_default();
                    ctx.insert(
                        o,
                        if next(2) == 0 {
                            now
                        } else {
                            pick(&v, &mut next)
                        },
                    );
                }
                if next(4) == 0 {
                    seen.insert(o, pick(&v, &mut next));
                }
            }
            let (k, r) = (&keys[next(4)], [Role::Editor, Role::Admin][next(2)]);
            let op = match next(10) {
                0 | 1 => remove(k),
                2 | 3 => add(k, r),
                4 => PRIVATE,
                5 => INHERIT,
                6 | 7 => to([None, Some(g1), Some(g2), Some(c), Some(d)][next(5)]),
                8 => RuleOp::AdminRecover { reason: "r".into() },
                _ => meta(1),
            };
            let by: &dyn Signer = if next(5) == 0 { &dev } else { &keys[next(4)] };
            let e = AccessEvent::sign_with(s, parents, ctx, seen, at, op, by).unwrap();
            if m.ingest_access_event(&e.1).is_ok() {
                made.push((s, e.2));
            }
            if at == 40 && seed % 2 == 0 {
                let _ = m.remove_device(dev.public_key(), 9, &keys[1]);
            }
        }
        let q = KideSpaces::new();
        for s in &all {
            q.ingest_create(&m.export_create(s).unwrap()).unwrap();
        }
        let mut ds: Vec<_> = m
            .export_devices(&keys[1].public_key())
            .into_values()
            .collect();
        let mut left: Vec<Vec<u8>> = all
            .iter()
            .flat_map(|s| m.export_access_events(s).unwrap().into_values())
            .collect();
        for _ in 0..80 {
            for i in (1..left.len()).rev() {
                left.swap(i, next(i + 1));
            }
            left.retain(|e| q.ingest_access_event(e).is_err());
            ds.retain(|e| q.ingest_device(e).is_err());
        }
        if !left.is_empty() {
            bad.push(format!(
                "{seed}: {} refused: {:?}",
                left.len(),
                q.ingest_access_event(&left[0])
            ));
        }
        for s in &all {
            let (p, r) = (m.evaluated(s), q.evaluated(s));
            if let Ok(e) = &p {
                voids += e.void_events.len();
            }
            if p != r {
                bad.push(format!("{seed}: {} {}", p.is_ok(), r.is_ok()));
            }
        }
    }
    assert!(voids > 100, "{voids}");
    assert!(
        bad.is_empty(),
        "{} {:?}",
        bad.len(),
        &bad[..bad.len().min(12)]
    );
}

/// b is an admin of both parents, but the mover had not heard so yet.
#[test]
fn a_stale_move_voids_honest_work() {
    let (a, b, v) = (signer(1), signer(2), signer(4));
    let sp = KideSpaces::new();
    let (g1, g2) = (group(&sp, &[&a, &b], 1), group(&sp, &[&a], 5));
    let c = child(&sp, g1, &a);
    let stale = cx(&sp, &[g1, g2]);
    sp.apply_rule(&g2, 2, add(&b, Role::Admin), &a).unwrap();
    sp.ingest_access_event(&ev(c, &[], stale, to(Some(g2)), &a).0)
        .unwrap();
    sp.ingest_access_event(&ev(c, &[], cx(&sp, &[g1]), add(&v, Role::Editor), &b).0)
        .unwrap();
    assert_eq!(lv(&sp, &c, &b), Ok(Level::Admin));
    assert!(
        sp.evaluated(&c).unwrap().void_events.is_empty(),
        "work of a present admin is void"
    );
}
