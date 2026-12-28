//! What a hostile admin can do by filling logs. Here, as these send whole
//! batches, which only a pull does from outside.

#[path = "../tests/common/mod.rs"]
mod common;

use crate::dag::MAX_VOID;
use crate::format::{AccessEvent, CreateEvent};
use crate::store::MAX_LOG;
use crate::*;
use common::*;
use kide::hash::{Hash, h};
use std::collections::{BTreeMap, BTreeSet};

fn bad<T>(o: &BTreeMap<Hash, Result<T>>) -> usize {
    o.values().filter(|r| r.is_err()).count()
}

/// `n` events that say the same, with ids above `over`.
fn same(
    g: SpaceId,
    on: &[Hash],
    op: &RuleOp,
    by: &KeySigner,
    n: usize,
    over: Hash,
) -> Vec<(Hash, Vec<u8>)> {
    let all = (0..).map(|at| AccessEvent::sign(g, on.to_vec(), at, op.clone(), by).unwrap());
    let some = all.filter(|e| e.2 > over).take(n);
    some.map(|e| (e.2, e.1)).collect()
}

/// The owner a and an admin b, who fills the log. The last that fits is
/// a's: v is an admin.
struct Filled {
    sp: KideSpaces,
    g: SpaceId,
    a: KeySigner,
    b: KeySigner,
    top: Hash,
    last: Hash,
}

/// `mine`: how many keys of their own b made admins first.
fn filled(mine: u32) -> Filled {
    let [a, b, v] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let admins = [&a, &b].map(|k| k.public_key()).into();
    let g = sp.create_group(admins, None, [1; 16], 1, &a).unwrap();
    let (mut log, mut top) = (vec![], vec![]);
    for i in 0..MAX_EVENTS as u32 - 1 {
        let op = match i < mine {
            true => add(&signer(100 + i), Role::Admin),
            false => RuleOp::SetAppMeta {
                key: format!("k{}", i % 9),
                value: None,
            },
        };
        let e = AccessEvent::sign(g, top, 1, op, &b).unwrap();
        log.push(e.1);
        top = vec![e.2];
    }
    let e = AccessEvent::sign(g, vec![], 1, add(&v, Role::Admin), &a).unwrap();
    log.push(e.1);
    let out = sp.ingest_events(&g, log, false).unwrap();
    assert!(out.values().all(|r| r.is_ok()));
    let (top, last) = (top[0], e.2);
    Filled {
        sp,
        g,
        a,
        b,
        top,
        last,
    }
}

fn size(sp: &KideSpaces, g: &SpaceId) -> usize {
    sp.export_access_events(g).unwrap().len()
}

/// b lowers a key of their own step by step, each time with four events.
/// A new peer that gets all of it at once keeps all of it.
#[test]
fn a_whole_log_stays_whole() {
    if !full() {
        return;
    }
    let f = filled(1);
    let mut on = f.last;
    for r in [Some(Role::Editor), Some(Role::Viewer), None] {
        let u = signer(100);
        let key = u.public_key();
        let op = r.map_or(RuleOp::MemberRemove { key }, |r| add(&u, r));
        let four = same(f.g, &[f.top], &op, &f.b, 4, on);
        on = f.last;
        let four = four.into_iter().map(|e| e.1).collect();
        let out = f.sp.ingest_events(&f.g, four, false).unwrap();
        assert_eq!(out.values().filter(|r| r.is_ok()).count(), 1);
    }
    let q = KideSpaces::new();
    q.ingest_create(&f.sp.export_create(&f.g).unwrap()).unwrap();
    let all = f.sp.export_access_events(&f.g).unwrap();
    let out = q
        .ingest_events(&f.g, all.values().cloned().collect(), false)
        .unwrap();
    assert!(out.values().all(|r| r.is_ok()));
    assert_eq!(all, q.export_access_events(&f.g).unwrap());
}

/// Nor do removals of many keys, or of one key again and again, grow it
/// past its limit, or take the room of the owner's.
#[test]
fn removals_do_not_grow_a_log_past_its_limit() {
    if !full() {
        return;
    }
    let f = filled(2000);
    for r in [Some(Role::Editor), Some(Role::Viewer), None] {
        let ops = (100..2100).map(|i| match r {
            Some(r) => add(&signer(i), r),
            None => RuleOp::MemberRemove {
                key: signer(i).public_key(),
            },
        });
        let batch = ops.flat_map(|op| same(f.g, &[f.top], &op, &f.b, 2, Hash([0; 32])));
        let batch = batch.map(|e| e.1).collect();
        f.sp.ingest_events(&f.g, batch, false).unwrap();
    }
    assert_eq!(size(&f.sp, &f.g), MAX_EVENTS + 3 * 2000);
    // Removals of v, each on many events that are new here.
    for i in 0..3u64 {
        let (mut log, mut top) = (vec![], f.top);
        for k in 0..6000 {
            let (key, value) = (format!("k{}", k % 9), Some(i.to_string()));
            let op = RuleOp::SetAppMeta { key, value };
            let e = AccessEvent::sign(f.g, vec![top], i, op, &f.b).unwrap();
            log.push(e.1);
            top = e.2;
        }
        let op = add(&signer(3), [Role::Editor, Role::Viewer][i as usize % 2]);
        log.push(same(f.g, &[top], &op, &f.b, 1, Hash([0; 32])).remove(0).1);
        f.sp.ingest_events(&f.g, log, false).unwrap();
        assert!(size(&f.sp, &f.g) <= MAX_LOG);
    }
    assert_eq!(size(&f.sp, &f.g), MAX_LOG);
    // What the owner lowers still fits, with what it builds on.
    let meta = RuleOp::SetAppMeta {
        key: "new".into(),
        value: None,
    };
    let on = same(f.g, &[f.top], &meta, &f.b, 1, Hash([0; 32])).remove(0);
    let op = add(&signer(3), Role::Viewer);
    let less = AccessEvent::sign(f.g, vec![on.0], 9, op, &f.a).unwrap();
    let out = f.sp.ingest_events(&f.g, vec![on.1, less.1], false).unwrap();
    assert_eq!(out.get(&less.2), Some(&Ok(())));
    let key = f.b.public_key();
    let gone = f.sp.apply_rule(&f.g, 9, RuleOp::MemberRemove { key }, &f.a);
    assert!(gone.is_ok(), "{gone:?}");
    let now = f.sp.evaluated(&f.g).unwrap();
    assert!(!now.members.contains_key(&key));
}

/// d made c an admin, and c b. c removed b often, and added them again.
/// That leaves d no room to remove b from a full log, but the owner has.
#[test]
fn no_one_uses_up_the_owners_room() {
    if !full() {
        return;
    }
    let [a, b, c, d] = [1, 2, 3, 4].map(signer);
    let sp = KideSpaces::new();
    let g = sp
        .create_group([a.public_key()].into(), None, [1; 16], 1, &a)
        .unwrap();
    let key = b.public_key();
    let gone = RuleOp::MemberRemove { key };
    let mut log: Vec<(Hash, Vec<u8>)> = vec![];
    for (by, who) in [(&a, &d), (&d, &c), (&c, &b)] {
        let on = log.last().map(|e| e.0).into_iter().collect();
        let e = AccessEvent::sign(g, on, 1, add(who, Role::Admin), by).unwrap();
        log.push((e.2, e.1));
    }
    log.extend(same(g, &[log[2].0], &gone, &c, 4, Hash([0; 32])));
    let on = log[3..].iter().map(|e| e.0).collect();
    let back = AccessEvent::sign(g, on, 2, add(&b, Role::Admin), &c).unwrap();
    log.push((back.2, back.1));
    for i in 0..MAX_EVENTS {
        let (key, on) = (format!("k{}", i % 9), log.last().unwrap().0);
        let op = RuleOp::SetAppMeta { key, value: None };
        let e = AccessEvent::sign(g, vec![on], 1, op, &c).unwrap();
        log.push((e.2, e.1));
    }
    let log = log.into_iter().map(|e| e.1).collect();
    sp.ingest_events(&g, log, false).unwrap();
    let full = sp.apply_rule(&g, 9, gone.clone(), &d);
    assert!(format!("{full:?}").contains("no more room"), "{full:?}");
    sp.apply_rule(&g, 9, gone, &a).unwrap();
    assert!(!sp.evaluated(&g).unwrap().members.contains_key(&key));
}

/// b was invited to c and does not have the group that owns it.
#[test]
fn an_invited_peer_takes_a_long_log() {
    let [a, b] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let c = child(&sp, g, &a);
    sp.apply_rule(&c, 2, PRIVATE, &a).unwrap();
    let mut top = sp.apply_rule(&c, 2, add(&b, Role::Admin), &a).unwrap();
    let mut log = vec![];
    for i in 0..600 {
        let e = ev(c, &[top], Heads::new(), meta(i % 9), &a);
        top = e.1;
        log.push(e.0);
    }
    assert_eq!(bad(&sp.ingest_events(&c, log, false).unwrap()), 0);
    let q = KideSpaces::new();
    q.ingest_create(&sp.export_create(&c).unwrap()).unwrap();
    q.trust_access(&c, &[top], &[b.public_key()]).unwrap();
    let all: Vec<_> = sp.export_access_events(&c).unwrap().into_values().collect();
    let r = q.ingest_events(&c, all, false);
    let r2 = q.apply_rule(&c, 9, meta(1), &b);
    assert!(r.is_ok(), "{:?}", r.err());
    r2.unwrap();
}

/// m floods g, and cites all of that in a child, and signs in `extra` more.
/// The owner still signs in the child.
fn behind(remove_first: bool, extra: usize) {
    let [a, m] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &m], 1);
    let c = child(&sp, g, &a);
    let log: Vec<_> = (0..3900)
        .map(|k| ev(g, &[], Heads::new(), meta(k), &m))
        .collect();
    let mut ids: Vec<Hash> = log.iter().map(|e| e.1).collect();
    let o = sp
        .ingest_events(&g, log.into_iter().map(|e| e.0).collect(), false)
        .unwrap();
    assert_eq!(bad(&o), 0);
    ids.sort();
    for i in 0..extra {
        let s = sp.create_space(
            CreateSpace {
                owner: IdentityId::Group(g.0),
                parent: Some(g),
                nonce: [40 + i as u8; 16],
                created_at: 1,
            },
            &m,
        );
        let s = s.unwrap();
        put(&sp, s, &[], Heads::from([(g, vec![])]), meta(1), &m);
    }
    put(&sp, c, &[], Heads::from([(g, ids)]), meta(1), &m);
    if remove_first {
        sp.apply_rule(&g, 9, remove(&m), &a).unwrap();
        assert_eq!(lv(&sp, &g, &m), NONE);
    }
    let mut last = vec![];
    for i in 0..4 {
        last.push(sp.apply_rule(&c, 9, meta(1), &a).map(|_| ()));
        last.push(sp.apply_rule(&c, 9, to(None), &a).map(|_| ()));
        last.push(sp.apply_rule(&c, 9, PRIVATE, &a).map(|_| ()));
        last.push(sp.apply_rule(&g, 10 + i, meta(5), &a).map(|_| ()));
    }
    assert!(last.iter().all(|r| r.is_ok()));
}

#[test]
fn a_flood_shuts_no_owner_out_of_a_child() {
    if !full() {
        return;
    }
    behind(false, 0);
    behind(true, 0);
    behind(true, 8);
}

/// What makes each an admin is one of many heads.
#[test]
fn new_admins_sign_in_a_flooded_log() {
    if !full() {
        return;
    }
    let [a, b, m] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b, &m], 1);
    let mut log: Vec<_> = (0..3900)
        .map(|k| ev(g, &[], Heads::new(), meta(k), &m).0)
        .collect();
    let new: Vec<_> = (0..20).map(|i| signer(100 + i)).collect();
    log.extend(
        new.iter()
            .map(|n| ev(g, &[], Heads::new(), add(n, Role::Admin), &b).0),
    );
    assert_eq!(bad(&sp.ingest_events(&g, log, false).unwrap()), 0);
    let mut no = vec![];
    for n in &new {
        assert_eq!(lv(&sp, &g, n), ADMIN);
        let q = copied(&sp, g);
        if let Err(e) = q.apply_rule(&g, 9, remove(&signer(77)), n) {
            no.push(e);
        }
    }
    assert!(
        no.is_empty(),
        "{} of 20 admins cannot sign: {:?}",
        no.len(),
        no[0]
    );
}

fn copied(sp: &KideSpaces, g: SpaceId) -> KideSpaces {
    let q = KideSpaces::new();
    q.ingest_create(&sp.export_create(&g).unwrap()).unwrap();
    let all = sp.export_access_events(&g).unwrap().into_values().collect();
    assert_eq!(bad(&q.ingest_events(&g, all, false).unwrap()), 0);
    q
}

/// m signed in 2000 Spaces, which their removal lists.
#[test]
fn signing_in_many_spaces_keeps_no_one_in() {
    if !full() {
        return;
    }
    let [a, m] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &m], 1);
    for i in 0..2000u32 {
        let mut nonce = [0; 16];
        nonce[..4].copy_from_slice(&i.to_le_bytes());
        let (_, b, s) = CreateEvent::sign_space(
            IdentityId::Group(g.0),
            Some(g),
            Heads::from([(g, vec![])]),
            nonce,
            1,
            &m,
        )
        .unwrap();
        sp.ingest_create(&b).unwrap();
        put(&sp, s, &[], Heads::from([(g, vec![])]), meta(1), &m);
    }
    let r = sp.apply_rule(&g, 9, remove(&m), &a);
    r.unwrap();
}

/// Whom d added stays when d is removed, whatever m did.
#[test]
fn a_flood_undoes_no_honest_work() {
    if !full() {
        return;
    }
    let [a, d, m] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &d, &m], 1);
    let mut log: Vec<_> = (0..3900)
        .map(|k| ev(g, &[], Heads::new(), meta(k), &m).0)
        .collect();
    let new: Vec<_> = (0..20).map(|i| signer(100 + i)).collect();
    log.extend(
        new.iter()
            .map(|n| ev(g, &[], Heads::new(), add(n, Role::Editor), &d).0),
    );
    assert_eq!(bad(&sp.ingest_events(&g, log, false).unwrap()), 0);
    sp.apply_rule(&g, 9, remove(&d), &a).unwrap();
    let lost = new
        .iter()
        .filter(|n| lv(&sp, &g, *n) != Ok(Level::Edit))
        .count();
    assert_eq!(lost, 0, "of 20 whom d added");
}

/// c removed them, which is one of many heads.
#[test]
fn taking_someone_back_works_in_a_flooded_log() {
    if !full() {
        return;
    }
    let [a, c, m] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &c, &m], 1);
    let us: Vec<_> = (0..20).map(|i| signer(100 + i)).collect();
    let mut log: Vec<_> = (0..3900)
        .map(|k| ev(g, &[], Heads::new(), meta(k), &m).0)
        .collect();
    for u in &us {
        let e = ev(g, &[], Heads::new(), add(u, Role::Editor), &c);
        let r = ev(g, &[e.1], Heads::new(), remove(u), &c);
        log.extend([e.0, r.0]);
    }
    assert_eq!(bad(&sp.ingest_events(&g, log, false).unwrap()), 0);
    let mut no = 0;
    for u in &us {
        let q = copied(&sp, g);
        q.apply_rule(&g, 9, add(u, Role::Editor), &a).unwrap();
        no += (lv(&q, &g, u) != Ok(Level::Edit)) as u32;
    }
    assert_eq!(no, 0, "of 20 without effect");
}

/// What a device signed before its removal stays in force.
#[test]
fn a_flood_holds_no_snapshot_of_a_removed_device() {
    if !full() {
        return;
    }
    let [a, d, m] = [1, 2, 3].map(signer);
    for flood in [0, 3900] {
        let sp = KideSpaces::new();
        let g = group(&sp, &[&a, &d, &m], 1);
        let dev = device(&sp, &d, 50);
        let hs = heads(&sp, &g);
        let (_, b, id) =
            SnapshotRecord::sign(g, vec![], hs, Heads::new(), vec![h(b"work")], 1, &dev).unwrap();
        sp.ingest_snapshot(&b).unwrap();
        let log: Vec<_> = (0..flood)
            .map(|k| ev(g, &[], Heads::new(), meta(k), &m).0)
            .collect();
        sp.ingest_events(&g, log, false).unwrap();
        assert!(!sp.approvals(&g).unwrap().held.contains(&id));
        sp.remove_device(dev.public_key(), 9, &d).unwrap();
        assert!(
            !sp.approvals(&g).unwrap().held.contains(&id),
            "held, with {flood}"
        );
    }
}

/// m made a child of g private and filled its log.
fn full_child() -> (KideSpaces, SpaceId, KeySigner, KeySigner) {
    let [a, m] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &m], 1);
    let c = child(&sp, g, &a);
    let e = ev(c, &[], Heads::from([(g, vec![])]), PRIVATE, &m);
    let mut top = e.1;
    let mut log = vec![e.0];
    for i in 0..4200 {
        let e = ev(c, &[top], Heads::new(), meta(i % 9), &m);
        top = e.1;
        log.push(e.0);
    }
    let _ = sp.ingest_events(&c, log, false).unwrap();
    (sp, c, a, m)
}

/// The owner recovers it, and removes m.
#[test]
fn the_owner_gets_into_a_full_private_child() {
    if !full() {
        return;
    }
    let (sp, c, a, m) = full_child();
    sp.apply_rule(&c, 9, recover(), &a).unwrap();
    sp.apply_rule(&c, 9, remove(&m), &a).unwrap();
    assert_eq!((lv(&sp, &c, &m), lv(&sp, &c, &a)), (NONE, ADMIN));
}

/// m filled g. Its owner says where it goes on.
#[test]
fn a_full_group_can_go_on_elsewhere() {
    if !full() {
        return;
    }
    let [a, m] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &m], 1);
    let (mut log, mut top) = (vec![], vec![]);
    for i in 0..4200 {
        let e = ev(g, &top, Heads::new(), meta(i % 9), &m);
        top = vec![e.1];
        log.push(e.0);
    }
    let _ = sp.ingest_events(&g, log, false).unwrap();
    sp.apply_rule(&g, 9, remove(&m), &a).unwrap();
    sp.apply_rule(&g, 9, RuleOp::MovedTo(SpaceId(h(b"x"))), &a)
        .unwrap();
}

/// The owner removed b twice at once, c added b again and filled the log.
#[test]
fn the_owner_removes_someone_again_and_again() {
    if !full() {
        return;
    }
    let [a, b, c] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &c], 1);
    sp.apply_rule(&g, 2, add(&b, Role::Admin), &c).unwrap();
    sp.apply_rule(&g, 3, remove(&b), &a).unwrap();
    sp.apply_rule(&g, 4, remove(&b), &a).unwrap();
    let mut top = sp.apply_rule(&g, 5, add(&b, Role::Admin), &c).unwrap();
    let mut log = vec![];
    for i in 0..4200 {
        let e = ev(g, &[top], Heads::new(), meta(i % 9), &c);
        top = e.1;
        log.push(e.0);
    }
    let _ = sp.ingest_events(&g, log, false).unwrap();
    let r = sp.apply_rule(&g, 9, remove(&b), &a);
    r.unwrap();
}

/// None of a chain is taken if the first cites what no one has, at once.
#[test]
fn a_chain_on_something_unknown_does_not_hang() {
    if !full() {
        return;
    }
    let [a, m] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &m], 1);
    let c = child(&sp, g, &a);
    let (mut log, mut top) = (vec![], vec![]);
    let mut cites = Heads::from([(g, vec![h(b"none")])]);
    for i in 0..16000 {
        let e = ev(c, &top, std::mem::take(&mut cites), meta(i % 9), &m);
        top = vec![e.1];
        log.push(e.0);
    }
    let t = std::time::Instant::now();
    assert_eq!(bad(&sp.ingest_events(&c, log, false).unwrap()), 16000);
    assert!(t.elapsed().as_secs() < 8, "{:?}", t.elapsed());
}

/// Its parent, which came later, belongs to someone else.
#[test]
fn a_refused_space_takes_no_events() {
    let [v, x] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let (_, pb, pid) = CreateEvent::sign_group(vec![], None, [1; 16], 1, &v).unwrap();
    let (_, b, c) = CreateEvent::sign_space(
        IdentityId::Key(x.public_key()),
        Some(SpaceId(pid)),
        Heads::new(),
        [2; 16],
        1,
        &x,
    )
    .unwrap();
    sp.ingest_create(&b).unwrap();
    sp.ingest_create(&pb).unwrap();
    assert!(matches!(sp.evaluated(&c), Err(Error::Denied(_))));
    let log = vec![ev(c, &[], Heads::new(), meta(1), &x).0];
    assert!(matches!(
        sp.ingest_events(&c, log, false),
        Err(Error::Denied(_))
    ));
}

/// m sends more than a log may hold in bytes. The owner still removes m.
#[test]
fn a_log_has_a_size_limit() {
    if !full() {
        return;
    }
    let [a, m] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &m], 1);
    let big = |i: usize| RuleOp::SetAppMeta {
        key: "k".into(),
        value: Some(format!("{i}{}", "x".repeat(250_000))),
    };
    let log: Vec<_> = (0..300)
        .map(|i| ev(g, &[], Heads::new(), big(i), &m).0)
        .collect();
    assert!(bad(&sp.ingest_events(&g, log, false).unwrap()) > 0);
    let all = sp.export_access_events(&g).unwrap();
    assert!(all.values().map(|b| b.len()).sum::<usize>() <= 64 << 20);
    sp.apply_rule(&g, 9, remove(&m), &a).unwrap();
    assert_eq!(lv(&sp, &g, &m), NONE);
}

fn space_in(sp: &KideSpaces, g: SpaceId, p: SpaceId, n: u8, by: &KeySigner) -> SpaceId {
    sp.create_space(
        CreateSpace {
            owner: IdentityId::Group(g.0),
            parent: Some(p),
            nonce: [n; 16],
            created_at: 1,
        },
        by,
    )
    .unwrap()
}

fn guest(n: u32) -> RuleOp {
    RuleOp::GuestSet {
        subject: Subject::Identity(IdentityId::Key(signer(n).public_key())),
        level: Level::Edit,
        app_caps: Default::default(),
    }
}

/// Cites these Spaces, with no heads.
fn from_all(s: &[SpaceId]) -> Heads {
    s.iter().map(|s| (*s, vec![])).collect()
}

/// m filled c. Its owner puts it elsewhere.
#[test]
fn the_owner_moves_a_full_space() {
    if !full() {
        return;
    }
    let [a, m] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &m], 1);
    let g2 = group(&sp, &[&a], 2);
    let c = child(&sp, g, &a);
    let (mut log, mut top) = (vec![], vec![]);
    for i in 0..4200 {
        let e = ev(c, &top, from_all(&[g]), meta(i % 9), &m);
        top = vec![e.1];
        log.push(e.0);
    }
    sp.ingest_events(&c, log, false).unwrap();
    sp.apply_rule(&c, 9, to(Some(g2)), &a).unwrap();
}

/// d's Space cites an event that became void, and m sends more void ones
/// than are kept.
#[test]
fn what_a_creation_cites_stays() {
    if !full() {
        return;
    }
    let [a, d, m] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &d, &m], 1);
    let x = (0..)
        .map(|i| ev(g, &[], Heads::new(), meta(i), &d))
        .find(|e| e.1.0[0] > 0xfc)
        .unwrap();
    sp.ingest_access_event(&x.0).unwrap();
    let c = child(&sp, g, &d);
    let r1 = put(&sp, g, &[], Heads::new(), remove(&d), &a); // knows nothing of x
    put(&sp, g, &[r1], Heads::new(), remove(&m), &a);
    sp.apply_rule(&c, 9, guest(9), &a).unwrap();
    assert_eq!(lv(&sp, &c, &signer(9)), Ok(Level::Edit));
    let log = (0..600)
        .map(|k| ev(g, &[], Heads::new(), meta(k), &m).0)
        .collect();
    sp.ingest_events(&g, log, false).unwrap();
    assert_eq!(lv(&sp, &c, &a), ADMIN);
}

/// m floods four Spaces. What d's device did there stays when d removes it.
#[test]
fn a_device_removal_keeps_its_work_in_flooded_spaces() {
    if !full() {
        return;
    }
    let [a, d, m] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &d, &m], 1);
    let dev = device(&sp, &d, 50);
    let mut lost = 0;
    let all: Vec<_> = (0..4).map(|i| space_in(&sp, g, g, 10 + i, &a)).collect();
    for s in &all {
        sp.apply_rule(s, 5, guest(9), &dev).unwrap();
        let log = (0..4000)
            .map(|k| ev(*s, &[], from_all(&[g]), meta(k), &m).0)
            .collect();
        assert_eq!(bad(&sp.ingest_events(s, log, false).unwrap()), 0);
    }
    sp.remove_device(dev.public_key(), 9, &d).unwrap();
    for s in &all {
        lost += (lv(&sp, s, &signer(9)) != Ok(Level::Edit)) as u32;
    }
    assert_eq!(lost, 0, "of 4 undone");
}

/// m filled c and the owner came back. b, invited, lacks the group and
/// cannot tell that it was the owner.
#[test]
fn an_invited_peer_takes_all_the_invitation_names() {
    if !full() {
        return;
    }
    let [a, b, m] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &m], 1);
    let c = child(&sp, g, &a);
    let p = put(&sp, c, &[], from_all(&[g]), PRIVATE, &m);
    let mut top = put(&sp, c, &[p], from_all(&[g]), add(&b, Role::Editor), &m);
    let mut log = vec![];
    for i in 0..4200 {
        let e = ev(c, &[top], Heads::new(), meta(i % 9), &m);
        top = e.1;
        log.push(e.0);
    }
    sp.ingest_events(&c, log, false).unwrap();
    sp.apply_rule(&c, 9, recover(), &a).unwrap();
    let q = KideSpaces::new();
    q.ingest_create(&sp.export_create(&c).unwrap()).unwrap();
    q.trust_access(&c, &heads(&sp, &c), &[]).unwrap();
    let all = sp.export_access_events(&c).unwrap();
    let _ = q
        .ingest_events(&c, all.values().cloned().collect(), false)
        .unwrap();
    assert_eq!(all.len(), q.export_access_events(&c).unwrap().len());
    assert_eq!(lv(&q, &c, &a), ADMIN);
}

/// k events of c each cite 3900 of g, and n others each build on all k.
#[test]
fn citing_many_again_and_again_does_not_hang() {
    if !full() {
        return;
    }
    let (k, n) = (50, 500);
    let [a, m] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &m], 1);
    let c = child(&sp, g, &a);
    let log: Vec<_> = (0..3900)
        .map(|k| ev(g, &[], Heads::new(), meta(k), &m))
        .collect();
    let mut ids: Vec<Hash> = log.iter().map(|e| e.1).collect();
    ids.sort();
    sp.ingest_events(&g, log.into_iter().map(|e| e.0).collect(), false)
        .unwrap();
    let top = put(&sp, g, &ids, Heads::new(), meta(1), &m);
    let first: Vec<_> = (0..k)
        .map(|i| ev(c, &[], Heads::from([(g, ids.clone())]), meta(i), &m))
        .collect();
    let mut on: Vec<Hash> = first.iter().map(|e| e.1).collect();
    on.sort();
    let mut log: Vec<_> = first.into_iter().map(|e| e.0).collect();
    log.extend((0..n).map(|i| ev(c, &on, Heads::from([(g, vec![top])]), meta(1000 + i), &m).0));
    let t = std::time::Instant::now();
    sp.ingest_events(&c, log, false).unwrap();
    sp.apply_rule(&c, 9, remove(&m), &a).unwrap();
    assert!(t.elapsed().as_secs() < 8);
}

/// m listed 400,000 events that no one has, which count for each of m's in c.
#[test]
fn listing_many_does_not_hang() {
    if !full() {
        return;
    }
    let (lists, n) = (4, 2000);
    let [a, m] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &m], 1);
    let c = child(&sp, g, &a);
    for i in 0..lists {
        let mut junk: Vec<Hash> = (0..100_000u32)
            .map(|k| h(&(k * 100 + i).to_le_bytes()))
            .collect();
        junk.sort();
        let e = AccessEvent::sign_with(
            g,
            vec![],
            Heads::new(),
            Heads::from([(c, junk)]),
            1,
            meta(i),
            &m,
        )
        .unwrap();
        sp.ingest_access_event(&e.1).unwrap();
    }
    let (mut log, mut top) = (vec![], vec![]);
    for i in 0..n {
        let e = ev(c, &top, from_all(&[g]), meta(i % 9), &m);
        top = vec![e.1];
        log.push(e.0);
    }
    assert_eq!(bad(&sp.ingest_events(&c, log, false).unwrap()), 0);
    sp.apply_rule(&g, 9, remove(&m), &a).unwrap();
    let t = std::time::Instant::now();
    sp.evaluated(&c).unwrap();
    assert!(t.elapsed().as_secs() < 5);
}

/// m is no admin any more. A Space cites 20,480 void events of m: one that m
/// made while an admin, or one of a stranger. b still signs in g.
fn void_ones_cited(stranger: bool) {
    let [a, m, b, z] = [1, 2, 3, 4].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &m, &b], 1);
    put(&sp, g, &[], Heads::new(), remove(&m), &a);
    for part in 0..5u32 {
        let of = |k: u32| ev(g, &[], Heads::new(), meta(part * 4096 + k), &m);
        // Four of these are just as many as may stay.
        let log: Vec<_> = (0..4096).map(of).collect();
        let mut ids: Vec<Hash> = log.iter().map(|e| e.1).collect();
        // Nothing is known of what the stranger's Space cites.
        ids.extend(stranger.then(|| h(b"unknown")));
        ids.sort();
        let (id, on) = (IdentityId::Group(g.0), Heads::from([(g, ids)]));
        let by = if stranger { &z } else { &m };
        let of = CreateEvent::sign_space(id, Some(g), on, [part as u8; 16], 1, by).unwrap();
        // It may come first, or once what it cites is here.
        sp.ingest_create(&of.1).ok();
        sp.ingest_events(&g, log.into_iter().map(|e| e.0).collect(), false)
            .unwrap();
        sp.ingest_create(&of.1).ok();
    }
    let size = sp.export_access_events(&g).unwrap().len();
    assert!(size <= if stranger { 600 } else { MAX_LOG + 1 }, "{size}");
    sp.apply_rule(&g, 9, meta(1), &b).unwrap();
}

#[test]
fn void_events_take_no_room_from_others() {
    if !full() {
        return;
    }
    void_ones_cited(false);
    void_ones_cited(true);
}

/// d, no admin any more, had created a Space for g, citing void events. They
/// come one by one after a flood of void ones, which a stranger's own Space
/// may cite.
#[test]
fn a_creation_gets_what_it_cites_in_a_flood() {
    if !full() {
        return;
    }
    let [a, m, d, z] = [1, 2, 3, 4].map(signer);
    for cited in [false, true] {
        let sp = KideSpaces::new();
        let g = group(&sp, &[&a, &m, &d], 1);
        let r = put(&sp, g, &[], Heads::new(), remove(&m), &a);
        put(&sp, g, &[r], Heads::new(), remove(&d), &a);
        let sorted = |log: &[(Vec<u8>, Hash)]| -> Vec<Hash> {
            let ids: BTreeSet<Hash> = log.iter().map(|e| e.1).collect();
            ids.into_iter().collect()
        };
        let of = |k| ev(g, &[], Heads::new(), meta(k), &m);
        let log: Vec<_> = (0..MAX_LOG as u32 + 600).map(of).collect();
        if cited {
            let (id, on) = (IdentityId::Key(z.public_key()), sorted(&log));
            let of = CreateEvent::sign_space(id, None, Heads::from([(g, on)]), [1; 16], 1, &z);
            sp.ingest_create(&of.unwrap().1).unwrap();
        }
        sp.ingest_events(&g, log.into_iter().map(|e| e.0).collect(), false)
            .unwrap();
        assert!(sp.export_access_events(&g).unwrap().len() <= MAX_VOID + 2);
        // Those with the highest hashes are the first to go.
        let of = (90_000..).map(|k| ev(g, &[], Heads::new(), meta(k), &d));
        let two: Vec<_> = of.filter(|e| e.1.0[0] > 0xfc).take(2).collect();
        let (id, on) = (IdentityId::Group(g.0), sorted(&two));
        let of = CreateEvent::sign_space(id, Some(g), Heads::from([(g, on)]), [2; 16], 1, &d);
        let of = of.unwrap();
        sp.ingest_create(&of.1).unwrap();
        for e in two {
            sp.ingest_access_event(&e.0).unwrap();
        }
        assert_eq!(lv(&sp, &of.2, &a), ADMIN);
    }
}
