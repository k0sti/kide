//! Admin rights across Spaces that inherit from one another. Most tests are
//! attacks that a review found.

mod common;

use common::*;
use kide::hash::{Hash, h};
use kide_spaces::format::{AccessEvent, CreateEvent};
use kide_spaces::*;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

/// e, on c's list, signs a removal that cites a state of the group that does
/// not exist. It is refused, and c lives on.
#[test]
fn a_false_citation_harms_no_one() {
    let [a, e, v] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let c = child(&sp, g, &a);
    sp.apply_rule(&c, 3, PRIVATE, &a).unwrap();
    let was = vec![sp.apply_rule(&c, 4, add(&e, Role::Admin), &a).unwrap()];
    sp.apply_rule(&c, 5, add(&v, Role::Admin), &a).unwrap();
    let no = Heads::from([(g, vec![h(b"nothing")])]);
    let _ = sp.ingest_access_event(&ev(c, &was, no, remove(&v), &e).0);
    sp.apply_rule(&c, 6, remove(&e), &a).unwrap();
    assert_eq!((lv(&sp, &c, &a), lv(&sp, &c, &v)), (ADMIN, ADMIN));
}

/// Nor where such an event is in the folder already.
#[test]
fn a_false_citation_on_disk_harms_no_one() {
    let [a, e, v] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let c = child(&sp, g, &a);
    sp.apply_rule(&c, 3, PRIVATE, &a).unwrap();
    let was = vec![sp.apply_rule(&c, 4, add(&e, Role::Admin), &a).unwrap()];
    sp.apply_rule(&c, 5, add(&v, Role::Admin), &a).unwrap();
    let no = Heads::from([(g, vec![h(b"nothing")])]);
    let log = sp.export_access_events(&c).unwrap().into_values();
    let log: Vec<_> = log.chain([ev(c, &was, no, remove(&v), &e).0]).collect();
    let q = KideSpaces::new();
    load(&q, &sp, g, &[]);
    load(&q, &sp, c, &log);
    q.apply_rule(&c, 6, remove(&e), &a).unwrap();
    assert_eq!((lv(&q, &c, &a), lv(&q, &c, &v)), (ADMIN, ADMIN));
}

/// The same, but it would matter only once e is removed from the group.
#[test]
fn a_false_citation_harms_no_one_later() {
    let [a, e] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    sp.apply_rule(&g, 2, add(&e, Role::Admin), &a).unwrap();
    let was = heads(&sp, &g);
    let c = child(&sp, g, &a);
    let p = put(&sp, c, &[], cx(&sp, &[g]), PRIVATE, &e);
    let no = Heads::from([(g, vec![h(b"nothing")])]);
    let _ = sp.ingest_access_event(&ev(c, &[p], no, meta(1), &e).0);
    assert_eq!(lv(&sp, &c, &e), ADMIN);
    put(&sp, g, &was, Heads::new(), remove(&e), &a); // a does not know of c
    sp.apply_rule(&c, 6, recover(), &a).unwrap();
}

/// b, removed, leaves a void event in c that cites a void one of the group,
/// then has the group's log drop that one.
#[test]
fn a_dropped_void_event_leaves_the_child_alone() {
    if !full() {
        return;
    }
    let [a, b] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let c = child(&sp, g, &a);
    sp.apply_rule(&g, 6, remove(&b), &a).unwrap();
    // The highest id of a few, so that it goes first.
    let x = (0..4000).map(|k| ev(g, &[], Heads::new(), meta(k), &b));
    let x = x.max_by_key(|e| e.1).unwrap();
    sp.ingest_access_event(&x.0).unwrap();
    put(&sp, c, &[], Heads::from([(g, vec![x.1])]), meta(1), &b);
    assert_eq!(lv(&sp, &c, &a), ADMIN);
    for k in 0..520 {
        let e = ev(g, &[], Heads::new(), meta(10_000 + k), &b);
        if e.1 < x.1 {
            let _ = sp.ingest_access_event(&e.0);
        }
    }
    let kept = sp.export_access_events(&g).unwrap();
    assert!(!kept.contains_key(&x.1), "control");
    assert_eq!(lv(&sp, &g, &a), ADMIN);
    assert_eq!(lv(&sp, &c, &a), ADMIN);
}

/// g above m above c. a moves m out of b's reach; b backdates in c.
#[test]
fn admins_of_the_old_grandparent_do_not_come_back() {
    let [a, b] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let x = group(&sp, &[&a], 2);
    let m = child(&sp, g, &a);
    let c = below(&sp, g, m, &a);
    let old = cx(&sp, &[g, m]);
    sp.apply_rule(&m, 5, to(Some(x)), &a).unwrap();
    assert_eq!((lv(&sp, &c, &b), lv(&sp, &m, &b)), (NONE, NONE));
    let direct = ev(m, &[], old.clone(), add(&b, Role::Admin), &b);
    sp.ingest_access_event(&direct.0).unwrap();
    assert_eq!(lv(&sp, &m, &b), NONE, "control");
    let v = signer(9);
    let _ = sp.ingest_access_event(&ev(c, &[], old.clone(), add(&v, Role::Admin), &b).0);
    let _ = sp.ingest_access_event(&ev(c, &[], old, PRIVATE, &b).0);
    assert_eq!((lv(&sp, &c, &b), lv(&sp, &c, &v)), (NONE, NONE));
    sp.apply_rule(&c, 9, recover(), &a).unwrap(); // it was shut, as ever
    assert_eq!(
        (lv(&sp, &c, &b), lv(&sp, &c, &v), lv(&sp, &c, &a)),
        (NONE, NONE, ADMIN)
    );
}

/// The same where b was only on m's own list, which a dropped.
#[test]
fn who_was_on_a_dropped_list_does_not_come_back_below() {
    let [a, b] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let m = child(&sp, g, &a);
    let c = below(&sp, g, m, &a);
    sp.apply_rule(&m, 5, PRIVATE, &a).unwrap();
    sp.apply_rule(&m, 5, add(&b, Role::Admin), &a).unwrap();
    let old = cx(&sp, &[g, m]);
    sp.apply_rule(&m, 6, INHERIT, &a).unwrap();
    assert_eq!((lv(&sp, &c, &b), lv(&sp, &m, &b)), (NONE, NONE));
    let _ = sp.ingest_access_event(&ev(c, &[], old, PRIVATE, &b).0);
    assert_eq!(lv(&sp, &c, &b), NONE);
}

/// k takes their personal Space out of the group; b backdates in one below.
#[test]
fn a_personal_space_below_is_out_of_reach_too() {
    let [a, b, k] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&k, &a, &b], 1);
    let s = own(&sp, &k, 7);
    let t = sp
        .create_space(
            CreateSpace {
                owner: IdentityId::Key(k.public_key()),
                parent: Some(s),
                nonce: [8; 16],
                created_at: 3,
            },
            &k,
        )
        .unwrap();
    sp.apply_rule(&s, 4, to(Some(g)), &k).unwrap();
    let old = cx(&sp, &[g, s]);
    sp.apply_rule(&s, 5, to(None), &k).unwrap();
    assert_eq!(lv(&sp, &t, &b), NONE);
    let _ = sp.ingest_access_event(&ev(t, &[], old, PRIVATE, &b).0);
    assert_eq!(lv(&sp, &t, &b), NONE);
}

/// c below m below g, which is a's, with b and d; x is a's too, with z and d.
struct Tree {
    sp: KideSpaces,
    k: [KeySigner; 4],
    s: [SpaceId; 4],
    /// Heads of g and m at first.
    old: Heads,
}

fn tree() -> Tree {
    let k = [1, 2, 3, 4].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&k[0], &k[1], &k[2]], 1);
    let x = group(&sp, &[&k[0], &k[3], &k[2]], 2);
    let m = child(&sp, g, &k[0]);
    let c = below(&sp, g, m, &k[0]);
    let old = cx(&sp, &[g, m]);
    let s = [g, x, m, c];
    Tree { sp, k, s, old }
}

fn is_void(sp: &KideSpaces, s: &SpaceId, e: &Hash) -> bool {
    sp.evaluated(s).unwrap().void_events.contains(e)
}

/// a moves m to x, where b has no rights, after b changed c. That stands if a
/// says they knew of it, but not if only another admin does.
#[test]
fn who_moves_a_space_above_lets_stand_what_they_know() {
    let run = |knows: &str| {
        let Tree {
            sp,
            k: [a, b, d, _],
            s: [_, x, m, c],
            old,
        } = tree();
        let late = ev(c, &[], old.clone(), meta(1), &b);
        if knows == "listed" {
            sp.ingest_access_event(&late.0).unwrap();
            sp.apply_rule(&m, 5, to(Some(x)), &a).unwrap();
            return is_void(&sp, &c, &late.1);
        }
        sp.apply_rule(&m, 5, to(Some(x)), &a).unwrap();
        sp.ingest_access_event(&late.0).unwrap();
        if knows == "built on" {
            put(&sp, c, &[late.1], old, meta(2), &a);
        }
        if knows == "listed by d" {
            let (p, on) = (heads(&sp, &m), cx(&sp, &[x]));
            let seen = Heads::from([(c, vec![late.1])]);
            let e = AccessEvent::sign_with(m, p, on, seen, 9, meta(1), &d).unwrap();
            sp.ingest_access_event(&e.1).unwrap();
        }
        is_void(&sp, &c, &late.1)
    };
    let all = ["listed", "built on", "listed by d", "unknown"].map(run);
    assert_eq!(all, [false, false, true, true]);
}

/// a, who moves m, changed c on another peer before.
#[test]
fn moving_a_space_above_is_not_in_ones_own_way() {
    let t = tree();
    let ([a, ..], [_, x, m, c]) = (&t.k, t.s);
    t.sp.apply_rule(&m, 5, to(Some(x)), a).unwrap();
    let late = put(&t.sp, c, &[], t.old, meta(1), a);
    assert!(!is_void(&t.sp, &c, &late));
}

/// Who has rights where m went keeps them, whether the move knew that or it
/// came later. What they did after the move stands when they are removed.
#[test]
fn rights_after_a_move_above_count() {
    // By the move: d is in x too, and leaves it later.
    let t = tree();
    let ([a, b, d, z], [_, x, m, c]) = (&t.k, t.s);
    t.sp.apply_rule(&m, 5, to(Some(x)), a).unwrap();
    t.sp.apply_rule(&x, 6, remove(d), d).unwrap();
    let late = put(&t.sp, c, &[], t.old.clone(), meta(1), d);
    assert!(!is_void(&t.sp, &c, &late));
    // Later: z adds b to x.
    let late = put(&t.sp, c, &[], t.old, meta(1), b);
    assert!(is_void(&t.sp, &c, &late));
    t.sp.apply_rule(&x, 7, add(b, Role::Admin), z).unwrap();
    assert!(!is_void(&t.sp, &c, &late));
    let did = t.sp.apply_rule(&c, 8, meta(2), b).unwrap();
    t.sp.apply_rule(&x, 9, remove(b), z).unwrap();
    assert!(!is_void(&t.sp, &c, &did));
}

/// m goes below a private Space in g, so that b no longer inherits rights in
/// c, but still may recover it.
#[test]
fn a_recovery_counts_from_above_a_private_space() {
    let t = tree();
    let ([a, b, ..], [g, _, m, c]) = (&t.k, t.s);
    let p = below(&t.sp, g, g, a);
    t.sp.apply_rule(&p, 4, PRIVATE, a).unwrap();
    t.sp.apply_rule(&m, 5, to(Some(p)), a).unwrap();
    let plain = put(&t.sp, c, &[], t.old.clone(), meta(1), b);
    let back = put(&t.sp, c, &[], t.old, recover(), b);
    assert!(is_void(&t.sp, &c, &plain) && !is_void(&t.sp, &c, &back));
}

/// A change in force in c cites a void event of g, which cites a void one of
/// x: both stay when the logs have no more room.
#[test]
fn void_events_in_use_elsewhere_are_not_dropped() {
    if !full() {
        return;
    }
    let [a, b] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let x = group(&sp, &[&a, &b], 2);
    let c = child(&sp, g, &a);
    for s in [g, x] {
        sp.apply_rule(&s, 6, remove(&b), &a).unwrap();
    }
    // The highest id of a few, so that they would go first.
    let last = |s: SpaceId, on: Heads| {
        let e = (0..2000).map(|k| ev(s, &[], on.clone(), meta(k), &b));
        e.max_by_key(|e| e.1).unwrap()
    };
    let one = last(x, Heads::new());
    let two = last(g, Heads::from([(x, vec![one.1])]));
    for e in [&one, &two] {
        sp.ingest_access_event(&e.0).unwrap();
    }
    put(&sp, c, &[], Heads::from([(g, vec![two.1])]), meta(1), &a);
    for s in [g, x] {
        for k in 0..520 {
            let _ = sp.ingest_access_event(&ev(s, &[], Heads::new(), meta(10_000 + k), &b).0);
        }
    }
    for (s, e) in [(x, one.1), (g, two.1)] {
        assert!(sp.export_access_events(&s).unwrap().contains_key(&e));
    }
    assert_eq!(lv(&sp, &c, &a), ADMIN);
}

/// c inherits from the private m. a is above b's place there by their right
/// in the group, and builds on what b did in c.
#[test]
fn a_right_two_spaces_up_vouches() {
    let [a, b, v] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let m = child(&sp, g, &a);
    let c = below(&sp, g, m, &a);
    sp.apply_rule(&m, 5, PRIVATE, &a).unwrap();
    sp.apply_rule(&m, 5, recover(), &b).unwrap();
    let was = heads(&sp, &m);
    let on = cx(&sp, &[g, m]);
    let late = put(&sp, c, &[], on.clone(), add(&v, Role::Editor), &b);
    put(&sp, m, &was, cx(&sp, &[g]), remove(&b), &a);
    assert!(sp.evaluated(&c).unwrap().void_events.contains(&late));
    put(&sp, c, &[late], cx(&sp, &[g, m]), meta(1), &a);
    assert!(!sp.evaluated(&c).unwrap().void_events.contains(&late));
}

/// y, whom x added, also adds k, whom x had added. a removes x but not y and
/// did not know of x's grant to k; y's own stands.
#[test]
fn a_covered_grant_counts_when_the_first_is_void() {
    let [a, x, y, k] = [1, 2, 3, 4].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    sp.apply_rule(&g, 2, add(&x, Role::Admin), &a).unwrap();
    let was = vec![sp.apply_rule(&g, 3, add(&y, Role::Admin), &x).unwrap()];
    let first = put(&sp, g, &was, Heads::new(), add(&k, Role::Admin), &x);
    let second = put(&sp, g, &[first], Heads::new(), add(&k, Role::Admin), &y);
    put(&sp, g, &was, Heads::new(), remove(&x), &a);
    let e = sp.evaluated(&g).unwrap();
    assert_eq!(e.void_events, BTreeSet::from([first]));
    assert!(e.valid_events.contains(&second));
    assert_eq!((lv(&sp, &g, &y), lv(&sp, &g, &k)), (ADMIN, ADMIN));
}

/// A group always has its own list, so that this drops nothing.
#[test]
fn inherit_on_a_group_voids_nothing() {
    let [a, b, v] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let did = put(&sp, g, &[], Heads::new(), add(&v, Role::Editor), &b);
    put(&sp, g, &[], Heads::new(), INHERIT, &a);
    assert!(!sp.evaluated(&g).unwrap().void_events.contains(&did));
}

/// Two groups above one another, each event citing one of the other, however
/// often: none is refused for that, and the stack does not overflow.
#[test]
fn logs_may_cite_one_another_without_end() {
    let k = signer(1);
    let sp = KideSpaces::new();
    let s = [group(&sp, &[&k], 1), group(&sp, &[&k], 2)];
    let pa = put(&sp, s[0], &[], cx(&sp, &[s[1]]), to(Some(s[1])), &k);
    let pb = put(&sp, s[1], &[], cx(&sp, &[s[0]]), to(Some(s[0])), &k);
    let mut logs = s.map(|s| -> Vec<_> {
        let log = sp.export_access_events(&s).unwrap();
        log.into_values().collect()
    });
    let mut last = [pb, pa];
    for n in 0..600 {
        let i = n % 2;
        let on = Heads::from([(s[1 - i], vec![last[0]])]);
        let e = ev(s[i], &[last[1]], on, recover(), &k);
        logs[i].push(e.0);
        last = [e.1, last[0]];
    }
    let q = KideSpaces::new();
    load(&q, &sp, s[0], &logs[0]);
    load(&q, &sp, s[1], &logs[1]);
    for i in 0..2 {
        let e = q.evaluated(&s[i]).unwrap();
        assert_eq!(e.valid_events.len(), logs[i].len());
    }
}

/// t removes u many times and adds them again, and got their own rights from
/// many: whether each removal ends each grant is looked up, not searched for.
#[test]
fn cost_of_many_grants() {
    let many = if full() { 400 } else { 5 };
    let sp = KideSpaces::new();
    let [a, b, t, u, z] = [1, 2, 3, 4, 5].map(signer);
    let g = group(&sp, &[&a, &b, &z], 1);
    let mut log = vec![];
    let mut put = |p: &[Hash], op, by: &KeySigner| {
        let e = ev(g, p, Heads::new(), op, by);
        log.push(e.0);
        vec![e.1]
    };
    let mut top = vec![];
    for i in 0..many {
        top = put(&top, add(&signer(1000 + i), Role::Admin), &b);
    }
    for i in 0..many {
        top = put(&top, add(&t, Role::Admin), &signer(1000 + i));
    }
    let more = put(&top, add(&t, Role::Admin), &z);
    for i in 0..many {
        let key = u.public_key();
        let named = BTreeMap::from([("n".into(), i.to_string())]);
        let grant = RuleOp::MemberAdd {
            key,
            role: Role::Admin,
            meta: named,
        };
        put(&more, grant, &t);
        let role = Role::Viewer;
        put(&top, RuleOp::RoleSet { key, role }, &t);
        top = put(&top, meta(i), &t);
    }
    let t = time_to_load(&sp, &[], g, &log);
    assert!(t.as_secs() < 5, "{t:?}");
}

/// Two Spaces in ordinary use: each event of c cites the group as it was.
#[test]
fn cost_of_two_busy_spaces() {
    let sp = KideSpaces::new();
    let [a, b] = [1, 2].map(signer);
    let g = group(&sp, &[&a, &b], 1);
    let c = child(&sp, g, &a);
    let (mut top, mut on) = (vec![], vec![]);
    let mut logs = [vec![], vec![]];
    for i in 0..seeds(1500) {
        let who = signer(1000 + i % 100);
        let e = ev(g, &top, Heads::new(), add(&who, Role::Editor), &a);
        top = vec![e.1];
        logs[0].push(e.0);
        let e = ev(c, &on, Heads::from([(g, top.clone())]), meta(i), &b);
        on = vec![e.1];
        logs[1].push(e.0);
    }
    let q = KideSpaces::new();
    load(&q, &sp, g, &logs[0]);
    load(&q, &sp, c, &logs[1]);
    let t = Instant::now();
    q.evaluated(&c).unwrap();
    assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
}

/// 64 admins, each added by the one before, all acting and removing the next
/// without knowing of one another: the stack does not overflow.
#[test]
fn deep_grants_do_not_overflow() {
    let sp = KideSpaces::new();
    let k: Vec<KeySigner> = (0..64).map(|i| signer(100 + i)).collect();
    let g = group(&sp, &[&k[0]], 1);
    let mut log = vec![];
    let mut put = |p: &[Hash], op, by: &KeySigner| {
        let e = ev(g, p, Heads::new(), op, by);
        log.push(e.0);
        vec![e.1]
    };
    let mut top = vec![];
    for i in 1..64 {
        top = put(&top, add(&k[i], Role::Admin), &k[i - 1]);
    }
    for i in (1..64).rev() {
        let did = put(&top, meta(i as u32), &k[i]);
        put(&top, remove(&k[i]), &k[i - 1]);
        put(&did, remove(&k[63]), &k[i]);
    }
    time_to_load(&sp, &[], g, &log);
}

/// More grants than count: one by someone nearer to the owner still does.
#[test]
fn a_grant_from_nearer_the_owner_always_counts() {
    let sp = KideSpaces::new();
    let [a, b, k] = [1, 2, 3].map(signer);
    let g = group(&sp, &[&a, &b], 1);
    let many: Vec<KeySigner> = (0..20).map(|i| signer(100 + i)).collect();
    for x in &many {
        sp.apply_rule(&g, 2, add(x, Role::Admin), &b).unwrap();
    }
    for x in &many {
        sp.apply_rule(&g, 3, add(&k, Role::Admin), x).unwrap();
    }
    sp.apply_rule(&g, 4, add(&k, Role::Admin), &a).unwrap();
    // b is above all those who added k but a.
    assert!(sp.apply_rule(&g, 5, remove(&k), &b).is_err());
}

/// Being added again and again by the same person, or by oneself, does not
/// use up the grants that count.
#[test]
fn grants_that_add_nothing_take_no_room() {
    let sp = KideSpaces::new();
    let [a, b, d, k] = [1, 2, 3, 4].map(signer);
    let g = group(&sp, &[&a, &b, &d], 1);
    for _ in 0..20 {
        sp.apply_rule(&g, 2, add(&k, Role::Admin), &b).unwrap();
        sp.apply_rule(&g, 2, add(&k, Role::Admin), &k).unwrap();
    }
    sp.apply_rule(&g, 3, add(&k, Role::Admin), &d).unwrap();
    assert!(sp.apply_rule(&g, 4, remove(&k), &b).is_err());
}

/// b made c private, added d and k, left, and is back on the list by d: above
/// k only by a right in the group. That was ended, so b's backdated removal of
/// k ends nothing, and k can go on.
#[test]
fn a_removal_without_effect_locks_no_one_out() {
    let [a, b, d, k] = [1, 2, 3, 4].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let c = child(&sp, g, &a);
    sp.apply_rule(&c, 3, PRIVATE, &b).unwrap();
    sp.apply_rule(&c, 4, add(&d, Role::Admin), &b).unwrap();
    sp.apply_rule(&c, 5, add(&k, Role::Admin), &b).unwrap();
    sp.apply_rule(&c, 6, remove(&b), &b).unwrap();
    sp.apply_rule(&c, 7, add(&b, Role::Admin), &d).unwrap();
    let old = cx(&sp, &[g]);
    sp.apply_rule(&g, 8, remove(&b), &a).unwrap();
    assert!(sp.apply_rule(&c, 9, remove(&k), &b).is_err(), "control");
    let late = put(&sp, c, &heads(&sp, &c), old, remove(&k), &b);
    assert!(sp.evaluated(&c).unwrap().void_events.contains(&late));
    assert_eq!(lv(&sp, &c, &k), ADMIN);
    sp.apply_rule(&c, 10, meta(3), &k).unwrap();
}

/// c inherits, and k and l are on its list, which is not in use. a moves c to where
/// they have no rights, and b, who has none either, backdates that it is private.
/// It stays private, but lets no one in; a's recovery gives it a list.
#[test]
fn shutting_a_space_lets_no_one_in() {
    let [a, b, k, l, v] = [1, 2, 3, 4, 5].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let x = group(&sp, &[&a], 2);
    let c = child(&sp, g, &a);
    sp.apply_rule(&c, 4, add(&k, Role::Editor), &a).unwrap();
    sp.apply_rule(&c, 4, add(&l, Role::Admin), &a).unwrap();
    let (was, old) = (heads(&sp, &c), cx(&sp, &[g]));
    sp.apply_rule(&c, 5, to(Some(x)), &a).unwrap();
    let shut = put(&sp, c, &was, old, PRIVATE, &b);
    let e = sp.evaluated(&c).unwrap();
    assert!(e.void_events.contains(&shut) && e.explicit_access);
    for x in [&b, &k, &l] {
        assert_eq!(lv(&sp, &c, x), NONE);
    }
    sp.apply_rule(&c, 6, recover(), &a).unwrap();
    sp.apply_rule(&c, 7, add(&v, Role::Admin), &a).unwrap();
    sp.apply_rule(&c, 8, meta(1), &v).unwrap();
    assert_eq!((lv(&sp, &c, &b), lv(&sp, &c, &v)), (NONE, ADMIN));
}

/// e signs in g and in c below, each time citing the other, and is removed. a
/// can still change the Spaces below g.
#[test]
fn no_admin_freezes_the_spaces_below() {
    let [a, e] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &e], 1);
    let c = child(&sp, g, &a);
    let p = own(&sp, &a, 9);
    sp.apply_rule(&p, 3, to(Some(g)), &a).unwrap();
    let mut top = put(&sp, g, &[], Heads::new(), meta(0), &e);
    let mut low: Vec<Hash> = vec![];
    for i in 1..=32 {
        low = vec![put(
            &sp,
            c,
            &low,
            Heads::from([(g, vec![top])]),
            meta(i),
            &e,
        )];
        top = put(&sp, g, &[top], Heads::from([(c, low.clone())]), meta(i), &e);
    }
    sp.apply_rule(&g, 5, remove(&e), &a).unwrap();
    assert_eq!(lv(&sp, &g, &e), NONE);
    let z = below(&sp, g, g, &a); // made only now
    let r = [
        sp.apply_rule(&c, 6, PRIVATE, &a).map(|_| ()),
        sp.apply_rule(&c, 6, to(None), &a).map(|_| ()),
        sp.apply_rule(&z, 6, meta(1), &a).map(|_| ()),
        sp.apply_rule(&p, 6, to(None), &a).map(|_| ()),
    ];
    assert!(r.iter().all(|r| r.is_ok()), "{r:#?}");
}

/// e's event in g cites one of their own Space, which cites others in a long
/// chain. a removes e. Then e's Spaces arrive: nothing changes in g.
#[test]
fn a_space_that_comes_later_undoes_nothing() {
    let [a, e, v] = [1, 2, 3].map(signer);
    let far = KideSpaces::new();
    let s = [own(&far, &e, 1), own(&far, &e, 2)];
    let mut last = put(&far, s[0], &[], Heads::new(), meta(0), &e);
    let mut tops = [vec![last], vec![]];
    let mut log = vec![];
    for i in 1..=64usize {
        let j = i % 2;
        let x = ev(
            s[j],
            &tops[j],
            Heads::from([(s[1 - j], vec![last])]),
            meta(i as u32),
            &e,
        );
        far.ingest_access_event(&x.0).unwrap();
        last = x.1;
        tops[j] = vec![last];
        log.push(x);
    }
    let first = far.export_access_events(&s[0]).unwrap();
    let first: Vec<_> = first
        .into_values()
        .filter(|b| !log.iter().any(|x| x.0 == *b))
        .collect();
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &e], 1);
    put(&sp, g, &[], Heads::from([(s[0], vec![last])]), meta(1), &e);
    sp.apply_rule(&g, 5, remove(&e), &a).unwrap();
    sp.apply_rule(&g, 6, add(&v, Role::Editor), &a).unwrap();
    assert_eq!((lv(&sp, &g, &e), lv(&sp, &g, &v)), (NONE, Ok(Level::Edit)));
    for s in &s {
        sp.ingest_create(&far.export_create(s).unwrap()).unwrap();
    }
    for b in first.iter().chain(log.iter().map(|x| &x.0)) {
        sp.ingest_access_event(b).unwrap();
    }
    assert_eq!((lv(&sp, &g, &e), lv(&sp, &g, &v)), (NONE, Ok(Level::Edit)));
}

/// b's removal of k ends one of two grants; it lists what k did below.
#[test]
fn what_a_partly_effective_removal_lists_stands() {
    let [a, p, b, k] = [1, 2, 3, 4].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let z = child(&sp, g, &a);
    let ap = put(&sp, g, &[], Heads::new(), add(&p, Role::Admin), &a);
    let b1 = put(&sp, g, &[ap], Heads::new(), add(&b, Role::Admin), &a);
    let b2 = put(&sp, g, &[ap], Heads::new(), add(&b, Role::Admin), &p);
    let k1 = put(&sp, g, &[b1], Heads::new(), add(&k, Role::Admin), &b);
    let i = put(&sp, z, &[], Heads::from([(g, vec![k1])]), meta(1), &k);
    let k2 = put(&sp, g, &[b2, k1], Heads::new(), add(&k, Role::Admin), &b);
    let seen = Heads::from([(z, vec![i])]);
    let d = AccessEvent::sign_with(g, vec![k2], Heads::new(), seen, 9, remove(&k), &b).unwrap();
    sp.ingest_access_event(&d.1).unwrap();
    assert_eq!(lv(&sp, &g, &k), NONE);
    assert!(
        !sp.evaluated(&z).unwrap().void_events.contains(&i),
        "listed"
    );
    put(&sp, g, &[b2], Heads::new(), remove(&b), &p);
    assert_eq!(lv(&sp, &g, &k), ADMIN);
    assert!(
        sp.evaluated(&g).unwrap().void_events.contains(&d.2),
        "control"
    );
    assert!(
        !sp.evaluated(&z).unwrap().void_events.contains(&i),
        "k is still an admin"
    );
}

/// n moves of c by the owner a, n concurrent events by b.
#[test]
fn cost_of_many_moves() {
    let n = if full() { 1200 } else { 5 };
    let [a, b] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let x = group(&sp, &[&a, &b], 2);
    let c = child(&sp, g, &a);
    let on = Heads::from([(g, vec![]), (x, vec![])]);
    let mut log = vec![];
    for who in [&a, &b] {
        let mut top = vec![];
        for i in 0..n {
            let op = match who.public_key() == a.public_key() {
                true => to(Some([x, g][i as usize % 2])),
                false => meta(i),
            };
            let e = ev(c, &top, on.clone(), op, who);
            top = vec![e.1];
            log.push(e.0);
        }
    }
    let t = time_to_load(&sp, &[g, x], c, &log);
    assert!(t.as_secs() < 5, "{t:?}");
}

/// Groups one above the other, all founded by the same two, and in each a
/// recovery by k, who has that right only from the 17 above.
#[test]
fn a_long_chain_of_spaces_does_not_overflow() {
    if !full() {
        return;
    }
    let n = 400;
    let [k0, k] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let mut up: Vec<SpaceId> = vec![];
    for i in 0..n {
        let admins = vec![k0.public_key(), k.public_key()];
        let s = sp
            .create_group(admins, None, [3; 16], i as u64, &k0)
            .unwrap();
        let on: Heads = up.iter().rev().take(17).map(|s| (*s, vec![])).collect();
        if let Some(p) = up.last() {
            let moved = put(&sp, s, &[], on.clone(), to(Some(*p)), &k0);
            put(&sp, s, &[moved], on, recover(), &k);
        }
        up.push(s);
    }
    let last = up[n - 1];
    let e = sp.evaluated(&last).unwrap();
    assert!(e.void_events.is_empty() && e.rejected_events.is_empty());
    for s in &up[..n - 1] {
        put(&sp, *s, &[], Heads::new(), remove(&k), &k0);
    }
    assert_eq!(sp.evaluated(&last).unwrap().void_events.len(), 1);
}

/// e has two Spaces. Each of e's moves cites the move before it, and what b
/// did beside it, in the other Space: views of the past lead ever deeper.
#[test]
fn moves_that_cite_one_another_do_not_overflow() {
    let n = 800;
    let [a, b, e] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&e, &a, &b], 1);
    let personal = |k: &KeySigner, parent, nonce| {
        let spec = CreateSpace {
            owner: IdentityId::Key(k.public_key()),
            parent: Some(parent),
            nonce: [nonce; 16],
            created_at: 3,
        };
        sp.create_space(spec, k).unwrap()
    };
    let s = [1, 2].map(|i| personal(&e, g, i));
    let mut last: Vec<Hash> = vec![];
    let mut logs = [vec![], vec![]];
    for i in 0..n {
        let j = i % 2;
        let on = Heads::from([(g, vec![]), (s[1 - j], last)]);
        let r = ev(s[j], &[], on, to(Some(s[1 - j])), &e);
        let m = ev(s[j], &[], Heads::from([(g, vec![])]), meta(i as u32), &b);
        last = vec![r.1.min(m.1), r.1.max(m.1)];
        logs[j].extend([r.0, m.0]);
    }
    for j in 0..2 {
        load(&sp, &sp, s[j], &logs[j]);
    }
    let end = s[(n - 1) % 2];
    let z = personal(&e, end, 7);
    sp.evaluated(&s[0]).unwrap();
    // Also when one event leads there.
    let q = KideSpaces::new();
    for x in [g, s[0], s[1], z] {
        q.ingest_create(&sp.export_create(&x).unwrap()).unwrap();
    }
    for j in 0..2 {
        load(&q, &sp, s[j], &logs[j]);
    }
    let on = Heads::from([(g, vec![]), (end, last)]);
    let _ = q.ingest_access_event(&ev(z, &[], on, meta(1), &b).0);
}

/// k's place on each private list comes from the one two above; between them
/// is a Space that inherits, where k did something too. The topmost cites the
/// lowest: whichever is evaluated first, all come out the same.
#[test]
fn a_ring_of_citations_does_not_depend_on_the_order() {
    if !full() {
        return;
    }
    let [k0, k] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&k0, &k], 1);
    let mut up = vec![g];
    let mut last: Vec<Hash> = vec![];
    let make = |parent, i| {
        let spec = CreateSpace {
            owner: IdentityId::Key(k0.public_key()),
            parent: Some(parent),
            nonce: [3; 16],
            created_at: i,
        };
        sp.create_space(spec, &k0).unwrap()
    };
    for i in 1..40 {
        let p = *up.last().unwrap();
        let m = make(p, 2 * i);
        let on = put(&sp, m, &[], Heads::from([(p, last.clone())]), meta(1), &k);
        let s = make(m, 2 * i + 1);
        let cited = Heads::from([(p, last), (m, vec![on])]);
        last = vec![put(&sp, s, &[], cited, PRIVATE, &k)];
        up.extend([m, s]);
    }
    let cited = Heads::from([(*up.last().unwrap(), last)]);
    put(&sp, g, &[], cited, meta(1), &k0);
    let step = if full() { 1 } else { 13 };
    for first in (0..up.len()).step_by(step) {
        let q = copied(&sp, &up);
        q.evaluated(&up[first]).unwrap();
        let bad: Vec<_> = up.iter().filter(|s| lv(&q, s, &k) != ADMIN).collect();
        assert!(bad.is_empty(), "from {first}: {}", bad.len());
    }
}

fn personal(sp: &KideSpaces, k: &KeySigner, parent: Option<SpaceId>, n: usize) -> SpaceId {
    let spec = CreateSpace {
        owner: IdentityId::Key(k.public_key()),
        parent,
        nonce: [9; 16],
        created_at: n as u64,
    };
    sp.create_space(spec, k).unwrap()
}

/// Private Spaces of a, each under the one before; in each, an admin of the
/// one above makes another person an admin. The last takes v's guest rights
/// away in a Space below. x, with v, under which the first once was, goes to
/// the bottom: now all depend on one another.
#[test]
fn a_ring_gives_no_rights_back() {
    let [a, v] = [1, 2].map(signer);
    for n in [2, 5, 14] {
        let k: Vec<_> = (0..n).map(|i| signer(10 + i as u32)).collect();
        let sp = KideSpaces::new();
        let x = group(&sp, &[&a, &v], 1);
        let s: Vec<_> = (0..=n).map(|i| personal(&sp, &a, None, i)).collect();
        sp.apply_rule(&s[0], 2, to(Some(x)), &a).unwrap();
        sp.apply_rule(&s[0], 3, to(None), &a).unwrap();
        for i in 0..n {
            let by = if i == 0 { &a } else { &k[i - 1] };
            if i > 0 {
                sp.apply_rule(&s[i], 4, to(Some(s[i - 1])), &a).unwrap();
            }
            sp.apply_rule(&s[i], 5, PRIVATE, by).unwrap();
            sp.apply_rule(&s[i], 6, add(&k[i], Role::Admin), by)
                .unwrap();
        }
        let low = s[n];
        sp.apply_rule(&low, 4, to(Some(s[n - 1])), &a).unwrap();
        let subject = Subject::Identity(IdentityId::Key(v.public_key()));
        let guest = RuleOp::GuestSet {
            subject,
            level: Level::Edit,
            app_caps: Default::default(),
        };
        sp.apply_rule(&low, 7, guest, &a).unwrap();
        sp.apply_rule(&low, 8, RuleOp::GuestRemove { subject }, &k[n - 1])
            .unwrap();
        put(&sp, x, &[], cx(&sp, &s), to(Some(low)), &a);
        assert_eq!(lv(&sp, &low, &v), NONE, "{n}");
        for (s, k) in s.iter().zip(&k) {
            assert!(sp.evaluated(s).unwrap().void_events.is_empty());
            assert_eq!(lv(&sp, s, k), ADMIN);
        }
    }
}

/// Spaces of one group, each moved under the next, and the group under the
/// first: each event of one asks for the policy of the next.
#[test]
fn a_ring_is_evaluated_in_time() {
    let [p, q] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&p], 1);
    let make = |i| {
        let spec = CreateSpace {
            owner: IdentityId::Group(g.0),
            parent: None,
            nonce: [5; 16],
            created_at: i,
        };
        sp.create_space(spec, &p).unwrap()
    };
    let s: Vec<_> = (0..22).map(make).collect();
    let adds = put(&sp, g, &[], Heads::new(), add(&q, Role::Admin), &p);
    let mut first = vec![];
    for k in 0..21 {
        let on = Heads::from([(g, vec![]), (s[k + 1], vec![])]);
        let m = put(&sp, s[k], &[], on.clone(), to(Some(s[k + 1])), &p);
        if k == 0 {
            first = vec![put(&sp, s[k], &[m], on, PRIVATE, &p)];
            continue;
        }
        let next = |top, i| put(&sp, s[k], &[top], on.clone(), meta(i), &p);
        let top = (0..3).fold(m, next);
        put(&sp, s[k], &[m], on, to(None), &p);
        let on = Heads::from([(g, vec![adds]), (s[k + 1], vec![])]);
        put(&sp, s[k], &[top], on, meta(99), &q);
    }
    let on = Heads::from([(s[0], first), (s[1], vec![])]);
    let m = put(&sp, g, &[adds], on.clone(), to(Some(s[0])), &p);
    put(&sp, g, &[m], on, recover(), &p);
    assert_eq!(lv(&sp, &g, &p), ADMIN);
}

/// a moved Space m between two groups many times, and b wrote as much in c
/// below it: whether a move keeps b's rights is asked once.
#[test]
fn many_moves_above_are_judged_once() {
    let n = if full() { 2000 } else { 300 };
    let [a, b] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let [g, x] = [1, 2].map(|n| group(&sp, &[&a, &b], n));
    let m = child(&sp, g, &a);
    let spec = CreateSpace {
        owner: IdentityId::Group(g.0),
        parent: Some(m),
        nonce: [4; 16],
        created_at: 4,
    };
    let c = sp.create_space(spec, &a).unwrap();
    let chain = |s, other, op: &dyn Fn(usize) -> RuleOp, by: &KeySigner| {
        let (mut log, mut top) = (vec![], vec![]);
        for i in 0..n {
            let on = Heads::from([(g, vec![]), (other, vec![])]);
            let e = ev(s, &top, on, op(i), by);
            log.push(e.0);
            top = vec![e.1];
        }
        load(&sp, &sp, s, &log);
    };
    chain(m, x, &|i| to(Some([x, g][i % 2])), &a);
    chain(c, m, &|i| meta(i as u32 % 9), &b);
    let start = Instant::now();
    let e = sp.evaluated(&c).unwrap();
    assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
    assert_eq!(e.valid_events.len(), n);
}

/// w's private Spaces, each below the one before and so known a round after
/// it. Others were below each of them in turn, so they are evaluated anew
/// every round. Now they are below x, which moved often, and hold many
/// events that know nothing of that; and the first is below them.
#[test]
fn a_long_ring_does_not_hang() {
    let (deep, n) = if full() { (60, 1000) } else { (8, 100) };
    let [w, b, k] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let [t2, t3] = [2, 5].map(|n| group(&sp, &[&w, &b], n));
    let x = child(&sp, t2, &w);
    let none = |of: &[SpaceId]| -> Heads { of.iter().map(|s| (*s, vec![])).collect() };
    let chain = |s, mut top: Vec<Hash>, on: Heads, op: &dyn Fn(usize) -> RuleOp, by: &KeySigner| {
        let mut log = vec![];
        for i in 0..n {
            let e = ev(s, &top, on.clone(), op(i), by);
            log.push(e.0);
            top = vec![e.1];
        }
        log
    };
    let there = |i: usize| to(Some([t3, t2][i % 2]));
    load(&sp, &sp, x, &chain(x, vec![], none(&[t2, t3]), &there, &w));
    let mut s: Vec<(SpaceId, Vec<Hash>)> = vec![];
    for i in 0..deep {
        let c = personal(&sp, &w, s.last().map(|l| l.0), i);
        let up: Heads = s.last().cloned().into_iter().collect();
        let mut p = put(&sp, c, &[], up, PRIVATE, if i == 0 { &w } else { &k });
        if i == 0 {
            p = put(&sp, c, &[p], Heads::new(), add(&k, Role::Admin), &w);
        }
        s.push((c, vec![p]));
    }
    for j in 0..3 {
        let c = personal(&sp, &w, None, 1000 + j);
        let (mut log, mut top) = (vec![], vec![]);
        for (s, on) in &s {
            let on = Heads::from([(*s, on.clone())]);
            let m = ev(c, &top, on.clone(), to(Some(*s)), &w);
            let e = ev(c, &[m.1], on, meta(1), &k);
            top = vec![e.1];
            log.extend([m.0, e.0]);
        }
        let on = none(&[x, t2]);
        let m = ev(c, &top, on.clone(), to(Some(x)), &w);
        log.push(m.0);
        log.extend(chain(c, vec![m.1], on, &|i| meta(i as u32 % 9), &b));
        load(&sp, &sp, c, &log);
        put(&sp, s[0].0, &[], Heads::new(), to(Some(c)), &w);
    }
    let start = Instant::now();
    let e = sp.evaluated(&s[0].0).unwrap();
    assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
    assert!(e.void_events.is_empty());
}

// ---- random histories

/// Groups, a private chain, a group within a group, personal Spaces.
fn world(sp: &KideSpaces, k: &[KeySigner]) -> Vec<SpaceId> {
    let g = group(sp, &[&k[0], &k[1], &k[2]], 1);
    let x = group(sp, &[&k[0], &k[1], &k[3]], 2);
    let m = child(sp, g, &k[0]);
    let c = below(sp, g, m, &k[0]);
    let s = own(sp, &k[0], 3);
    let z = group(sp, &[&k[4], &k[1]], 9);
    vec![g, x, m, c, s, z]
}

fn people() -> Vec<KeySigner> {
    (1..7).map(signer).collect()
}

fn random_op(
    all: &[SpaceId],
    k: &[KeySigner],
    next: &mut dyn FnMut(usize) -> usize,
    at: u64,
) -> RuleOp {
    let who = &k[next(k.len())];
    match next(15) {
        0..=2 => add(who, Role::Admin),
        3 => add(who, Role::Editor),
        4..=6 => remove(who),
        7 => PRIVATE,
        8 => INHERIT,
        9..=11 => to((next(5) > 0).then(|| all[next(all.len())])),
        12 => recover(),
        13 => RuleOp::MovedTo(all[next(all.len())]),
        _ => meta(at as u32),
    }
}

/// What `of` has of all other Spaces, or any old state of them.
fn any_state(
    sp: &KideSpaces,
    all: &[SpaceId],
    of: SpaceId,
    next: &mut dyn FnMut(usize) -> usize,
) -> Heads {
    let others = all.iter().filter(|s| **s != of);
    others.map(|o| (*o, parents_of(sp, o, next))).collect()
}

/// All in order on one peer: nothing is void or refused later.
#[test]
fn work_in_order_is_never_void() {
    let run = |seed| {
        let (mut next, k, sp) = (rng(seed + 77), people(), KideSpaces::new());
        let all = world(&sp, &k);
        for at in 0..50 {
            let i = next(all.len());
            let op = random_op(&all, &k, &mut next, at);
            let _ = sp.apply_rule(&all[i], at + 5, op, &k[next(k.len())]);
            for (j, s) in all.iter().enumerate() {
                let e = sp.evaluated(s).unwrap();
                if !e.void_events.is_empty() || !e.rejected_events.is_empty() {
                    return Some(format!("void or refused in {j} after {at}"));
                }
            }
        }
        replay(&sp, &all, &mut next)
    };
    let bad = each(150, run);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Whether `by`, an admin of `s`, can act there; if not, whether they can
/// recover it, or someone above can take them back. Rarely, they are one only
/// by what the others did not know of one another.
fn can_act(sp: &KideSpaces, all: &[SpaceId], s: &SpaceId, by: &KeySigner) -> Result<()> {
    let q = copied(sp, all);
    if q.apply_rule(s, 999, meta(5), by).is_ok() {
        return Ok(());
    }
    // The owner always can.
    if q.apply_rule(s, 999, recover(), by).is_ok() {
        return q.apply_rule(s, 999, meta(5), by).map(|_| ());
    }
    let others = people().into_iter();
    let mut others = others.filter(|x| x.public_key() != by.public_key());
    let above = others.find(|x| recovered(&copied(sp, all), *s, x).is_ok());
    let above = above.ok_or(Error::Denied("no one is above".into()))?;
    recovered(&q, *s, &above)?;
    q.apply_rule(s, 999, add(by, Role::Admin), &above)?;
    q.apply_rule(s, 999, meta(5), by).map(|_| ())
}

/// Three honest peers work apart and exchange everything now and then: all
/// take each other's events and agree, and admins can act.
#[test]
fn honest_peers_apart_agree() {
    let run = |seed| {
        let (mut next, k, first) = (rng(seed + 1000), people(), KideSpaces::new());
        let all = world(&first, &k);
        let peers = [copied(&first, &all), copied(&first, &all), first];
        for round in 0..5 {
            for p in &peers {
                for at in 0..8 {
                    let i = next(all.len());
                    let op = random_op(&all, &k, &mut next, at);
                    let _ = p.apply_rule(&all[i], 5 + at + round * 10, op, &k[next(6)]);
                }
            }
            let logs = peers.iter().flat_map(|p| all.iter().map(move |s| (p, s)));
            let events: BTreeSet<Vec<u8>> = logs
                .flat_map(|(p, s)| p.export_access_events(s).unwrap().into_values())
                .collect();
            for p in &peers {
                let mut left: Vec<_> = events.iter().collect();
                for _ in 0..12 {
                    for i in (1..left.len()).rev() {
                        left.swap(i, next(i + 1));
                    }
                    left.retain(|e| p.ingest_access_event(e).is_err());
                }
                if let Some(e) = left.first() {
                    let why = p.ingest_access_event(e);
                    return Some(format!("round {round}: refused: {why:?}"));
                }
            }
            for (i, s) in all.iter().enumerate() {
                let e = peers.each_ref().map(|p| p.evaluated(s).unwrap());
                if e[0] != e[1] || e[1] != e[2] {
                    return Some(format!("round {round}: differ on {i}"));
                }
                let admin = k.iter().find(|by| lv(&peers[0], s, *by) == ADMIN);
                if let Some(Err(e)) = admin.map(|by| can_act(&peers[0], &all, s, by)) {
                    return Some(format!("round {round}: stuck on {i}: {e}"));
                }
            }
        }
        None
    };
    let bad = each(60, run);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Anyone signs anything backdated, citing real old states, also by a device
/// that is removed on the way. Peers agree, and all can be evaluated.
#[test]
fn attackers_on_a_deep_tree_converge() {
    let run = |seed| {
        let (mut next, k, sp) = (rng(seed + 5000), people(), KideSpaces::new());
        let all = world(&sp, &k);
        let dev = device(&sp, &k[1], 30);
        for at in 0..70 {
            let s = all[next(all.len())];
            let p = parents_of(&sp, &s, &mut next);
            let cites = any_state(&sp, &all, s, &mut next);
            let mut seen = any_state(&sp, &all, s, &mut next);
            if next(3) > 0 {
                seen.clear();
            }
            let op = random_op(&all, &k, &mut next, at);
            let by: &dyn Signer = if next(6) == 0 { &dev } else { &k[next(6)] };
            let e = AccessEvent::sign_with(s, p, cites, seen, next(100) as u64, op, by).unwrap();
            let _ = sp.ingest_access_event(&e.1);
            if at == 50 && seed % 2 == 0 {
                sp.remove_device(dev.public_key(), 9, &k[1]).unwrap();
            }
        }
        for s in &all {
            if let Err(e) = sp.evaluated(s) {
                return Some(e.to_string());
            }
        }
        replay(&sp, &all, &mut next)
    };
    let bad = each(150, run);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The owner a is silent while the others sign anything backdated on the
/// deeper tree: a stays, no one else moves their Spaces, and a gets back into
/// each of them.
#[test]
fn a_silent_owner_keeps_the_tree() {
    let run = |seed| {
        let (mut next, k, sp) = (rng(seed + 9000), people(), KideSpaces::new());
        let all = world(&sp, &k);
        sp.apply_rule(&all[0], 3, add(&k[3], Role::Admin), &k[1])
            .unwrap();
        let dev = device(&sp, &k[1], 30);
        for at in 0..60 {
            let s = all[[0, 0, 1, 2, 2, 3, 3, 4, 5][next(9)]];
            let p = parents_of(&sp, &s, &mut next);
            let cites = any_state(&sp, &all, s, &mut next);
            let op = match next(4) {
                0 => remove(&k[0]),
                _ => random_op(&all, &k, &mut next, at),
            };
            let one = 1 + next(5);
            let by: &dyn Signer = if next(6) == 0 { &dev } else { &k[one] };
            let _ = sp.ingest_access_event(&ev(s, &p, cites, op, by).0);
        }
        sp.remove_device(dev.public_key(), 9, &k[1]).unwrap();
        let parents = [2, 3].map(|i: usize| sp.evaluated(&all[i]).unwrap().parent);
        if lv(&sp, &all[0], &k[0]) != ADMIN || parents != [Some(all[0]), Some(all[2])] {
            return Some("out or moved".into());
        }
        for i in [2, 3] {
            let q = copied(&sp, &all);
            if let Err(e) = recovered(&q, all[i], &k[0]) {
                return Some(format!("{i} lost: {e}"));
            }
            for x in &k[1..] {
                let r = q.apply_rule(&all[i], 100, remove(x), &k[0]);
                if r.is_err() && q.evaluated(&all[i]).unwrap().explicit_access {
                    return Some(format!("{i} cannot remove: {r:?}"));
                }
            }
        }
        None
    };
    let bad = each(150, run);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Two owners, whose Spaces try right and wrong parents, moves and devices.
/// Creations and events come in any order. Peers agree, a tree has one
/// owner, and an owner stays an admin.
#[test]
fn two_owners_any_order() {
    let (mut moved, mut voids) = (0, 0);
    for seed in 0..seeds(100) {
        let mut next = rng(seed + 31337);
        let k: Vec<KeySigner> = (1..6).map(signer).collect();
        let sp = KideSpaces::new();
        let g = group(&sp, &[&k[0], &k[1], &k[2]], 1);
        let x = group(&sp, &[&k[0], &k[1], &k[3]], 2);
        let t = group(&sp, &[&k[1], &k[0], &k[2]], 3); // k1's
        let mut all = vec![g, x, t];
        let mut owner = vec![0, 0, 1];
        // parents chosen freely, right or wrong, unknown to the maker
        for i in 0..5u8 {
            let own = [0, 0, 1][next(3)];
            let of = if own == 0 { [g, x][next(2)] } else { t };
            let p = all[next(all.len())];
            let (id, by) = match next(3) {
                0 => (IdentityId::Key(k[own].public_key()), own),
                _ => (IdentityId::Group(of.0), own),
            };
            let (_, b, s) = CreateEvent::sign_space(
                id,
                Some(p),
                Heads::from([(of, vec![])]),
                [i; 16],
                1,
                &k[by],
            )
            .unwrap();
            if sp.ingest_create(&b).is_ok() {
                all.push(s);
                owner.push(own);
            }
        }
        let devs = [device(&sp, &k[0], 30), device(&sp, &k[1], 31)];
        for at in 0..70u64 {
            let i = next(all.len());
            let s = all[i];
            let who = &k[next(5)];
            let own = next(3) > 0;
            let op = match (own, next(12)) {
                (_, 0..=1) => add(who, Role::Admin),
                (_, 2) => remove(who),
                (_, 3) => recover(),
                (_, 4) => PRIVATE,
                (true, 5..=8) => to((next(6) > 0).then(|| all[next(all.len())])),
                (true, 9..=10) => INHERIT,
                (true, _) => RuleOp::MovedTo(all[next(all.len())]),
                _ => meta(at as u32),
            };
            let who = if own { owner[i] } else { next(5) };
            let by: &dyn Signer = match who < 2 && next(5) == 0 {
                true => &devs[who],
                _ => &k[who],
            };
            if next(3) == 0 {
                let _ = sp.apply_rule(&s, at, op, by);
                continue;
            }
            let p = parents_of(&sp, &s, &mut next);
            let cites: Heads = all
                .iter()
                .filter(|o| **o != s)
                .map(|o| (*o, parents_of(&sp, o, &mut next)))
                .collect();
            let mut seen: Heads = all
                .iter()
                .map(|o| (*o, parents_of(&sp, o, &mut next)))
                .collect();
            if next(3) > 0 {
                seen.clear();
            }
            let e = AccessEvent::sign_with(s, p, cites, seen, next(100) as u64, op, by).unwrap();
            let _ = sp.ingest_access_event(&e.1);
            if at == 50 && seed % 2 == 0 {
                sp.remove_device(devs[0].public_key(), 9, &k[0]).unwrap();
            }
        }
        let q = KideSpaces::new();
        if next(2) == 0 {
            copy_devices(&sp, &q);
        }
        let mut left: Vec<(bool, Vec<u8>)> = all
            .iter()
            .map(|s| (true, sp.export_create(s).unwrap()))
            .collect();
        left.extend(all.iter().flat_map(|s| {
            sp.export_access_events(s)
                .unwrap()
                .into_values()
                .map(|b| (false, b))
        }));
        for round in 0..200 {
            for i in (1..left.len()).rev() {
                left.swap(i, next(i + 1));
            }
            left.retain(|(c, b)| {
                if *c {
                    round < 3 && next(3) > 0 || q.ingest_create(b).is_err()
                } else {
                    q.ingest_access_event(b).is_err()
                }
            });
            if round == 4 {
                copy_devices(&sp, &q);
            }
            if left.is_empty() {
                break;
            }
        }
        assert!(left.is_empty(), "seed {seed}: {} refused", left.len());
        for (i, s) in all.iter().enumerate() {
            let e = sp.evaluated(s);
            assert_eq!(e, q.evaluated(s), "seed {seed} {i}");
            let e = e.unwrap();
            moved += e.moved_to.len();
            voids += e.void_events.len();
            if let Some(p) = e.parent {
                let j = all.iter().position(|x| *x == p).unwrap();
                assert_eq!(owner[i], owner[j], "seed {seed}");
            }
            if i < 3 {
                assert_eq!(lv(&sp, s, &k[owner[i]]), ADMIN);
            }
        }
    }
    if full() {
        assert!(moved > 0 && voids > 0);
    }
}
