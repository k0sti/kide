//! Who may end whose admin rights: only those who gave them, directly or
//! through others. Many tests are attacks that reviews found on earlier rules.

mod common;

use common::*;
use kide::hash::{Hash, h};
use kide_spaces::format::{AccessEvent, CreateEvent};
use kide_spaces::*;
use std::collections::BTreeSet;

#[test]
fn an_admin_removes_only_whom_they_added() {
    let sp = KideSpaces::new();
    let (g, [a, b, d, e]) = family(&sp);
    let role = |k: &KeySigner| RuleOp::RoleSet {
        key: k.public_key(),
        role: Role::Editor,
    };
    for (k, by) in [
        (&a, &b),
        (&a, &e),
        (&b, &d),
        (&b, &e),
        (&d, &b),
        (&d, &e),
        (&e, &d),
    ] {
        for op in [remove(k), add(k, Role::Viewer), role(k)] {
            assert!(sp.apply_rule(&g, 5, op, by).is_err());
        }
        // Nor from before the other came.
        let late = ev(g, &[], Heads::new(), remove(k), by);
        assert!(sp.ingest_access_event(&late.0).is_err());
    }
    sp.apply_rule(&g, 6, remove(&e), &b).unwrap();
    sp.apply_rule(&g, 7, add(&e, Role::Admin), &b).unwrap();
    sp.apply_rule(&g, 8, role(&e), &a).unwrap();
    sp.apply_rule(&g, 9, remove(&d), &a).unwrap();
    assert_eq!(
        [&a, &b, &d, &e].map(|k| lv(&sp, &g, k)),
        [ADMIN, ADMIN, NONE, Ok(Level::Edit)]
    );
}

/// The creator counts as having added the other founding admins.
#[test]
fn the_creator_is_above_the_other_founding_admins() {
    let [a, b, d, x] = [1, 2, 3, 4].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b, &d], 1);
    sp.apply_rule(&g, 2, add(&x, Role::Admin), &b).unwrap();
    for (k, by) in [(&a, &b), (&b, &d), (&d, &b), (&b, &x), (&x, &d)] {
        assert!(sp.apply_rule(&g, 3, remove(k), by).is_err());
    }
    sp.apply_rule(&g, 4, remove(&b), &a).unwrap();
    assert_eq!((lv(&sp, &g, &b), lv(&sp, &g, &x)), (NONE, ADMIN));
}

/// Whoever two admins added goes only by someone above both.
#[test]
fn whom_two_admins_added_only_someone_above_both_removes() {
    let sp = KideSpaces::new();
    let (g, [a, b, d, e]) = family(&sp);
    sp.apply_rule(&g, 5, add(&e, Role::Admin), &d).unwrap();
    for by in [&b, &d] {
        assert!(sp.apply_rule(&g, 6, remove(&e), by).is_err());
    }
    // Whom e adds, e removes, but neither b nor d alone; and what e knew
    // of what they did stands.
    let (f, x) = (signer(5), signer(6));
    let f_in = sp.apply_rule(&g, 7, add(&f, Role::Admin), &e).unwrap();
    for by in [&b, &d] {
        assert!(sp.apply_rule(&g, 8, remove(&f), by).is_err());
    }
    let did = put(&sp, g, &[f_in], Heads::new(), add(&x, Role::Editor), &f);
    let r = put(&sp, g, &[f_in], Heads::new(), remove(&f), &e);
    assert_eq!((lv(&sp, &g, &f), lv(&sp, &g, &x)), (NONE, NONE));
    put(&sp, g, &[r, did], Heads::new(), meta(2), &e);
    assert_eq!((lv(&sp, &g, &f), lv(&sp, &g, &x)), (NONE, Ok(Level::Edit)));
    sp.apply_rule(&g, 9, remove(&e), &a).unwrap();
    assert_eq!(lv(&sp, &g, &e), NONE);
}

/// e's grant of v falls with e, but not the one the owner gave on top.
#[test]
fn a_better_grant_stands_when_the_first_falls() {
    let sp = KideSpaces::new();
    let (g, [a, b, _, e]) = family(&sp);
    let v = signer(5);
    let e_in = heads(&sp, &g);
    let bad = ev(g, &e_in, Heads::new(), add(&v, Role::Admin), &e);
    sp.ingest_access_event(&bad.0).unwrap();
    let good = ev(g, &[bad.1], Heads::new(), add(&v, Role::Admin), &a);
    put(&sp, g, &e_in, Heads::new(), remove(&e), &b);
    assert_eq!(lv(&sp, &g, &v), NONE);
    sp.ingest_access_event(&good.0).unwrap();
    assert_eq!((lv(&sp, &g, &v), lv(&sp, &g, &e)), (ADMIN, NONE));
    assert!(sp.apply_rule(&g, 9, remove(&v), &b).is_err());
}

/// The rule holds across Spaces: rights on a private Space's list are below
/// the rights in the parent that they came from.
#[test]
fn rights_on_a_private_list_are_below_those_in_the_parent() {
    let sp = KideSpaces::new();
    let (g, [a, b, d, _]) = family(&sp);
    let c = child(&sp, g, &a);
    sp.apply_rule(&c, 5, PRIVATE, &b).unwrap();
    sp.apply_rule(&g, 6, remove(&b), &a).unwrap();
    assert_eq!(lv(&sp, &c, &b), ADMIN);
    sp.apply_rule(&c, 7, recover(), &d).unwrap();
    assert!(sp.apply_rule(&c, 8, remove(&b), &d).is_err());
    assert!(sp.apply_rule(&c, 8, remove(&d), &b).is_err());
    sp.apply_rule(&c, 9, recover(), &a).unwrap();
    sp.apply_rule(&c, 10, remove(&b), &a).unwrap();
    assert_eq!((lv(&sp, &c, &b), lv(&sp, &c, &d)), (NONE, ADMIN));
}

/// b may end d's rights only by a right in the parent. An event from when b
/// had it, which no one above them knew, does nothing.
#[test]
fn a_right_lost_in_the_parent_ends_nothing() {
    for late in [false, true] {
        let [a, b, d] = [1, 2, 3].map(signer);
        let sp = KideSpaces::new();
        let g = group(&sp, &[&a], 1);
        sp.apply_rule(&g, 2, add(&b, Role::Admin), &a).unwrap();
        let c = child(&sp, g, &a);
        sp.apply_rule(&c, 3, PRIVATE, &b).unwrap();
        sp.apply_rule(&c, 4, add(&d, Role::Admin), &b).unwrap();
        sp.apply_rule(&c, 5, remove(&b), &b).unwrap();
        sp.apply_rule(&c, 6, add(&b, Role::Admin), &d).unwrap();
        let out = ev(c, &heads(&sp, &c), cx(&sp, &[g]), remove(&d), &b);
        if late {
            sp.apply_rule(&g, 7, remove(&b), &a).unwrap();
        }
        sp.ingest_access_event(&out.0).unwrap();
        assert_eq!(lv(&sp, &c, &d), if late { ADMIN } else { NONE });
    }
}

/// b, removed, backdates a change. Someone b's grant is not below cannot
/// bring it into effect by building on it, but the owner can.
#[test]
fn only_someone_above_vouches_for_a_late_event() {
    for (by, counts) in [(3, false), (4, false), (1, true)] {
        let sp = KideSpaces::new();
        let (g, [a, b, ..]) = family(&sp);
        let was = heads(&sp, &g);
        let x = signer(9);
        let late = ev(g, &was, Heads::new(), add(&x, Role::Editor), &b);
        put(&sp, g, &was, Heads::new(), remove(&b), &a);
        sp.ingest_access_event(&late.0).unwrap();
        assert_eq!(lv(&sp, &g, &x), NONE);
        put(&sp, g, &[late.1], Heads::new(), meta(1), &signer(by));
        assert_eq!(lv(&sp, &g, &x) == Ok(Level::Edit), counts, "by {by}");
    }
}

/// a merges b's late event and so vouches for it; whom it added acts next.
#[test]
fn whom_a_merge_brings_back_acts_on_top_of_it() {
    let sp = KideSpaces::new();
    let (g, [a, b, ..]) = family(&sp);
    let was = heads(&sp, &g);
    let x = signer(9);
    let late = put(&sp, g, &was, Heads::new(), add(&x, Role::Admin), &b);
    let out = put(&sp, g, &was, Heads::new(), remove(&b), &a);
    let both = put(&sp, g, &[late, out], Heads::new(), meta(1), &a);
    let next = put(&sp, g, &[both], Heads::new(), meta(2), &x);
    let e = sp.evaluated(&g).unwrap();
    assert_eq!((lv(&sp, &g, &x), lv(&sp, &g, &b)), (ADMIN, NONE));
    assert_eq!(e.heads, BTreeSet::from([next]));
}

/// d, on c's list, builds on a void event without citing the void one of the
/// group that it relied on. Who acts by the group cites that one too.
#[test]
fn work_goes_on_above_a_void_event_that_cites_a_void_one() {
    let sp = KideSpaces::new();
    let (g, [a, b, d, e]) = family(&sp);
    let was = heads(&sp, &g);
    let c = child(&sp, g, &a);
    let x = put(&sp, g, &was, Heads::new(), meta(1), &e);
    let on = |h: &[Hash]| Heads::from([(g, h.to_vec())]);
    let bad = put(&sp, c, &[], on(&[x]), meta(2), &e);
    let list = put(&sp, c, &[], on(&was), PRIVATE, &a);
    let list = put(&sp, c, &[list], on(&was), add(&d, Role::Admin), &a);
    put(&sp, c, &[bad, list], on(&was), meta(3), &d);
    put(&sp, g, &was, Heads::new(), remove(&e), &b);
    assert_eq!(sp.evaluated(&c).unwrap().void_events, BTreeSet::from([bad]));
    sp.apply_rule(&c, 9, recover(), &a).unwrap();
}

/// A removal lists what it lets stand, in its own Space and in others. That
/// counts only from someone above.
#[test]
fn only_someone_above_lists_what_stands() {
    for (by, counts) in [(3, false), (1, true)] {
        let sp = KideSpaces::new();
        let (g, [a, b, ..]) = family(&sp);
        let was = heads(&sp, &g);
        let c = child(&sp, g, &a);
        let x = signer(9);
        let late = put(&sp, g, &was, Heads::new(), add(&x, Role::Editor), &b);
        let on = Heads::from([(g, was.clone())]);
        let there = put(&sp, c, &[], on, meta(1), &b);
        put(&sp, g, &was, Heads::new(), remove(&b), &a);
        let list = |s, h| {
            let seen = Heads::from([(s, vec![h])]);
            let none = Heads::new();
            let e = AccessEvent::sign_with(g, was.clone(), none, seen, 9, meta(2), &signer(by));
            let e = e.unwrap();
            sp.ingest_access_event(&e.1).unwrap();
            put(&sp, g, &[e.2], Heads::new(), meta(3), &signer(by));
        };
        let void = |s, h| sp.evaluated(&s).unwrap().void_events.contains(&h);
        assert!(void(g, late) && void(c, there));
        list(g, late);
        list(c, there);
        assert_eq!((!void(g, late), !void(c, there)), (counts, counts));
    }
}

/// a, on c's list, vouches there by their right in the group: b's place on
/// that list is below it, but not below a's own.
#[test]
fn a_right_in_the_parent_vouches_on_a_private_list() {
    let sp = KideSpaces::new();
    let (g, [a, b, ..]) = family(&sp);
    let (c, v) = (child(&sp, g, &a), signer(9));
    sp.apply_rule(&c, 5, PRIVATE, &a).unwrap();
    sp.apply_rule(&c, 6, recover(), &b).unwrap();
    let (was, on) = (heads(&sp, &c), cx(&sp, &[g]));
    let late = put(&sp, c, &was, on.clone(), add(&v, Role::Editor), &b);
    put(&sp, c, &was, on.clone(), remove(&b), &a);
    assert_eq!(lv(&sp, &c, &v), NONE);
    put(&sp, c, &[late], on, meta(1), &a);
    assert_eq!((lv(&sp, &c, &v), lv(&sp, &c, &b)), (Ok(Level::Edit), NONE));
}

/// b's device is removed by a peer that does not know what it did; b built
/// on that without it.
#[test]
fn building_on_ones_removed_device_vouches_for_it() {
    for builds in [false, true] {
        let sp = KideSpaces::new();
        let (g, [_, b, ..]) = family(&sp);
        let dev = device(&sp, &b, 20);
        let was = heads(&sp, &g);
        let q = copied(&sp, &[g]);
        let x = put(&sp, g, &was, Heads::new(), meta(1), &dev);
        if builds {
            put(&sp, g, &[x], Heads::new(), meta(2), &b);
        }
        q.remove_device(dev.public_key(), 9, &b).unwrap();
        for e in q.export_devices(&b.public_key()).into_values() {
            sp.ingest_device(&e).unwrap();
        }
        let now = sp.evaluated(&g).unwrap();
        assert_eq!(now.void_events.contains(&x), !builds);
    }
}

/// a moves c out of b's reach while b adds v, and learns of that later.
#[test]
fn a_mover_lets_stand_what_they_come_to_know() {
    let sp = KideSpaces::new();
    let (g, [a, b, ..]) = family(&sp);
    let v = signer(9);
    let (c, to_x) = (child(&sp, g, &a), group(&sp, &[&a], 8));
    let on = cx(&sp, &[g, to_x]);
    let did = put(&sp, c, &[], on.clone(), add(&v, Role::Editor), &b);
    let moved = put(&sp, c, &[], on.clone(), to(Some(to_x)), &a);
    let void = || sp.evaluated(&c).unwrap().void_events.contains(&did);
    assert!(void());
    put(&sp, c, &[did, moved], on, meta(1), &a);
    assert!(!void());
}

/// e, removed, had made c private and put d on its list. Without that, d
/// still acts by the group.
#[test]
fn what_an_admin_did_below_a_void_list_stands() {
    let sp = KideSpaces::new();
    let (g, [a, _, d, e]) = family(&sp);
    let was = heads(&sp, &g);
    let c = child(&sp, g, &a);
    let (v, w) = (signer(9), signer(8));
    let on = cx(&sp, &[g]);
    let list = put(&sp, c, &[], on.clone(), PRIVATE, &e);
    let d_in = put(&sp, c, &[list], on.clone(), add(&d, Role::Admin), &e);
    let v_in = put(&sp, c, &[d_in], on.clone(), add(&v, Role::Editor), &d);
    put(&sp, c, &[v_in], on, add(&w, Role::Admin), &d);
    put(&sp, g, &was, Heads::new(), remove(&e), &a);
    let now = sp.evaluated(&c).unwrap();
    assert_eq!(now.void_events, BTreeSet::from([list, d_in]));
    assert!(now.members.contains_key(&v.public_key()));
    assert_eq!(lv(&sp, &c, &w), ADMIN);
}

/// The owner of a group cannot be removed, by anyone and at any time, nor
/// leave. They move what is theirs even where a list leaves them out.
#[test]
fn the_owner_of_a_group_stays() {
    let sp = KideSpaces::new();
    let (g, [a, b, ..]) = family(&sp);
    let c = child(&sp, g, &a);
    for by in [&a, &b] {
        for op in [remove(&a), add(&a, Role::Viewer)] {
            assert!(sp.apply_rule(&g, 5, op.clone(), by).is_err());
            let late = ev(g, &[], Heads::new(), op, by);
            assert!(sp.ingest_access_event(&late.0).is_err());
        }
    }
    sp.apply_rule(&c, 5, PRIVATE, &b).unwrap();
    assert_eq!((lv(&sp, &g, &a), lv(&sp, &c, &a)), (ADMIN, NONE));
    sp.apply_rule(&c, 6, INHERIT, &a).unwrap();
    assert_eq!(lv(&sp, &c, &a), ADMIN);
}

/// v is on the list of a private Space, and may not read the group above it:
/// they rely on what the invitation vouched for, and follow later changes.
#[test]
fn an_invited_peer_follows_changes_without_the_parent() {
    let [a, b, d, v] = [1, 2, 3, 4].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let c = child(&sp, g, &a);
    sp.apply_rule(&c, 2, PRIVATE, &a).unwrap();
    sp.apply_rule(&c, 3, recover(), &b).unwrap();
    sp.apply_rule(&c, 4, add(&v, Role::Editor), &a).unwrap();
    let q = KideSpaces::new();
    let log: Vec<_> = sp.export_access_events(&c).unwrap().into_values().collect();
    load(&q, &sp, c, &log);
    q.trust_access(&c, &heads(&sp, &c), &[]).unwrap();
    let pass = || {
        let mut left: Vec<_> = sp.export_access_events(&c).unwrap().into_values().collect();
        for _ in 0..9 {
            left.retain(|e| q.ingest_access_event(e).is_err());
        }
        assert!(left.is_empty());
        (lv(&q, &c, &v), lv(&q, &c, &d))
    };
    assert_eq!(pass(), (Ok(Level::Edit), NONE));
    sp.apply_rule(&c, 5, add(&d, Role::Admin), &a).unwrap();
    assert_eq!(pass(), (Ok(Level::Edit), ADMIN));
    sp.apply_rule(&c, 6, remove(&d), &a).unwrap();
    assert_eq!(pass(), (Ok(Level::Edit), NONE));
    // a is above b only by the parent: that waits for it.
    let e = sp.apply_rule(&c, 7, remove(&b), &a).unwrap();
    let r = q.ingest_access_event(&sp.export_access_events(&c).unwrap()[&e]);
    assert!(matches!(r, Err(Error::Unavailable(_))), "{r:?}");
}

/// Only the owner moves a Space or drops its list, also if the move changes
/// nothing: who else did would take rights from others.
#[test]
fn only_the_owner_moves_or_opens() {
    let sp = KideSpaces::new();
    let (g, [a, b, _, e]) = family(&sp);
    let c = child(&sp, g, &a);
    let both = group(&sp, &[&a, &b, &e], 8);
    sp.apply_rule(&c, 5, PRIVATE, &b).unwrap();
    for by in [&b, &e] {
        for p in [None, Some(g), Some(both)] {
            assert!(sp.apply_rule(&g, 6, to(p), by).is_err());
            assert!(sp.apply_rule(&c, 6, to(p), by).is_err());
        }
        assert!(sp.apply_rule(&c, 6, INHERIT, by).is_err());
    }
    sp.apply_rule(&c, 7, INHERIT, &a).unwrap();
    sp.apply_rule(&c, 8, to(Some(both)), &a).unwrap();
    assert_eq!(sp.evaluated(&c).unwrap().parent, Some(both));
}

/// A tree of Spaces has one owner: nothing goes under what is someone
/// else's, however many rights one has there.
#[test]
fn a_tree_belongs_to_one_person() {
    let [a, b] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let [g, theirs] = [[&a, &b], [&b, &a]].map(|k| group(&sp, &k, 1));
    let c = child(&sp, g, &b); // for the group, so that it is a's
    let mine = own(&sp, &b, 7);
    let denied = |r: Result<()>| matches!(r, Err(Error::Denied(_)));
    for (s, p, by) in [(c, theirs, &a), (g, theirs, &a), (mine, g, &b)] {
        assert!(denied(sp.apply_rule(&s, 5, to(Some(p)), by).map(|_| ())));
        let forged = ev(s, &[], cx(&sp, &[g, theirs]), to(Some(p)), by);
        assert!(denied(sp.ingest_access_event(&forged.0).map(|_| ())));
    }
    let r = sp.create_group(vec![], Some(g), [7; 16], 1, &b);
    assert!(denied(r.map(|_| ())));
    let spec = |owner| CreateSpace {
        owner,
        parent: Some(g),
        nonce: [8; 16],
        created_at: 1,
    };
    for owner in [IdentityId::Key(b.public_key()), IdentityId::Group(theirs.0)] {
        assert!(denied(sp.create_space(spec(owner), &b).map(|_| ())));
    }
    assert_eq!(sp.evaluated(&c).unwrap().parent, Some(g));
}

/// Only the owner says where a group goes on. It stays as it is; whose copy
/// it is does not matter, and the old owner has no rights there.
#[test]
fn only_the_owner_signs_a_move() {
    let sp = KideSpaces::new();
    let (g, [a, b, _, e]) = family(&sp);
    let copy = group(&sp, &[&b], 9);
    let moved = |s: SpaceId| sp.space(&g).unwrap().moved_to == BTreeSet::from([s]);
    for by in [&b, &e] {
        assert!(sp.apply_rule(&g, 5, RuleOp::MovedTo(copy), by).is_err());
        let late = ev(g, &[], Heads::new(), RuleOp::MovedTo(copy), by);
        assert!(sp.ingest_access_event(&late.0).is_err());
    }
    assert!(sp.apply_rule(&g, 5, RuleOp::MovedTo(g), &a).is_err());
    assert!(sp.space(&g).unwrap().moved_to.is_empty());
    let was = heads(&sp, &g);
    sp.apply_rule(&g, 5, RuleOp::MovedTo(copy), &a).unwrap();
    assert!(moved(copy));
    assert_eq!((lv(&sp, &g, &b), lv(&sp, &copy, &a)), (ADMIN, NONE));
    // A later one replaces it. One signed apart from that shows as well,
    // so that no one follows either unasked.
    let other = group(&sp, &[&e], 8);
    sp.apply_rule(&g, 6, RuleOp::MovedTo(other), &a).unwrap();
    assert!(moved(other));
    put(&sp, g, &was, Heads::new(), RuleOp::MovedTo(copy), &a);
    let both = sp.space(&g).unwrap().moved_to;
    assert_eq!(both, BTreeSet::from([copy, other]));
}

/// k keeps their Space wherever it is, and takes it out again.
#[test]
fn only_its_owner_moves_a_personal_space() {
    let sp = KideSpaces::new();
    let [k, a, b] = [9, 1, 2].map(signer);
    let g = group(&sp, &[&k, &a, &b], 1);
    let c = own(&sp, &k, 7);
    let shared = sp.apply_rule(&c, 4, to(Some(g)), &k).unwrap();
    let old = cx(&sp, &[g]);
    sp.apply_rule(&c, 5, PRIVATE, &b).unwrap();
    for by in [&a, &b] {
        assert!(sp.apply_rule(&c, 6, to(None), by).is_err());
        assert!(sp.apply_rule(&c, 6, INHERIT, by).is_err());
        assert!(sp.apply_rule(&c, 6, remove(&k), by).is_err());
    }
    sp.apply_rule(&c, 7, INHERIT, &k).unwrap();
    sp.apply_rule(&c, 8, to(None), &k).unwrap();
    for by in [&a, &b] {
        let late = ev(c, &[shared], old.clone(), add(by, Role::Admin), by);
        sp.ingest_access_event(&late.0).unwrap();
        assert_eq!(lv(&sp, &c, by), NONE);
    }
}

/// e makes a Space private: the owner recovers it.
#[test]
fn the_owner_recovers_what_another_closed() {
    let sp = KideSpaces::new();
    let (g, [a, _, _, e]) = family(&sp);
    let c = child(&sp, g, &a);
    sp.apply_rule(&c, 5, PRIVATE, &e).unwrap();
    assert_eq!(lv(&sp, &c, &a), NONE);
    sp.apply_rule(&c, 6, recover(), &a).unwrap();
    sp.apply_rule(&c, 7, remove(&e), &a).unwrap();
    assert_eq!((lv(&sp, &c, &a), lv(&sp, &c, &e)), (ADMIN, NONE));
}

/// Known and accepted: leaving undoes nothing, so what someone could do
/// before, they can still backdate, until someone above removes them.
#[test]
fn who_left_can_still_backdate_until_removed() {
    let sp = KideSpaces::new();
    let (g, [a, b, d, e]) = family(&sp);
    let was = heads(&sp, &g);
    sp.apply_rule(&g, 5, remove(&b), &b).unwrap();
    let late = ev(g, &was, Heads::new(), remove(&d), &b);
    assert!(sp.ingest_access_event(&late.0).is_err(), "not theirs");
    put(&sp, g, &was, Heads::new(), remove(&e), &b);
    assert_eq!((lv(&sp, &g, &e), lv(&sp, &g, &b)), (NONE, NONE));
    put(&sp, g, &was, Heads::new(), remove(&b), &a);
    assert_eq!((lv(&sp, &g, &e), lv(&sp, &g, &b)), (ADMIN, NONE));
}

/// Someone taken back by another is below them now, and no longer above
/// whom they added before.
#[test]
fn who_is_taken_back_starts_again() {
    let sp = KideSpaces::new();
    let (g, [a, b, d, e]) = family(&sp);
    sp.apply_rule(&g, 5, remove(&b), &a).unwrap();
    sp.apply_rule(&g, 6, add(&b, Role::Admin), &d).unwrap();
    assert!(sp.apply_rule(&g, 7, remove(&e), &b).is_err());
    sp.apply_rule(&g, 8, remove(&b), &d).unwrap();
    assert_eq!((lv(&sp, &g, &b), lv(&sp, &g, &e)), (NONE, ADMIN));
}

/// Admins who add one another without end cost everyone time.
#[test]
fn grants_go_only_so_deep() {
    let sp = KideSpaces::new();
    let a = signer(1);
    let g = group(&sp, &[&a], 1);
    let mut by = a;
    let deep = (0..100).take_while(|i| {
        let next = signer(100 + i);
        let ok = sp.apply_rule(&g, 2, add(&next, Role::Admin), &by).is_ok();
        by = next;
        ok
    });
    assert_eq!(deep.count(), 64);
}

/// What an event of the Space cites of the parent turned out void since.
#[test]
fn work_goes_on_after_a_void_event_was_cited() {
    let (a, b, d, v) = (signer(1), signer(2), signer(3), signer(4));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    sp.apply_rule(&g, 2, add(&d, Role::Admin), &a).unwrap();
    let e = sp.apply_rule(&g, 2, add(&b, Role::Admin), &a).unwrap();
    let c = child(&sp, g, &a);
    let x = ev(g, &[e], Heads::new(), meta(1), &b);
    sp.ingest_access_event(&x.0).unwrap();
    sp.apply_rule(&c, 3, add(&v, Role::Editor), &d).unwrap();
    let rm = ev(g, &[e], Heads::new(), remove(&b), &a);
    sp.ingest_access_event(&rm.0).unwrap();
    assert_eq!(sp.evaluated(&g).unwrap().void_events.len(), 1);
    sp.apply_rule(&c, 4, meta(1), &a).unwrap();
    sp.apply_rule(&c, 5, PRIVATE, &d).unwrap();
}

/// An admin on the list cites a state of the parent that never was.
#[test]
fn a_false_citation_does_not_stop_the_owner() {
    let (a, e) = (signer(1), signer(2));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    let c = child(&sp, g, &a);
    sp.apply_rule(&c, 3, PRIVATE, &a).unwrap();
    sp.apply_rule(&c, 4, add(&e, Role::Admin), &a).unwrap();
    let no = Heads::from([(g, vec![h(b"nothing")])]);
    let r = sp.ingest_access_event(&ev(c, &heads(&sp, &c), no, meta(1), &e).0);
    assert!(matches!(r, Err(Error::Unavailable(_))), "{r:?}");
    sp.apply_rule(&c, 5, remove(&e), &a).unwrap();
    assert_eq!((lv(&sp, &c, &a), lv(&sp, &c, &e)), (ADMIN, NONE));
}

/// b, removed since, backdates that they left before they removed d.
#[test]
fn leaving_later_brings_no_one_back() {
    let (a, b, d) = (signer(1), signer(2), signer(3));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    sp.apply_rule(&g, 2, add(&b, Role::Admin), &a).unwrap();
    let e = sp.apply_rule(&g, 3, add(&d, Role::Admin), &b).unwrap();
    sp.apply_rule(&g, 4, remove(&d), &b).unwrap();
    sp.apply_rule(&g, 5, remove(&b), &a).unwrap();
    let left = ev(g, &[e], Heads::new(), remove(&b), &b);
    sp.ingest_access_event(&left.0).unwrap();
    assert_eq!((lv(&sp, &g, &b), lv(&sp, &g, &d)), (NONE, NONE));
}

/// b adds w, then leaves for good. Later b, no longer an admin, backdates
/// that they had left before: w is out.
#[test]
fn leaving_undoes_no_grant() {
    let (a, b, m, w) = (signer(1), signer(2), signer(3), signer(4));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    sp.apply_rule(&g, 2, add(&m, Role::Admin), &a).unwrap();
    let b_in = sp.apply_rule(&g, 3, add(&b, Role::Admin), &a).unwrap();
    sp.apply_rule(&g, 4, add(&w, Role::Admin), &b).unwrap();
    sp.apply_rule(&g, 5, remove(&b), &b).unwrap();
    assert_eq!((lv(&sp, &g, &b), lv(&sp, &g, &w)), (NONE, ADMIN));
    let r = sp.ingest_access_event(&ev(g, &[b_in], Heads::new(), remove(&b), &b).0);
    assert_eq!(lv(&sp, &g, &w), ADMIN, "{r:?}");
}

/// The same brings back whom they removed.
#[test]
fn leaving_undoes_no_removal() {
    let (a, b, m) = (signer(1), signer(2), signer(3));
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    sp.apply_rule(&g, 2, add(&b, Role::Admin), &a).unwrap();
    let m_in = sp.apply_rule(&g, 3, add(&m, Role::Admin), &b).unwrap();
    sp.apply_rule(&g, 4, remove(&m), &b).unwrap();
    sp.apply_rule(&g, 5, remove(&b), &b).unwrap();
    let r = sp.ingest_access_event(&ev(g, &[m_in], Heads::new(), remove(&b), &b).0);
    assert_eq!(lv(&sp, &g, &m), NONE, "{r:?}");
}

/// e first adds v themselves on the old branch, then removes that v, whom
/// they are above there. What v did by the owner's grant stands.
#[test]
fn a_backdated_grant_and_removal_end_no_other() {
    if !full() {
        return;
    }
    let (a, d, e, v, m, w) = (
        signer(1),
        signer(2),
        signer(3),
        signer(4),
        signer(5),
        signer(6),
    );
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    sp.apply_rule(&g, 2, add(&d, Role::Admin), &a).unwrap();
    let e_in = sp.apply_rule(&g, 3, add(&e, Role::Admin), &d).unwrap();
    sp.apply_rule(&g, 4, add(&v, Role::Admin), &a).unwrap();
    sp.apply_rule(&g, 5, add(&m, Role::Admin), &v).unwrap();
    sp.apply_rule(&g, 6, remove(&m), &v).unwrap();
    sp.apply_rule(&g, 7, add(&w, Role::Admin), &v).unwrap();
    let f = put(&sp, g, &[e_in], Heads::new(), add(&v, Role::Admin), &e);
    assert_eq!(lv(&sp, &g, &v), ADMIN);
    put(&sp, g, &[f], Heads::new(), remove(&v), &e);
    assert_eq!((lv(&sp, &g, &v), lv(&sp, &g, &w)), (ADMIN, ADMIN));
}

// ---- random histories

/// As `adversarial_orders_converge`, with more founding admins.
/// Backdated events with any parents, cited state and `seen`, on peers that
/// get them in different orders.
#[test]
fn random_orders_with_several_first_admins() {
    let (mut voids, mut bad) = (0, vec![]);
    for seed in 0..seeds(150) {
        let mut x = seed * 7919 + 13;
        let mut next = move |n: usize| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 16) as usize % n
        };
        let keys: Vec<KeySigner> = (1..5).map(signer).collect();
        let m = KideSpaces::new();
        let g1 = group(&m, &[&keys[0], &keys[1], &keys[2]], 1);
        let g2 = group(&m, &[&keys[0], &keys[2], &keys[3]], 5);
        let c = child(&m, g1, &keys[0]);
        let d = own(&m, &keys[0], 8);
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
            let (k, r) = (
                &keys[next(4)],
                [Role::Editor, Role::Admin, Role::Admin][next(3)],
            );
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
    assert!(!full() || voids > 10, "{voids}");
    assert!(
        bad.is_empty(),
        "{} {:?}",
        bad.len(),
        &bad[..bad.len().min(12)]
    );
}

/// Admins only add and remove one another, from any old heads; peers get
/// the same events in other orders.
#[test]
fn member_changes_in_any_order_converge() {
    let seeds = seeds(150);
    let mut bad = vec![];
    for seed in 0..seeds {
        let mut x = seed * 7919 + 13;
        let mut next = move |n: usize| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 16) as usize % n
        };
        let keys: Vec<KeySigner> = (1..8).map(signer).collect();
        let m = KideSpaces::new();
        let g = group(&m, &[&keys[0], &keys[1], &keys[2]], 1);
        let c = child(&m, g, &keys[0]);
        let mut made: Vec<(SpaceId, Hash)> = vec![];
        for _ in 0..50 {
            let s = [g, g, c][next(3)];
            let of = |s| {
                made.iter()
                    .filter(|e| e.0 == s)
                    .map(|e| e.1)
                    .collect::<Vec<_>>()
            };
            let mut pick = |v: Vec<Hash>| match next(4) {
                0 => vec![],
                1 => m
                    .evaluated(&s)
                    .map(|e| e.heads.iter().filter(|h| v.contains(h)).copied().collect())
                    .unwrap_or_default(),
                n => {
                    let some = (1..n).filter(|_| !v.is_empty()).map(|_| v[next(v.len())]);
                    some.collect::<BTreeSet<_>>().into_iter().collect()
                }
            };
            let parents = pick(of(s));
            let cx = match s == c {
                true => Heads::from([(g, pick(of(g)))]),
                false => Heads::new(),
            };
            let k = &keys[next(7)];
            let op = match next(8) {
                0..=2 => add(k, Role::Admin),
                3..=5 => remove(k),
                6 if s == c => PRIVATE,
                7 if s == c => recover(),
                _ => meta(1),
            };
            let e = ev(s, &parents, cx, op, &keys[next(7)]);
            if m.ingest_access_event(&e.0).is_ok() {
                made.push((s, e.1));
            }
        }
        let q = KideSpaces::new();
        for s in [g, c] {
            q.ingest_create(&m.export_create(&s).unwrap()).unwrap();
        }
        let mut left: Vec<Vec<u8>> = [g, c]
            .iter()
            .flat_map(|s| m.export_access_events(s).unwrap().into_values())
            .collect();
        for _ in 0..60 {
            for i in (1..left.len()).rev() {
                left.swap(i, next(i + 1));
            }
            left.retain(|e| q.ingest_access_event(e).is_err());
        }
        for s in [g, c] {
            let (p, r) = (m.evaluated(&s).unwrap(), q.evaluated(&s).unwrap());
            if p != r {
                bad.push((seed, p.rejected_events.len(), p.members == r.members));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "{} of {seeds}: {:?}",
        bad.len(),
        &bad[..bad.len().min(12)]
    );
}

/// Whatever the others sign, with any parents and cited state, the owner
/// and, of `silent` admins, those they added stay admins of the group, and have or recover every Space
/// of the group.
fn never_pushed_out(silent: usize) {
    let mut let_in = 0;
    for seed in 0..seeds(150) {
        let mut x = seed * 7919 + 17;
        let mut next = move |n: usize| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 16) as usize % n
        };
        let keys: Vec<KeySigner> = (1..6).map(signer).collect();
        let (quiet, rest) = keys.split_at(silent);
        let a = &quiet[0];
        let sp = KideSpaces::new();
        let g = group(&sp, &[a], 1);
        for (i, k) in keys[1..4].iter().enumerate() {
            sp.apply_rule(&g, 2 + i as u64, add(k, Role::Admin), a)
                .unwrap();
        }
        let own_group = group(&sp, &[&rest[0], a, &keys[3 - silent]], 9);
        let theirs = group(&sp, &[&keys[4]], 8);
        let c = child(&sp, g, a);
        let d = own(&sp, &keys[2], 7);
        let all = [g, c, own_group, theirs, d];
        let mut made: Vec<(SpaceId, Hash)> = vec![];
        for n in 1..=80 {
            let s = all[[0, 0, 1, 1, 1, 2, 3, 4][next(8)]];
            let of = |s| -> Vec<Hash> { made.iter().filter(|e| e.0 == s).map(|e| e.1).collect() };
            let mut pick = |s: SpaceId| {
                let v = of(s);
                match next(4) {
                    0 if !v.is_empty() => vec![v[next(v.len())]],
                    1 => vec![],
                    _ => heads(&sp, &s),
                }
            };
            let parents = pick(s);
            let cx: Heads = all
                .iter()
                .filter(|o| **o != s)
                .map(|o| (*o, pick(*o)))
                .collect();
            let k = &keys[next(5)];
            let op = match next(12) {
                0..=2 => remove(&quiet[n % silent]),
                3 => remove(k),
                4 | 5 => add(k, [Role::Viewer, Role::Admin][next(2)]),
                6 => PRIVATE,
                7 => INHERIT,
                8..=10 => to([
                    None,
                    Some(g),
                    Some(own_group),
                    Some(theirs),
                    Some(d),
                    Some(c),
                ][next(6)]),
                _ => recover(),
            };
            let e = ev(s, &parents, cx, op, &rest[next(rest.len())]);
            if sp.ingest_access_event(&e.0).is_ok() {
                made.push((s, e.1));
                let_in += 1;
            }
            for a in quiet {
                assert_eq!(lv(&sp, &g, a), ADMIN, "seed {seed}");
                if n % 10 != 0 || lv(&sp, &c, a) == ADMIN {
                    continue;
                }
                let r = recovered(&copied(&sp, &all), c, a);
                assert_eq!(r, Ok(()), "seed {seed}");
            }
        }
    }
    assert!(!full() || let_in > 50, "{let_in}");
}

#[test]
fn the_owner_is_never_pushed_out() {
    never_pushed_out(1);
}

#[test]
fn an_admin_the_owner_added_is_never_pushed_out() {
    never_pushed_out(2);
}

/// Keys with no rights anywhere sign anything, backdated: nothing changes.
/// Left out are those who left by themselves, who may still do so. A recovery
/// may shut a child, which its parent's admins can undo, but lets no one in.
#[test]
fn who_was_removed_changes_nothing() {
    let bad = each(200, |seed| {
        let mut next = rng(seed);
        let keys: Vec<KeySigner> = (1..7).map(signer).collect();
        let sp = KideSpaces::new();
        let g = group(&sp, &[&keys[0], &keys[1]], 1);
        let h = group(&sp, &[&keys[0], &keys[1], &keys[2]], 2);
        let c = child(&sp, g, &keys[0]);
        let d = child(&sp, h, &keys[0]);
        let all = [g, h, c, d];
        for at in 0..45u64 {
            let s = all[next(4)];
            let by = &keys[next(6)];
            let k = &keys[next(6)];
            let op = match next(12) {
                0..=3 => add(k, Role::Admin),
                4..=6 if k.public_key() == by.public_key() => continue,
                4..=6 => remove(k),
                7 => meta(1),
                8 => PRIVATE,
                9 => INHERIT,
                10 => to([Some(g), Some(h), Some(c), None][next(4)]),
                _ => recover(),
            };
            let _ = sp.apply_rule(&s, 10 + at, op, by);
        }
        let out: Vec<&KeySigner> = keys
            .iter()
            .filter(|k| {
                all.iter().all(|s| {
                    lv(&sp, s, *k) == NONE
                        && !sp
                            .evaluated(s)
                            .unwrap()
                            .members
                            .contains_key(&k.public_key())
                })
            })
            .collect();
        if out.is_empty() {
            return None;
        }
        let mut was = all.map(|s| shape(&sp, &s));
        let mut log = vec![];
        for _ in 0..25 {
            let s = all[next(4)];
            let by = out[next(out.len())];
            let p = parents_of(&sp, &s, &mut next);
            let cites: Heads = all
                .iter()
                .filter(|o| **o != s)
                .map(|o| (*o, parents_of(&sp, o, &mut next)))
                .collect();
            let k = &keys[next(6)];
            if k.public_key() == by.public_key() && next(2) == 0 {
                continue;
            }
            let op = match next(7) {
                0 | 1 => remove(k),
                2 | 3 => add(k, Role::Admin),
                4 => INHERIT,
                5 => to([Some(g), Some(h), Some(c), None][next(4)]),
                _ => recover(),
            };
            if op == remove(by) {
                continue;
            }
            let seen: Heads = all
                .iter()
                .map(|o| (*o, parents_of(&sp, o, &mut next)))
                .collect();
            let r = AccessEvent::sign_with(s, p, cites, seen, 1 << 40, op.clone(), by).unwrap();
            if sp.ingest_access_event(&r.1).is_ok() {
                let n = |k: &KeySigner| keys.iter().position(|x| x.public_key() == k.public_key());
                log.push(format!(
                    "{} in {:?}: {op:?}",
                    n(by).unwrap(),
                    all.iter().position(|x| *x == s)
                ));
                let now = all.map(|s| shape(&sp, &s));
                let shut = |(old, new): (&Shape, &Shape)| {
                    old == new || !old.2 && new.2 && old.1 == new.1 && new.0.is_subset(&old.0)
                };
                let only_shut = op == recover() && was.iter().zip(&now).all(shut);
                if now != was && !only_shut {
                    return Some(format!("changed by {}", log.last().unwrap()));
                }
                was = now;
            }
        }
        replay(&sp, &all, &mut next)
    });
    assert!(bad.is_empty(), "{bad:#?}");
}

/// v, whom the owner a added, is silent. None of the others is above them,
/// though some left and were taken back.
#[test]
fn a_silent_admin_is_never_pushed_out() {
    let bad = each(200, |seed| {
        let mut next = rng(seed);
        let k: Vec<KeySigner> = (1..8).map(signer).collect();
        let (a, v, b, d, e, p) = (&k[0], &k[1], &k[2], &k[3], &k[4], &k[5]);
        let sp = KideSpaces::new();
        // b was there first, v comes later; b left and is taken back by e.
        let g = group(&sp, &[a, b], 1);
        for x in [v, d] {
            sp.apply_rule(&g, 2, add(x, Role::Admin), a).unwrap();
        }
        sp.apply_rule(&g, 3, add(e, Role::Admin), d).unwrap();
        let c = child(&sp, g, a);
        let how = next(3);
        let out = if how == 0 {
            remove(b)
        } else {
            add(b, Role::Viewer)
        };
        sp.apply_rule(&g, 4, out, if how == 2 { a } else { b })
            .unwrap();
        sp.apply_rule(&g, 5, add(b, Role::Admin), e).unwrap();
        let x = group(&sp, &[a, b, v, d], 9);
        let y = group(&sp, &[a, v, e], 8);
        let z = sp
            .create_group(vec![e.public_key()], Some(g), [7; 16], 1, a)
            .unwrap();
        let all = [g, c, x, y, z];
        if next(2) == 0 {
            sp.apply_rule(&c, 6, PRIVATE, a).unwrap();
            sp.apply_rule(&c, 7, add(v, Role::Admin), a).unwrap();
            sp.apply_rule(&c, 7, add([d, b, e][next(3)], Role::Admin), a)
                .unwrap();
        }
        let dev = device(&sp, e, 30);
        let base: Vec<Vec<Hash>> = all.iter().map(|s| heads(&sp, s)).collect();
        let mut made: Vec<(usize, Hash)> = vec![];
        let mut log = vec![];
        for n in 1..=60 {
            let i = [0, 0, 0, 1, 1, 1, 2, 3, 4][next(9)];
            let mut pick = |j: usize| -> Vec<Hash> {
                let v: Vec<Hash> = made.iter().filter(|m| m.0 == j).map(|m| m.1).collect();
                match next(4) {
                    0 | 1 => heads(&sp, &all[j]),
                    2 if !v.is_empty() => {
                        let two = [v[next(v.len())], v[next(v.len())]];
                        BTreeSet::from(two).into_iter().collect()
                    }
                    _ => base[j].clone(),
                }
            };
            let parents = pick(i);
            let cites: Heads = (0..5)
                .filter(|j| *j != i)
                .map(|j| (all[j], pick(j)))
                .collect();
            let q = [a, b, d, e, p][next(5)];
            let op = match next(14) {
                0..=2 => remove(v),
                3 => add(v, Role::Viewer),
                4 | 5 => remove(q),
                6 | 7 => add(q, Role::Admin),
                8 => add(v, Role::Admin),
                9 => PRIVATE,
                10 => INHERIT,
                11 | 12 => to([None, Some(g), Some(c), Some(x), Some(y), Some(z)][next(6)]),
                _ => recover(),
            };
            let who = next(5);
            let by: &dyn Signer = if who == 4 { &dev } else { [b, d, e, p][who] };
            let r = ev(all[i], &parents, cites, op.clone(), by);
            if sp.ingest_access_event(&r.0).is_ok() {
                made.push((i, r.1));
                log.push(format!("{i} by {who}: {op:?}"));
            }
            if lv(&sp, &g, v) != ADMIN {
                return Some(format!(
                    "v out of g after {}: {}",
                    log.len(),
                    log.last().unwrap()
                ));
            }
            if n % 15 == 0
                && let Err(e) = recovered(&copied(&sp, &all), c, v)
            {
                return Some(format!("v out of c: {e}"));
            }
        }
        replay(&sp, &all, &mut next)
    });
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Logs with one event after another.
#[test]
fn cost_of_a_long_log() {
    if !full() {
        return;
    }
    let (sp, a, y) = (KideSpaces::new(), signer(1), signer(3));
    let g = group(&sp, &[&a], 1);
    let c = child(&sp, g, &a);
    for (s, ops) in [
        (g, [meta(1), meta(2)]),
        (g, [add(&y, Role::Admin), remove(&y)]),
        (c, [PRIVATE, INHERIT]),
    ] {
        let cite = match s == c {
            true => Heads::from([(g, vec![])]),
            false => Heads::new(),
        };
        let (mut top, mut log) = (vec![], vec![]);
        for op in ops.iter().cycle().take(1000) {
            let e = ev(s, &top, cite.clone(), op.clone(), &a);
            top = vec![e.1];
            log.push(e.0);
        }
        let t = time_to_load(&sp, &[g], s, &log);
        assert!(t.as_secs() < 5, "{:?}: {t:?}", ops[0]);
    }
}

/// d merges void events of many removed admins, over and over.
#[test]
fn cost_of_merging_void_events() {
    if !full() {
        return;
    }
    let (sp, a, d) = (KideSpaces::new(), signer(1), signer(2));
    let adders: Vec<KeySigner> = (0..50).map(|i| signer(200 + i)).collect();
    let all: Vec<&KeySigner> = [&a, &d].into_iter().chain(&adders).collect();
    let g = group(&sp, &all, 1);
    let mut log = vec![];
    let mut put = |p: &[Hash], op, by: &KeySigner| {
        let mut p = p.to_vec();
        p.sort();
        let e = ev(g, &p, Heads::new(), op, by);
        log.push(e.0);
        e.1
    };
    let mut top = vec![];
    for i in 0..200 {
        let (b, x) = (&adders[i as usize / 4], signer(1000 + i));
        let x_in = put(&top, add(&x, Role::Admin), b);
        let out = put(&[x_in], remove(&x), b);
        let y = put(&[x_in], add(&signer(5000 + i), Role::Admin), &x);
        let z = put(&[x_in], meta(7), &x);
        top = vec![put(&[out, y, z], meta(i), &d)];
    }
    let t = time_to_load(&sp, &[], g, &log);
    assert!(t.as_secs() < 5, "{t:?}");
}

/// Neither under someone else's group, nor in its name.
#[test]
fn citing_nothing_known_hides_no_parent() {
    let [v, x, y] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let theirs = group(&sp, &[&v], 1);
    let g = group(&sp, &[&x], 2);
    for (by, owner) in [(&x, g), (&y, theirs)] {
        let (_, b, id) = CreateEvent::sign_space(
            IdentityId::Group(owner.0),
            Some(theirs),
            Heads::from([(owner, vec![h(b"nothing")])]),
            [9; 16],
            1,
            by,
        )
        .unwrap();
        sp.ingest_create(&b).ok();
        let e = sp.evaluated(&id);
        assert!(e.is_err(), "accepted under someone else's parent");
    }
}

/// m, an admin of g, may not put a Space of g under a's own Space.
#[test]
fn only_the_owner_puts_a_space_outside_its_group() {
    let [a, m] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &m], 1);
    let p = own(&sp, &a, 3);
    assert_eq!(lv(&sp, &p, &m), NONE);
    let r = sp.create_space(
        CreateSpace {
            owner: IdentityId::Group(g.0),
            parent: Some(p),
            nonce: [5; 16],
            created_at: 1,
        },
        &m,
    );
    assert!(r.is_err());
}

/// b was invited to c, below a private Space p of g that b cannot read. b has
/// or gets the group, c and what the invitation names in any order.
#[test]
fn an_invitation_works_in_any_order() {
    let [a, b] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a], 1);
    sp.apply_rule(&g, 2, add(&b, Role::Editor), &a).unwrap();
    let p = below(&sp, g, g, &a);
    sp.apply_rule(&p, 2, PRIVATE, &a).unwrap();
    let c = below(&sp, g, p, &a);
    sp.apply_rule(&c, 2, PRIVATE, &a).unwrap();
    sp.apply_rule(&c, 2, add(&b, Role::Editor), &a).unwrap();
    // Each comes whole, and those of c wait for the invitation.
    let send = |q: &KideSpaces, s: SpaceId| {
        let log = sp.export_access_events(&s).unwrap();
        load(q, &sp, s, &log.into_values().collect::<Vec<_>>());
    };
    let invite = |q: &KideSpaces| q.trust_access(&c, &heads(&sp, &c), &[]).unwrap();
    for order in [
        "ci", "gci", "cgi", "cig", "pci", "cpi", "cip", "gpci", "cigp", "pcig",
    ] {
        let q = KideSpaces::new();
        q.ingest_create(&sp.export_create(&c).unwrap()).unwrap();
        for step in order.chars() {
            match step {
                'g' => send(&q, g),
                'p' => send(&q, p),
                'c' => {}
                _ => invite(&q),
            }
        }
        send(&q, c);
        assert_eq!(lv(&q, &c, &b), Ok(Level::Edit), "{order}");
    }
}

/// What d's device signed is void while c's removal of d counts. d removes
/// the device then, and the owner undoes what c did.
#[test]
fn a_device_removal_lists_void_events_too() {
    let [a, c, d] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &c], 1);
    sp.apply_rule(&g, 2, add(&d, Role::Admin), &c).unwrap();
    let top = heads(&sp, &g);
    let dev = device(&sp, &d, 50);
    put(
        &sp,
        g,
        &top,
        Heads::new(),
        add(&signer(9), Role::Editor),
        &dev,
    );
    put(&sp, g, &top, Heads::new(), remove(&d), &c);
    assert_eq!(lv(&sp, &g, &signer(9)), NONE);
    sp.remove_device(dev.public_key(), 9, &d).unwrap();
    put(&sp, g, &top, Heads::new(), remove(&c), &a);
    assert_eq!(lv(&sp, &g, &d), ADMIN);
    assert_eq!(lv(&sp, &g, &signer(9)), Ok(Level::Edit));
}
