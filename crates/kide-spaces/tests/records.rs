//! What is kept when a log is full, and what is taken in once more is known.

mod common;

use common::*;
use kide::hash::{Hash, h};
use kide_spaces::*;
use std::collections::BTreeSet;

fn entry(p: &str) -> kide::format::manifest::PathEntry {
    kide::format::manifest::PathEntry {
        path: p.into(),
        version: h(p.as_bytes()),
        size: 1,
        mtime: 1,
    }
}

/// q had to drop b's void event x, on which a's event y in c relies: whether
/// q takes both once they come again. `junk`: b signed something in their own
/// Space, and an editor in c, that cites many events that do not exist.
/// `below`: y is by w, who has rights only in c.
fn wants(junk: bool, private: bool, below: bool) -> Result<()> {
    let [a, b, w] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let c = child(&sp, g, &a);
    let own = own(&sp, &b, 7);
    if private {
        sp.apply_rule(&c, 2, PRIVATE, &a).unwrap();
        let role = if below { Role::Admin } else { Role::Editor };
        sp.apply_rule(&c, 2, add(&w, role), &a).unwrap();
    }
    let x = (0..500)
        .map(|k| ev(g, &[], Heads::new(), meta(k), &b))
        .max_by_key(|e| e.1)
        .unwrap();
    sp.ingest_access_event(&x.0).unwrap();
    let by = if below { &w } else { &a };
    let y = put(&sp, c, &heads(&sp, &c), cx(&sp, &[g]), meta(1), by); // cites x
    let y = sp.export_access_events(&c).unwrap()[&y].clone();
    put(&sp, g, &[], Heads::new(), remove(&b), &a); // a's phone had not seen x
    // Another peer gets the group first, with more late events of b.
    let q = KideSpaces::new();
    for s in [g, c, own] {
        q.ingest_create(&sp.export_create(&s).unwrap()).unwrap();
    }
    let mut junk_of_w = None;
    if junk {
        let mut no: Vec<Hash> = (0..1024u32).map(|i| h(&i.to_le_bytes())).collect();
        no.sort();
        let on = Heads::from([(g, no)]);
        let s = SnapshotRecord::sign(c, vec![], vec![], on.clone(), vec![x.1], 9, &w);
        junk_of_w = Some(s.unwrap().1);
        let r = q.ingest_access_event(&ev(own, &[], on, meta(1), &b).0);
        assert!(r.is_err());
    }
    for e in sp.export_access_events(&g).unwrap().values() {
        q.ingest_access_event(e).unwrap();
    }
    let mut rest = sp.export_access_events(&c).unwrap();
    rest.retain(|_, e| *e != y);
    load(&q, &sp, c, &rest.into_values().collect::<Vec<_>>());
    if let Some(s) = junk_of_w {
        assert!(q.ingest_snapshot(&s).is_err());
    }
    for k in 0..560 {
        let e = ev(g, &[], Heads::new(), meta(10_000 + k), &b);
        if e.1 < x.1 {
            let _ = q.ingest_access_event(&e.0);
        }
    }
    assert!(
        !q.export_access_events(&g).unwrap().contains_key(&x.1),
        "x dropped"
    );
    let _ = q.ingest_access_event(&y);
    let _ = q.ingest_access_event(&x.0);
    q.ingest_access_event(&y).map(|_| ())
}

#[test]
fn what_an_honest_event_lacks_is_kept_once_it_comes() {
    if !full() {
        return;
    }
    wants(false, true, false).unwrap();
    wants(false, false, false).unwrap();
    wants(false, true, true).unwrap();
}

#[test]
fn junk_citations_do_not_stop_that() {
    if !full() {
        return;
    }
    wants(true, true, false).unwrap();
}

/// v's snapshot cites b's x, in force then. a removes b, not knowing x, and b floods.
#[test]
fn what_snapshots_cite_is_not_dropped() {
    if !full() {
        return;
    }
    let [a, b, v] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let ad = sp.apply_rule(&g, 2, add(&v, Role::Editor), &a).unwrap();
    let x = (0..500)
        .map(|k| ev(g, &[ad], Heads::new(), meta(k), &b))
        .max_by_key(|e| e.1)
        .unwrap();
    sp.ingest_access_event(&x.0).unwrap();
    sp.sign_snapshot(&g, &[entry("one")], 3, &v)
        .unwrap()
        .unwrap();
    put(&sp, g, &[ad], Heads::new(), remove(&b), &a);
    sp.sign_snapshot(&g, &[entry("one"), entry("two")], 4, &a)
        .unwrap()
        .unwrap();
    let fresh = |sp: &KideSpaces| {
        let q = copied(sp, &[g]);
        let all = sp.snapshots(&g).unwrap();
        let mut left: Vec<Vec<u8>> = all.values().map(|s| s.encode()).collect();
        for _ in 0..3 {
            left.retain(|s| q.ingest_snapshot(s).is_err());
        }
        q.approvals(&g).unwrap().changes.len()
    };
    assert_eq!(
        (sp.approvals(&g).unwrap().changes.len(), fresh(&sp)),
        (2, 2),
        "control"
    );
    for k in 0..560 {
        let e = ev(g, &[], Heads::new(), meta(10_000 + k), &b);
        if e.1 < x.1 {
            let _ = sp.ingest_access_event(&e.0);
        }
    }
    assert_eq!(
        (sp.approvals(&g).unwrap().changes.len(), fresh(&sp)),
        (2, 2)
    );
}

/// All honest. a's laptop builds on b's x; a's phone, not knowing x, removes b.
#[test]
fn snapshots_stay_when_a_void_event_stands_again() {
    let [a, b, v] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let ad = sp.apply_rule(&g, 2, add(&v, Role::Editor), &a).unwrap();
    let x = put(&sp, g, &[ad], Heads::new(), meta(1), &b);
    sp.sign_snapshot(&g, &[entry("one")], 3, &v)
        .unwrap()
        .unwrap();
    put(&sp, g, &[ad], Heads::new(), remove(&b), &a);
    sp.sign_snapshot(&g, &[entry("one"), entry("two")], 4, &v)
        .unwrap()
        .unwrap();
    let dir = std::env::temp_dir().join(format!("kide-records-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    sp.attach_folder(&g, &dir).unwrap();
    let restart = || {
        let q = KideSpaces::new();
        q.load_folder(&dir).unwrap();
        q.approvals(&g).unwrap().changes.len()
    };
    let was = restart();
    put(&sp, g, &[x], Heads::new(), meta(2), &a); // from the laptop
    let e = sp.evaluated(&g).unwrap();
    assert!(e.void_events.is_empty());
    let now = restart();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        (was, sp.approvals(&g).unwrap().changes.len(), now),
        (2, 2, 2)
    );
}

/// How many changes are approved here, and on a peer that gets everything now.
fn approved(sp: &KideSpaces, all: &[SpaceId], s: &SpaceId) -> (usize, usize) {
    approved_on(KideSpaces::new(), sp, all, s)
}

/// The same for `q`, which has some already.
fn approved_on(q: KideSpaces, sp: &KideSpaces, all: &[SpaceId], s: &SpaceId) -> (usize, usize) {
    for s in all {
        q.ingest_create(&sp.export_create(s).unwrap()).unwrap();
    }
    let recs = sp.snapshots(s).unwrap();
    for _ in 0..4 {
        for s in all {
            let log = sp.export_access_events(s).unwrap();
            let log: Vec<_> = log.into_values().collect();
            load(&q, sp, *s, &log);
            // A folder may hold too much; this drops it.
            log.first().map(|e| q.ingest_access_event(e));
        }
        for r in recs.values() {
            let _ = q.ingest_snapshot(&r.encode());
        }
    }
    let n = |sp: &KideSpaces| sp.approvals(s).unwrap().changes.len();
    (n(sp), n(&q))
}

fn sign(sp: &KideSpaces, s: &SpaceId, what: &str, by: &KeySigner) {
    sp.sign_snapshot(s, &[entry(what)], 3, by).unwrap().unwrap();
}

/// All honest. b removes v and w signs knowing it; a, not knowing, removes b,
/// so v is back and signs, and w on top. Then a's laptop, which had built on
/// b's removal, comes back.
#[test]
fn snapshots_stay_when_a_void_removal_stands_again() {
    let [a, b, v, w] = [1, 2, 3, 4].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    sp.apply_rule(&g, 2, add(&v, Role::Editor), &a).unwrap();
    let on = sp.apply_rule(&g, 2, add(&w, Role::Editor), &a).unwrap();
    let r = put(&sp, g, &[on], Heads::new(), remove(&v), &b);
    sign(&sp, &g, "1", &w);
    put(&sp, g, &[on], Heads::new(), remove(&b), &a);
    assert_eq!(lv(&sp, &g, &v), Ok(Level::Edit));
    sign(&sp, &g, "2", &v);
    sign(&sp, &g, "3", &w);
    put(&sp, g, &[r], Heads::new(), meta(1), &a);
    sign(&sp, &g, "4", &w);
    let q = copied(&sp, &[g]);
    let last = sp.approvals(&g).unwrap().heads[0];
    let r = q.ingest_snapshot(&sp.snapshots(&g).unwrap()[&last].encode());
    assert!(matches!(r, Err(Error::Unavailable(_))), "lacks its parents");
    assert_eq!(approved(&sp, &[g], &g), (4, 4));
}

/// The same for a guest of c, by what happens in the group above.
#[test]
fn snapshots_of_guests_stay_too() {
    let [a, b, v, w] = [1, 2, 3, 4].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    sp.apply_rule(&g, 2, add(&w, Role::Editor), &a).unwrap();
    let was = heads(&sp, &g);
    let c = child(&sp, g, &a);
    let subject = Subject::Identity(IdentityId::Key(v.public_key()));
    let guest = RuleOp::GuestSet {
        subject,
        level: Level::Edit,
        app_caps: Default::default(),
    };
    sp.apply_rule(&c, 3, guest, &a).unwrap();
    let r = sp.apply_rule(&c, 4, RuleOp::GuestRemove { subject }, &b);
    sign(&sp, &c, "1", &w);
    put(&sp, g, &was, Heads::new(), remove(&b), &a);
    assert_eq!(lv(&sp, &c, &v), Ok(Level::Edit));
    sign(&sp, &c, "2", &v);
    sign(&sp, &c, "3", &w);
    put(&sp, c, &[r.unwrap()], cx(&sp, &[g]), meta(1), &a);
    assert!(sp.evaluated(&c).unwrap().void_events.is_empty());
    assert_eq!(approved(&sp, &[g, c], &c), (3, 3));
}

/// `n` events of b in g, made before all else.
fn flood(g: SpaceId, b: &KeySigner, n: usize, less: Hash) -> Vec<(Vec<u8>, Hash)> {
    let all = (0..1200).map(|i| ev(g, &[], Heads::new(), meta(10_000 + i), b));
    all.filter(|e| e.1 < less).take(n).collect()
}

fn ids(of: &[(Vec<u8>, Hash)]) -> Vec<Hash> {
    let all: BTreeSet<Hash> = of.iter().map(|e| e.1).collect();
    all.into_iter().collect()
}

fn bytes(of: &[(Vec<u8>, Hash)]) -> Vec<Vec<u8>> {
    of.iter().map(|e| e.0.clone()).collect()
}

/// b cites many of their void events of g in a Space of their own, in an
/// event or in a snapshot. What the snapshots of g cite still has room.
#[test]
fn another_space_takes_no_room_from_snapshots() {
    if !full() {
        return;
    }
    for by_snapshot in [false, true] {
        let [a, b, v] = [1, 2, 3].map(signer);
        let sp = KideSpaces::new();
        let g = group(&sp, &[&a, &b], 1);
        let own = own(&sp, &b, 7);
        let ad = sp.apply_rule(&g, 2, add(&v, Role::Editor), &a).unwrap();
        let x = (0..500).map(|k| ev(g, &[ad], Heads::new(), meta(k), &b));
        let x = x.max_by_key(|e| e.1).unwrap();
        sp.ingest_access_event(&x.0).unwrap();
        sign(&sp, &g, "one", &v);
        // They reach this peer before it hears of the removal.
        let many = flood(g, &b, 520, x.1);
        load(&sp, &sp, g, &bytes(&many));
        // Another peer never heard of x until then.
        let q = KideSpaces::new();
        for s in [g, own] {
            q.ingest_create(&sp.export_create(&s).unwrap()).unwrap();
        }
        load(&q, &sp, g, &bytes(&many));
        let on = Heads::from([(g, ids(&many))]);
        for sp in [&sp, &q] {
            if by_snapshot {
                let s = vec![h(b"x")];
                let s = SnapshotRecord::sign(own, vec![], vec![], on.clone(), s, 9, &b);
                sp.ingest_snapshot(&s.unwrap().1).unwrap();
            } else {
                put(sp, own, &[], on.clone(), meta(1), &b);
            }
        }
        put(&sp, g, &[ad], Heads::new(), remove(&b), &a);
        sign(&sp, &g, "two", &a);
        assert!(sp.export_access_events(&g).unwrap().contains_key(&x.1));
        assert_eq!(approved(&sp, &[g], &g), (2, 2));
        assert_eq!(approved(&sp, &[g, own], &g), (2, 2));
        assert_eq!(approved_on(q, &sp, &[g], &g), (2, 2));
    }
}

/// The same for what v's snapshot in c, below g, cites of g.
#[test]
fn another_space_takes_no_room_from_snapshots_below() {
    let [a, b, v] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let c = child(&sp, g, &a);
    let own = own(&sp, &b, 7);
    let ad = sp.apply_rule(&g, 2, add(&v, Role::Editor), &a).unwrap();
    let x = (0..500).map(|k| ev(g, &[ad], Heads::new(), meta(k), &b));
    let x = x.max_by_key(|e| e.1).unwrap();
    sp.ingest_access_event(&x.0).unwrap();
    sign(&sp, &c, "one", &v);
    let many = flood(g, &b, 520, x.1);
    load(&sp, &sp, g, &bytes(&many));
    let on = Heads::from([(g, ids(&many))]);
    let s = SnapshotRecord::sign(own, vec![], vec![], on, vec![h(b"x")], 9, &b);
    sp.ingest_snapshot(&s.unwrap().1).unwrap();
    put(&sp, g, &[ad], Heads::new(), remove(&b), &a);
    sign(&sp, &c, "two", &a);
    assert_eq!(approved(&sp, &[g, c], &c), (2, 2));
}

/// The same when b spreads it over many Spaces.
#[test]
fn many_spaces_take_no_room_from_snapshots() {
    let [a, b, v] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let ad = sp.apply_rule(&g, 2, add(&v, Role::Editor), &a).unwrap();
    let x = (0..500).map(|k| ev(g, &[ad], Heads::new(), meta(k), &b));
    let x = x.max_by_key(|e| e.1).unwrap();
    sp.ingest_access_event(&x.0).unwrap();
    // The snapshot is in a Space whose turn comes after all of b's.
    let made = KideSpaces::new();
    let mut theirs: Vec<SpaceId> = Vec::new();
    let c = child(&sp, g, &a);
    sign(&sp, &c, "one", &v);
    let many = flood(g, &b, 520, x.1);
    load(&sp, &sp, g, &bytes(&many));
    for n in 0.. {
        let spec = CreateSpace {
            owner: IdentityId::Key(b.public_key()),
            parent: None,
            nonce: [7; 16],
            created_at: n,
        };
        let s = made.create_space(spec, &b).unwrap();
        if s < c {
            theirs.push(s);
        }
        if theirs.len() == many.len() {
            break;
        }
    }
    for (s, e) in theirs.iter().zip(&many) {
        sp.ingest_create(&made.export_create(s).unwrap()).unwrap();
        let on = Heads::from([(g, vec![e.1])]);
        let r = SnapshotRecord::sign(*s, vec![], vec![], on, vec![h(b"x")], 9, &b);
        sp.ingest_snapshot(&r.unwrap().1).unwrap();
    }
    put(&sp, g, &[ad], Heads::new(), remove(&b), &a);
    assert!(sp.export_access_events(&g).unwrap().contains_key(&x.1));
}

/// b was removed, and holds late events in g by citing them in a Space of
/// their own. The log still has room for others.
#[test]
fn who_was_removed_cannot_fill_the_log() {
    let [a, b] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let own = own(&sp, &b, 7);
    let n = if full() { 5200 } else { 1200 };
    let (mut log, mut top) = (vec![], vec![]);
    for k in 0..n {
        let e = ev(g, &top, Heads::new(), meta(k % 9), &b);
        log.push(e.0);
        top = vec![e.1];
    }
    load(&sp, &sp, g, &log[..1200]);
    put(
        &sp,
        own,
        &[],
        Heads::from([(g, vec![h(&log[1199])])]),
        meta(1),
        &b,
    );
    put(&sp, g, &[], Heads::new(), remove(&b), &a);
    load(&sp, &sp, g, &log); // from a peer that kept them all
    sp.apply_rule(&g, 9, meta(1), &a).unwrap();
    let e = sp.evaluated(&g).unwrap();
    // Those that were in force at first, which b's own Space needs.
    assert_eq!((e.valid_events.len(), e.void_events.len()), (1202, 1200));
}

/// b fills the log alone: with n events of a second key, held by one in force
/// in a Space of b's own, and with events in force. Then a removes b, knowing
/// all that or not. A peer that gets all of it afterwards sees the same.
fn filled(n: u32, live: u32, knowing: bool) {
    let [a, b, d, e] = [1, 2, 3, 4].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let own = own(&sp, &b, 7);
    let mut log = vec![];
    let mut chain = |from: Vec<Hash>, n: u32, by: &KeySigner| {
        (0..n).fold(from, |top, k| {
            let e = ev(g, &top, Heads::new(), meta(k % 9), by);
            log.push(e.0);
            vec![e.1]
        })
    };
    let ad = put(&sp, g, &[], Heads::new(), add(&e, Role::Editor), &a);
    let ad = put(&sp, g, &[ad], Heads::new(), add(&d, Role::Admin), &b);
    let held = chain(vec![ad], n, &d);
    let gone = ev(g, &[ad], Heads::new(), remove(&d), &b);
    let top = chain(vec![gone.1], live, &b);
    load(&sp, &sp, g, &log[..n as usize]);
    put(&sp, own, &[], Heads::from([(g, held)]), meta(1), &b);
    log.push(gone.0);
    load(&sp, &sp, g, &log);
    for op in [
        meta(1),
        remove(&d),
        remove(&signer(9)),
        add(&e, Role::Editor),
    ] {
        let more = ev(g, &top, Heads::new(), op, &b);
        assert!(sp.ingest_access_event(&more.0).is_err(), "it is full");
    }
    match knowing {
        true => sp.apply_rule(&g, 9, remove(&b), &a).unwrap(),
        false => put(&sp, g, &[], Heads::new(), remove(&b), &a),
    };
    let q = KideSpaces::new();
    let theirs = sp.export_access_events(&g).unwrap();
    load(&q, &sp, g, &theirs.into_values().collect::<Vec<_>>());
    for sp in [&sp, &q] {
        assert_eq!((lv(sp, &g, &b), lv(sp, &g, &a)), (NONE, ADMIN));
        let more = sp.apply_rule(&g, 9, meta(1), &a);
        assert_eq!(more.is_ok(), !knowing, "{more:?}");
        assert!(sp.apply_rule(&g, 9, remove(&e), &a).is_ok());
        assert_eq!(lv(sp, &g, &e), NONE);
    }
}

#[test]
fn who_fills_the_log_can_be_removed() {
    if std::env::var_os("KIDE_FULL").is_some() {
        filled(1024, 4095, false);
        filled(1024, 4095, true);
        filled(4000, 4095, false);
    }
}

/// b filled the log for good. a's phone ended public reading, and a's laptop,
/// not knowing that, removed b, but let stand what b did. A peer that gets
/// all at once has to come to the same.
#[test]
fn a_full_log_means_the_same_to_a_new_peer() {
    if !full() {
        return;
    }
    let [a, b] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let public = |read_only| RuleOp::SetPublic { read_only };
    let open = put(&sp, g, &[], Heads::new(), public(true), &a);
    let (mut log, mut top) = (vec![], open);
    for k in 0..4096 {
        let e = ev(g, &[top], Heads::new(), meta(k % 9), &b);
        log.push(e.0);
        top = e.1;
    }
    load(&sp, &sp, g, &log);
    put(&sp, g, &[open], Heads::new(), public(false), &a);
    put(&sp, g, &[top], Heads::new(), remove(&b), &a);
    let q = KideSpaces::new();
    let log = sp.export_access_events(&g).unwrap();
    load(&q, &sp, g, &log.into_values().collect::<Vec<_>>());
    for sp in [&sp, &q] {
        assert!(sp.apply_rule(&g, 9, meta(1), &a).is_err(), "it is full");
        let e = sp.evaluated(&g).unwrap();
        assert_eq!((e.public_read, e.valid_events.len()), (false, 4099));
        assert_eq!(lv(sp, &g, &b), NONE);
    }
}

/// b, an admin, fills the log with events that know nothing of one another.
/// The owner still signs changes there and below, and removes b.
#[test]
fn who_signs_too_many_heads_stops_no_one() {
    if !full() {
        return;
    }
    let [a, b] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let c = child(&sp, g, &a);
    let log: Vec<_> = (0..4090)
        .map(|k| ev(g, &[], Heads::new(), meta(k), &b).0)
        .collect();
    load(&sp, &sp, g, &log);
    sp.apply_rule(&g, 9, meta(1), &a).unwrap();
    sp.apply_rule(&c, 9, meta(1), &a).unwrap();
    sp.apply_rule(&g, 9, remove(&b), &a).unwrap();
    assert_eq!((lv(&sp, &g, &b), lv(&sp, &c, &b)), (NONE, NONE));
    sp.apply_rule(&g, 9, meta(2), &a).unwrap();
}

/// An event in c, below g, needs b's x of g, which became void. b floods g.
/// `inside`: its signer is in g too. `held`: b cites the flood elsewhere.
fn event_below(inside: bool, held: bool) {
    let [a, b, w] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let c = child(&sp, g, &a);
    let own = own(&sp, &b, 7);
    sp.apply_rule(&c, 2, PRIVATE, &a).unwrap();
    sp.apply_rule(&c, 2, add(&w, Role::Admin), &a).unwrap();
    let x = (0..500).map(|k| ev(g, &[], Heads::new(), meta(k), &b));
    let x = x.max_by_key(|e| e.1).unwrap();
    sp.ingest_access_event(&x.0).unwrap();
    let by = if inside { &a } else { &w };
    let y = put(&sp, c, &heads(&sp, &c), cx(&sp, &[g]), meta(1), by);
    let many = flood(g, &b, 600, x.1);
    load(&sp, &sp, g, &bytes(&many));
    if held {
        put(&sp, own, &[], Heads::from([(g, ids(&many))]), meta(1), &b);
    }
    put(&sp, g, &[], Heads::new(), remove(&b), &a);
    assert!(sp.export_access_events(&g).unwrap().contains_key(&x.1));
    assert!(sp.export_access_events(&c).unwrap().contains_key(&y));
}

#[test]
fn what_events_below_need_is_not_dropped() {
    event_below(true, true);
    event_below(false, true);
    event_below(false, false);
}

/// A snapshot waits in a folder for an event. Once that comes, the snapshot
/// counts at once, also where void events are past the limit.
#[test]
fn what_waited_counts_at_once() {
    let [a, b, v] = [1, 2, 3].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let own = own(&sp, &b, 7);
    let ad = sp.apply_rule(&g, 2, add(&v, Role::Editor), &a).unwrap();
    let many = flood(g, &b, 520, Hash([255; 32]));
    load(&sp, &sp, g, &bytes(&many));
    // An event in force cites them all, so none is dropped.
    put(&sp, own, &[], Heads::from([(g, ids(&many))]), meta(1), &b);
    let rm = put(&sp, g, &[ad], Heads::new(), remove(&b), &a);
    let last = put(&sp, g, &[rm], Heads::new(), meta(9999), &a);
    let snap = SnapshotRecord::sign(g, vec![], vec![last], Heads::new(), vec![h(b"x")], 9, &v);
    let snap = snap.unwrap();
    let mut log = sp.export_access_events(&g).unwrap();
    let late = log.remove(&last).unwrap();
    let q = KideSpaces::new();
    let theirs = sp.export_access_events(&own).unwrap();
    load(&q, &sp, own, &theirs.into_values().collect::<Vec<_>>());
    let log: Vec<_> = log.into_values().collect();
    load_all(&q, &sp, g, &log, &[snap.1]);
    assert!(q.approvals(&g).unwrap().changes.is_empty());
    q.ingest_access_event(&late).unwrap();
    assert_eq!(q.approvals(&g).unwrap().changes.len(), 1);
}

/// A folder holds more void events than are kept. New changes still fit.
#[test]
fn a_full_folder_takes_changes() {
    if !full() {
        return;
    }
    let [a, b] = [1, 2].map(signer);
    let sp = KideSpaces::new();
    let g = group(&sp, &[&a, &b], 1);
    let (mut top, mut log) = (vec![], vec![]);
    let mut more = |op: RuleOp| {
        let e = ev(g, &top, Heads::new(), op, &a);
        top = vec![e.1];
        e.0
    };
    log.push(more(remove(&b)));
    log.extend((0..4080).map(|k| more(meta(k % 50))));
    log.extend((0..1100).map(|k| ev(g, &[], Heads::new(), meta(k), &b).0));
    let q = KideSpaces::new();
    load(&q, &sp, g, &log);
    for k in 0..30 {
        let r = q.ingest_access_event(&more(meta(k)));
        assert_eq!(r.is_ok(), k < 16, "{k}: {r:?}"); // 4097 in force, one of them a removal
    }
    let e = q.evaluated(&g).unwrap();
    assert_eq!(
        (e.valid_events.len(), e.void_events.len()),
        (4097 + 512, 512)
    );
}
