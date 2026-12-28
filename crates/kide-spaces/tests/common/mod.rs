//! What the tests of admin rights share.
#![allow(dead_code)]

use kide::hash::{Hash, h};
use kide_spaces::format::AccessEvent;
use kide_spaces::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

pub fn signer(seed: u32) -> KeySigner {
    KeySigner::from_bytes(&h(&seed.to_le_bytes()).0).unwrap()
}

pub fn add(k: &dyn Signer, role: Role) -> RuleOp {
    RuleOp::MemberAdd {
        key: k.public_key(),
        role,
        meta: BTreeMap::new(),
    }
}

pub fn remove(k: &dyn Signer) -> RuleOp {
    RuleOp::MemberRemove {
        key: k.public_key(),
    }
}

pub const PRIVATE: RuleOp = RuleOp::SetAccessMode { explicit: true };

pub const INHERIT: RuleOp = RuleOp::SetAccessMode { explicit: false };

pub fn lv(sp: &KideSpaces, s: &SpaceId, k: &dyn Signer) -> Result<Level> {
    sp.access(
        &Actor::Peer {
            key: k.public_key(),
            in_everyone_scope: false,
        },
        s,
    )
    .map(|a| a.level)
}

pub fn group(sp: &KideSpaces, admins: &[&KeySigner], n: u8) -> SpaceId {
    sp.create_group(
        admins.iter().map(|k| k.public_key()).collect(),
        None,
        [n; 16],
        1,
        admins[0],
    )
    .unwrap()
}

pub fn child(sp: &KideSpaces, g: SpaceId, by: &dyn Signer) -> SpaceId {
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

pub fn own(sp: &KideSpaces, a: &KeySigner, n: u8) -> SpaceId {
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

pub fn heads(sp: &KideSpaces, s: &SpaceId) -> Vec<Hash> {
    sp.evaluated(s).unwrap().heads.iter().copied().collect()
}

pub fn ev(s: SpaceId, p: &[Hash], cx: Heads, op: RuleOp, by: &dyn Signer) -> (Vec<u8>, Hash) {
    let r = AccessEvent::sign_with(s, p.to_vec(), cx, Heads::new(), 9999, op, by).unwrap();
    (r.1, r.2)
}

pub fn to(p: Option<SpaceId>) -> RuleOp {
    RuleOp::SetParent(p)
}

pub fn cx(sp: &KideSpaces, s: &[SpaceId]) -> Heads {
    s.iter().map(|s| (*s, heads(sp, s))).collect()
}

pub fn meta(k: u32) -> RuleOp {
    RuleOp::SetAppMeta {
        key: format!("k{k}"),
        value: Some("v".into()),
    }
}

pub fn device(sp: &KideSpaces, person: &KeySigner, key: u32) -> DeviceSigner {
    let d = DeviceSigner {
        key: signer(key),
        person: person.public_key(),
    };
    let ok = kide_spaces::devices::accept(&d.person, None, DeviceScope::Admin, &d).unwrap();
    sp.add_device(d.public_key(), None, DeviceScope::Admin, ok, 5, person)
        .unwrap();
    d
}

pub fn recover() -> RuleOp {
    RuleOp::AdminRecover { reason: "r".into() }
}

/// Whether slow tests run too.
pub fn full() -> bool {
    std::env::var_os("KIDE_FULL").is_some()
}

/// One run, or `n` with `KIDE_FULL`.
pub fn seeds(n: u32) -> u32 {
    match std::env::var_os("KIDE_FULL") {
        Some(_) => n,
        None => 1,
    }
}

pub const ADMIN: Result<Level> = Ok(Level::Admin);

pub const NONE: Result<Level> = Ok(Level::None);

pub fn put(
    sp: &KideSpaces,
    s: SpaceId,
    p: &[Hash],
    cx: Heads,
    op: RuleOp,
    by: &dyn Signer,
) -> Hash {
    let mut p = p.to_vec();
    p.sort();
    let e = ev(s, &p, cx, op, by);
    sp.ingest_access_event(&e.0).unwrap()
}

/// a founds the group and adds b and d; b adds e.
pub fn family(sp: &KideSpaces) -> (SpaceId, [KeySigner; 4]) {
    let [a, b, d, e] = [1, 2, 3, 4].map(signer);
    let g = group(sp, &[&a], 1);
    sp.apply_rule(&g, 2, add(&b, Role::Admin), &a).unwrap();
    sp.apply_rule(&g, 3, add(&d, Role::Admin), &a).unwrap();
    sp.apply_rule(&g, 4, add(&e, Role::Admin), &b).unwrap();
    (g, [a, b, d, e])
}

pub type Shape = (BTreeSet<[u8; 32]>, Option<SpaceId>, bool);

pub fn rng(seed: u32) -> impl FnMut(usize) -> usize {
    let mut x = seed as u64 ^ 0x9e37_79b9_7f4a_7c15;
    move |n| {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }
}

pub fn shape(sp: &KideSpaces, s: &SpaceId) -> Shape {
    let e = sp.evaluated(s).unwrap();
    let m = e
        .members
        .iter()
        .filter(|(_, (r, _))| *r == Role::Admin)
        .map(|(k, _)| *k);
    (m.collect(), e.parent, e.explicit_access)
}

pub fn parents_of(sp: &KideSpaces, s: &SpaceId, next: &mut dyn FnMut(usize) -> usize) -> Vec<Hash> {
    let v: Vec<Hash> = sp.export_access_events(s).unwrap().into_keys().collect();
    if next(4) == 0 || v.is_empty() {
        return heads(sp, s);
    }
    (0..next(3))
        .map(|_| v[next(v.len())])
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub fn copy_devices(from: &KideSpaces, to: &KideSpaces) {
    for n in 1..9 {
        let mut left: Vec<_> = from
            .export_devices(&signer(n).public_key())
            .into_values()
            .collect();
        while !left.is_empty() {
            left.retain(|e| to.ingest_device(e).is_err());
        }
    }
}

/// Another peer with all that `sp` has.
pub fn copied(sp: &KideSpaces, all: &[SpaceId]) -> KideSpaces {
    let q = KideSpaces::new();
    for s in all {
        q.ingest_create(&sp.export_create(s).unwrap()).unwrap();
    }
    copy_devices(sp, &q);
    let logs = all
        .iter()
        .flat_map(|s| sp.export_access_events(s).unwrap().into_values());
    let mut left: Vec<_> = logs.collect();
    while !left.is_empty() {
        let n = left.len();
        left.retain(|e| q.ingest_access_event(e).is_err());
        assert!(left.len() < n, "{n} refused elsewhere");
    }
    q
}

/// Recovers `space`, or a parent whose list is the one in use, for `k`.
pub fn recovered(sp: &KideSpaces, space: SpaceId, k: &KeySigner) -> Result<()> {
    let (mut at, mut met) = (Some(space), BTreeSet::new());
    let mut last = Ok(());
    while let Some(s) = at.filter(|s| lv(sp, &space, k) != ADMIN && met.insert(*s)) {
        last = last.and(sp.apply_rule(&s, 99, recover(), k).map(|_| ()));
        at = sp.evaluated(&s).unwrap().parent;
    }
    match lv(sp, &space, k) {
        ADMIN => Ok(()),
        _ => last.and(Err(Error::Denied("recovering did nothing".into()))),
    }
}

/// The same events in another order, on a new peer, evaluated from another
/// Space first.
pub fn replay(
    sp: &KideSpaces,
    all: &[SpaceId],
    next: &mut dyn FnMut(usize) -> usize,
) -> Option<String> {
    let q = KideSpaces::new();
    for s in all {
        q.ingest_create(&sp.export_create(s).unwrap()).unwrap();
    }
    copy_devices(sp, &q);
    let mut left: Vec<Vec<u8>> = all
        .iter()
        .flat_map(|s| sp.export_access_events(s).unwrap().into_values())
        .collect();
    let mut stuck = 0;
    while !left.is_empty() && stuck < 3 {
        let n = left.len();
        for i in (1..n).rev() {
            left.swap(i, next(i + 1));
        }
        left.retain(|e| q.ingest_access_event(e).is_err());
        stuck = if left.len() == n { stuck + 1 } else { 0 };
    }
    if !left.is_empty() {
        return Some(format!("{} refused elsewhere", left.len()));
    }
    let from = next(all.len());
    for i in 0..all.len() {
        let s = &all[(from + i) % all.len()];
        if sp.evaluated(s) != q.evaluated(s) {
            return Some(format!("peers differ on Space {}", (from + i) % all.len()));
        }
    }
    None
}

/// Reads `s`, with its events `log`, into `q` from a folder.
pub fn load(q: &KideSpaces, sp: &KideSpaces, s: SpaceId, log: &[Vec<u8>]) {
    load_all(q, sp, s, log, &[]);
}

/// Also with `snapshots`.
pub fn load_all(
    q: &KideSpaces,
    sp: &KideSpaces,
    s: SpaceId,
    log: &[Vec<u8>],
    snapshots: &[Vec<u8>],
) {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("kide-grants-{}-{n}", std::process::id()));
    for sub in [ACCESS_DIR, SNAPSHOTS_DIR] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(dir.join(CREATE_PATH), sp.export_create(&s).unwrap()).unwrap();
    for e in log {
        let to = format!("{ACCESS_DIR}/{}.event", h(e).to_hex());
        std::fs::write(dir.join(to), e).unwrap();
    }
    for r in snapshots {
        let to = format!("{SNAPSHOTS_DIR}/{}.sig", h(r).to_hex());
        std::fs::write(dir.join(to), r).unwrap();
    }
    q.load_folder(&dir).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The time to evaluate `s` once.
pub fn time_to_load(sp: &KideSpaces, above: &[SpaceId], s: SpaceId, log: &[Vec<u8>]) -> Duration {
    let q = KideSpaces::new();
    for s in above {
        q.ingest_create(&sp.export_create(s).unwrap()).unwrap();
    }
    load(&q, sp, s, log);
    let t = Instant::now();
    let e = q.evaluated(&s).unwrap();
    assert_eq!(e.valid_events.len(), log.len());
    t.elapsed()
}

pub fn below(sp: &KideSpaces, g: SpaceId, m: SpaceId, by: &dyn Signer) -> SpaceId {
    sp.create_space(
        CreateSpace {
            owner: IdentityId::Group(g.0),
            parent: Some(m),
            nonce: [3; 16],
            created_at: 3,
        },
        by,
    )
    .unwrap()
}

/// What goes wrong in `run`, by seed.
pub fn each(n: u32, run: impl Fn(u32) -> Option<String>) -> Vec<String> {
    let bad = |s| Some(format!("seed {s}: {}", run(s)?));
    (0..seeds(n)).filter_map(bad).take(8).collect()
}
