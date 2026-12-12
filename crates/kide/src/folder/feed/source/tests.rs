use super::*;
use crate::change::Rescan;
use crate::conformance::TempDir;
use crate::folder::feed::{Notice, fault};
use crate::folder::gc::gc;
use crate::folder::moves::move_path;
use crate::folder::scan::scan;
use crate::format::manifest::PathEntry;
use crate::load::read_manifest;
use crate::names::Platform;
use crate::time::now_secs;
use crate::workspace::PlainFolder;
use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const DAY: u64 = 86_400;

struct Fx {
    tmp: TempDir,
    folder: Folder,
    ws: PlainFolder,
    now: Arc<AtomicU64>,
}

fn limits() -> Limits {
    Limits {
        pins: 8,
        pins_per_peer: 4,
        views: 4,
        pinned_bytes: 1 << 20,
        commit_effects: 1000,
        part_effects: 2,
        part_bytes: MIN_PART_BYTES,
        ttl_ms: 1000,
        lifetime_ms: 3000,
        subscribers: 2,
        notices: 2,
    }
}

impl Fx {
    fn new() -> Fx {
        let tmp = TempDir::new("feed-source");
        Folder::init(tmp.path()).unwrap();
        let folder = Folder::open_unsynced(tmp.path()).unwrap();
        let ws = PlainFolder::new(tmp.path());
        let now = Arc::new(AtomicU64::new(1_000_000));
        Fx {
            tmp,
            folder,
            ws,
            now,
        }
    }

    fn feed(&self, limits: Limits) -> Feed {
        let now = self.now.clone();
        let clock: Clock = Arc::new(move || now.load(Ordering::SeqCst));
        Feed::new(&self.folder, "prod", "vol", limits, clock).unwrap()
    }

    fn advance(&self, ms: u64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    fn write(&mut self, path: &str, data: &[u8]) {
        let p = self.tmp.path().join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
        self.scan();
    }

    fn remove(&mut self, path: &str) {
        fs::remove_file(self.tmp.path().join(path)).unwrap();
        self.scan();
    }

    fn scan(&mut self) {
        scan(&mut self.folder, &self.ws, &mut Rescan, &Platform::LINUX).unwrap();
    }

    fn manifest(&self) -> BTreeMap<String, PathEntry> {
        let entries = read_manifest(&*self.folder.store, &self.folder.head).unwrap();
        entries.into_iter().map(|e| (e.path.clone(), e)).collect()
    }
}

/// A follower's replica of the entries: every page applied in order.
#[derive(Default)]
struct Replica(BTreeMap<String, PathEntry>);

impl Replica {
    fn apply(&mut self, effects: &[Effect]) {
        for e in effects {
            match e {
                Effect::Upsert { entry, .. } | Effect::Tombstone { entry } => {
                    self.0.insert(entry.path.clone(), entry.clone());
                }
                Effect::Move { from, to, .. } => {
                    self.0.insert(from.path.clone(), from.clone());
                    self.0.insert(to.path.clone(), to.clone());
                }
                Effect::Removed { path } => {
                    self.0.remove(path);
                }
            }
        }
    }

    /// Every part of the commit or snapshot that `first` starts.
    fn take(&mut self, feed: &Feed, first: Page) -> Cursor {
        let h = first.header.clone();
        self.apply(&first.effects);
        for n in 1..h.parts {
            let page = feed.part("f", &h.pin, n).unwrap();
            assert_eq!(page.header.resulting, h.resulting);
            self.apply(&page.effects);
        }
        feed.release("f", &h.pin);
        h.cursor
    }

    /// Replays to the last record.
    fn follow(&mut self, feed: &Feed, mut cursor: Cursor) -> Cursor {
        loop {
            match feed.changes("f", &cursor).unwrap() {
                Changes::UpToDate => return cursor,
                Changes::Commit(page) => {
                    assert_eq!(page.header.seq, cursor.seq + 1, "never a jump");
                    assert_eq!(page.header.prior, Some(cursor.root));
                    cursor = self.take(feed, *page);
                }
            }
        }
    }
}

#[test]
fn a_snapshot_and_its_replay_reach_every_publication() {
    let mut fx = Fx::new();
    for i in 0..5 {
        fx.write(&format!("d/{i}.md"), format!("note {i}\n").as_bytes());
    }
    let feed = fx.feed(limits());
    let mut replica = Replica::default();
    let first = feed.snapshot("f").unwrap();
    assert_eq!((first.header.prior, first.header.parts), (None, 3));
    let cursor = replica.take(&feed, first);
    assert_eq!(replica.0, fx.manifest());
    fx.write("d/0.md", b"changed\n");
    fx.remove("d/1.md");
    fx.write("e/new", b"x");
    let cursor = replica.follow(&feed, cursor);
    assert_eq!((cursor.seq, cursor.root), feed.shared.state().last.unwrap());
    assert_eq!(replica.0, fx.manifest());
    assert!(matches!(
        replica.0["d/1.md"].clone(),
        PathEntry { size: 0, .. }
    ));
}

#[test]
fn moves_are_explicit_and_renames_are_not_guessed() {
    let mut fx = Fx::new();
    fx.write("a.md", b"same bytes\n");
    fx.write("dir/x", b"x");
    let feed = fx.feed(limits());
    let mut replica = Replica::default();
    let cursor = replica.take(&feed, feed.snapshot("f").unwrap());
    move_path(&mut fx.folder, &fx.ws, "a.md", "b.md").unwrap();
    let Changes::Commit(page) = feed.changes("f", &cursor).unwrap() else {
        panic!("a commit");
    };
    let moved = page
        .effects
        .iter()
        .find(|e| matches!(e, Effect::Move { .. }));
    let Some(Effect::Move { from, to, .. }) = moved else {
        panic!("{:?}", page.effects);
    };
    assert_eq!((from.path.as_str(), to.path.as_str()), ("a.md", "b.md"));
    assert!(from.version != Hash::ZERO, "the source's tombstone entry");
    assert_eq!(page.effects.len(), 1, "the tombstone is folded in");
    let cursor = replica.take(&feed, *page);
    move_path(&mut fx.folder, &fx.ws, "dir/", "moved/").unwrap();
    let Changes::Commit(page) = feed.changes("f", &cursor).unwrap() else {
        panic!("a commit");
    };
    assert!(matches!(&page.effects[..], [Effect::Move { from, .. }] if from.path == "dir/x"));
    let cursor = replica.take(&feed, *page);
    // Same bytes under another name, without a move: no lineage.
    fs::rename(fx.tmp.path().join("b.md"), fx.tmp.path().join("c.md")).unwrap();
    fx.scan();
    let Changes::Commit(page) = feed.changes("f", &cursor).unwrap() else {
        panic!("a commit");
    };
    let kinds: Vec<_> = page
        .effects
        .iter()
        .map(|e| match e {
            Effect::Tombstone { entry } => format!("tombstone {}", entry.path),
            Effect::Upsert { entry, .. } => format!("upsert {}", entry.path),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(kinds, ["tombstone b.md", "upsert c.md"]);
    replica.take(&feed, *page);
    assert_eq!(replica.0, fx.manifest());
}

#[test]
fn expiry_while_paging_refuses_and_never_serves_a_newer_generation() {
    let mut fx = Fx::new();
    for i in 0..5 {
        fx.write(&format!("{i}"), b"x");
    }
    let feed = fx.feed(limits());
    let snap = feed.snapshot("f").unwrap();
    let h = snap.header.clone();
    fx.advance(999);
    assert!(feed.part("f", &h.pin, 1).is_ok(), "before expiry");
    fx.advance(1);
    assert!(matches!(feed.part("f", &h.pin, 1), Err(FeedError::Expired)));
    assert!(matches!(feed.renew("f", &h.pin), Err(FeedError::Expired)));
    // A newer publication meanwhile: a cursor still gets its next commit.
    let mut replica = Replica::default();
    let snap = feed.snapshot("f").unwrap();
    let cursor = replica.take(&feed, snap);
    fx.write("later", b"1");
    fx.write("later", b"2");
    let Changes::Commit(page) = feed.changes("f", &cursor).unwrap() else {
        panic!("a commit");
    };
    assert_eq!(page.header.seq, cursor.seq + 1);
    fx.advance(1000);
    let again = feed.changes("f", &cursor).unwrap();
    let Changes::Commit(again) = again else {
        panic!()
    };
    assert_eq!(
        (again.header.seq, again.header.resulting),
        (page.header.seq, page.header.resulting),
        "the same commit, under a new pin"
    );
    assert_ne!(again.header.pin, page.header.pin);
}

#[test]
fn expiry_during_an_object_read_refuses_the_bytes() {
    let mut fx = Fx::new();
    fx.write("a", b"content");
    let feed = fx.feed(limits());
    let snap = feed.snapshot("f").unwrap();
    let pin = snap.header.pin;
    let Effect::Upsert { content, .. } = snap.effects[0].clone() else {
        panic!()
    };
    let stored = fx.folder.store.get(&content).unwrap();
    assert_eq!(feed.object("f", &pin, &content).unwrap(), stored);
    let now = fx.now.clone();
    fault::hook("feed-object", move || {
        now.fetch_add(5000, Ordering::SeqCst);
    });
    assert!(matches!(
        feed.object("f", &pin, &content),
        Err(FeedError::Expired)
    ));
    assert!(matches!(
        feed.object("g", &pin, &content),
        Err(FeedError::Expired)
    ));
}

#[test]
fn renewal_is_bounded_by_the_lifetime_and_pins_are_per_peer() {
    let mut fx = Fx::new();
    fx.write("a", b"x");
    let feed = fx.feed(limits());
    let pin = feed.snapshot("f").unwrap().header.pin;
    assert!(matches!(feed.renew("g", &pin), Err(FeedError::Expired)));
    feed.release("g", &pin);
    let mut expires = 0;
    for _ in 0..5 {
        fx.advance(900);
        expires = feed.renew("f", &pin).unwrap_or(expires);
    }
    assert_eq!(expires, 1_000_000 + 3000, "never past the lifetime");
    fx.advance(1000);
    assert!(matches!(feed.part("f", &pin, 0), Err(FeedError::Expired)));
    feed.release("f", &pin);
}

#[test]
fn quotas_refuse_before_pinning() {
    let mut fx = Fx::new();
    for i in 0..5 {
        fx.write(&format!("{i}"), b"x");
    }
    let one = Limits {
        pins_per_peer: 1,
        ..limits()
    };
    let feed = fx.feed(one);
    let pin = feed.snapshot("f").unwrap().header.pin;
    assert!(matches!(feed.snapshot("f"), Err(FeedError::Busy(_))));
    feed.snapshot("g").unwrap();
    feed.release("f", &pin);
    feed.snapshot("f").unwrap();
    let small = Limits {
        commit_effects: 4,
        ..limits()
    };
    let r = fx.feed(small).snapshot("f");
    assert!(matches!(r, Err(FeedError::TooLarge(_))), "{r:?}");
    let bytes = Limits {
        pinned_bytes: 1000,
        ..limits()
    };
    let feed = fx.feed(bytes);
    feed.snapshot("f").unwrap();
    assert!(matches!(feed.snapshot("f"), Err(FeedError::Busy(_))));
    let bad = Limits {
        part_effects: 257,
        ..limits()
    };
    let clock: Clock = Arc::new(|| 0);
    assert!(Feed::new(&fx.folder, "p", "v", bad, clock.clone()).is_err());
    let zero = Limits {
        views: 0,
        ..limits()
    };
    assert!(Feed::new(&fx.folder, "p", "v", zero, clock).is_err());
}

#[test]
fn cursors_of_another_scope_epoch_or_history_are_refused() {
    let mut fx = Fx::new();
    fx.write("a", b"x");
    let feed = fx.feed(limits());
    let mut replica = Replica::default();
    let cursor = replica.take(&feed, feed.snapshot("f").unwrap());
    let refused = |c: &Cursor| feed.changes("f", c).unwrap_err();
    let other = Cursor {
        volume: "other".into(),
        ..cursor.clone()
    };
    assert!(matches!(refused(&other), FeedError::WrongScope));
    let forged = Cursor {
        root: Hash([1; 32]),
        ..cursor.clone()
    };
    assert!(matches!(refused(&forged), FeedError::Mismatch));
    let future = Cursor {
        seq: cursor.seq + 5,
        ..cursor.clone()
    };
    assert!(matches!(refused(&future), FeedError::Mismatch));
    let old_epoch = Cursor {
        epoch: [0; 16],
        ..cursor.clone()
    };
    assert!(matches!(refused(&old_epoch), FeedError::EpochChanged));
    // Garbage collection drops the records before the head.
    let old = cursor.clone();
    fx.write("a", b"y");
    gc(&fx.folder, now_secs() + 31 * DAY).unwrap();
    assert!(matches!(refused(&old), FeedError::Gap));
    drop(feed);
    drop(fx.folder);
    Folder::reset_feed(fx.tmp.path()).unwrap();
    fx.folder = Folder::open_unsynced(fx.tmp.path()).unwrap();
    let feed = fx.feed(limits());
    assert!(matches!(
        feed.changes("f", &old).unwrap_err(),
        FeedError::EpochChanged
    ));
}

#[test]
fn a_pin_keeps_its_generation_through_garbage_collection() {
    let mut fx = Fx::new();
    fx.write("a.bin", b"old content");
    let feed = fx.feed(limits());
    let snap = feed.snapshot("f").unwrap();
    let Effect::Upsert { content, .. } = snap.effects[0].clone() else {
        panic!()
    };
    let stored = fx.folder.store.get(&content).unwrap();
    fx.write("a.bin", b"new content");
    let r = gc(&fx.folder, now_secs() + 31 * DAY).unwrap();
    assert!(r.removed > 0);
    assert!(!fx.folder.store.has(&content).unwrap(), "collected");
    let pin = snap.header.pin;
    assert_eq!(feed.object("f", &pin, &content).unwrap(), stored);
}

#[test]
fn a_pin_taken_between_pruning_and_collecting_is_whole() {
    let mut fx = Fx::new();
    fx.write("a", b"one");
    let feed = Arc::new(fx.feed(limits()));
    let mut replica = Replica::default();
    let cursor = replica.take(&feed, feed.snapshot("f").unwrap());
    fx.write("a", b"two");
    fx.write("a", b"three");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (f2, s2, c2) = (feed.clone(), seen.clone(), cursor.clone());
    fault::hook("gc-collect", move || {
        // Records before the head are gone; the old cursor has a gap.
        s2.lock().unwrap().push(f2.changes("f", &c2).map(|_| ()));
        let snap = f2.snapshot("f").unwrap();
        s2.lock().unwrap().push(Ok(()));
        f2.release("f", &snap.header.pin);
        let page = f2.snapshot("f").unwrap();
        let Effect::Upsert { content, .. } = &page.effects[0] else {
            panic!()
        };
        let got = f2.object("f", &page.header.pin, content).map(|_| ());
        s2.lock().unwrap().push(got);
    });
    gc(&fx.folder, now_secs() + 31 * DAY).unwrap();
    let seen = seen.lock().unwrap();
    assert!(matches!(seen[0], Err(FeedError::Gap)));
    assert!(seen[1..].iter().all(|r| r.is_ok()));
    // The pin is still served once the objects are collected.
    drop(seen);
    let page = feed.snapshot("f").unwrap();
    let Effect::Upsert { content, .. } = &page.effects[0] else {
        panic!()
    };
    let stored = fx.folder.store.get(content).unwrap();
    assert_eq!(feed.object("f", &page.header.pin, content).unwrap(), stored);
}

#[test]
fn notices_are_hints_and_an_overflow_asks_for_a_replay() {
    let mut fx = Fx::new();
    let feed = fx.feed(limits());
    let a = feed.subscribe().unwrap();
    let b = feed.subscribe().unwrap();
    assert!(matches!(feed.subscribe(), Err(FeedError::Busy(_))));
    drop(b);
    let _b = feed.subscribe().unwrap();
    let wait = Duration::from_millis(1);
    assert_eq!(a.wait(wait), Notice::Quiet);
    fx.write("a", b"1");
    assert_eq!(a.wait(wait), Notice::Published(1));
    for i in 2..=4 {
        fx.write("a", format!("{i}").as_bytes());
    }
    assert_eq!(a.wait(wait), Notice::Published(2));
    assert_eq!(a.wait(wait), Notice::Published(3));
    assert_eq!(a.wait(wait), Notice::Resync, "the fourth overflowed");
}
