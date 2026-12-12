use super::*;
use crate::change::Rescan;
use crate::conformance::TempDir;
use crate::folder::feed::page::patch_len as page_patch_len;
use crate::folder::feed::patch::{Patch, WitnessedMove};
use crate::folder::feed::{Notice, fault};
use crate::folder::gc::gc;
use crate::folder::moves::move_path;
use crate::folder::scan::scan;
use crate::format::manifest::PathEntry;
use crate::format::record::Record;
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
        generations: 4,
        pending: 2,
        pin_bytes: 1 << 20,
        segment_bytes: 1 << 30,
        closure_ids: 10_000,
        commit_effects: 1000,
        commit_parts: 100,
        part_effects: 2,
        part_bytes: MIN_PART_BYTES,
        object_bytes: 1 << 20,
        read_bytes: 1 << 30,
        scratch_bytes: 1 << 20,
        ttl_ms: 1000,
        subscribers: 2,
        subscribers_per_peer: 2,
        notices: 2,
    }
}

impl Fx {
    fn new() -> Fx {
        let tmp = TempDir::new("feed-source");
        Folder::init(tmp.path()).unwrap();
        let mut folder = Folder::open_unsynced(tmp.path()).unwrap();
        folder.enable_feed().unwrap();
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

/// A follower's replica of the entries: every page decoded from its bytes,
/// checked against the replica, and applied in order.
#[derive(Default)]
struct Replica(BTreeMap<String, PathEntry>);

impl Replica {
    fn apply(&mut self, page: &Page) {
        let bytes = page.encode();
        assert!(bytes.len() <= MIN_PART_BYTES, "{} bytes", bytes.len());
        assert_eq!(&Page::decode(&bytes).unwrap(), page);
        let snapshot = page.header.prior.is_none();
        for p in &page.patches {
            let had = self.0.get(p.path()).map(|e| e.version);
            match p {
                Patch::Upsert { entry, prior } | Patch::Tombstone { entry, prior } => {
                    assert_eq!(*prior, if snapshot { None } else { had }, "{}", entry.path);
                    self.0.insert(entry.path.clone(), entry.clone());
                }
                Patch::Remove { path, prior } => {
                    assert_eq!(Some(*prior), had);
                    self.0.remove(path);
                }
            }
        }
    }

    /// Every part of the commit or snapshot that `first` starts.
    fn take(&mut self, feed: &Feed, first: Page) -> Cursor {
        let h = first.header.clone();
        if h.prior.is_none() {
            self.0.clear();
        }
        self.apply(&first);
        for n in 1..h.parts {
            let page = feed.part("f", &h.pin, n).unwrap();
            assert_eq!(page.header, h);
            assert!(!page.patches.is_empty());
            self.apply(&page);
        }
        feed.release("f", &h.pin);
        Cursor::decode(&h.cursor).unwrap()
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

/// The content root of the first patch's record, read through the pin.
fn content(feed: &Feed, page: &Page) -> Hash {
    let Patch::Upsert { entry, .. } = &page.patches[0] else {
        panic!("{:?}", page.patches)
    };
    let record = feed.object("f", &page.header.pin, &entry.version).unwrap();
    Record::decode(&record).unwrap().root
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
    assert!(matches!(replica.0["d/1.md"], PathEntry { size: 0, .. }));
    assert_eq!(feed.charged(), (0, 0, 0), "released pins hold nothing");
}

#[test]
fn an_empty_volume_is_one_empty_page() {
    let fx = Fx::new();
    let feed = fx.feed(limits());
    let page = feed.snapshot("f").unwrap();
    assert_eq!((page.header.parts, page.patches.len()), (1, 0));
    assert_eq!(Page::decode(&page.encode()).unwrap(), page);
}

#[test]
fn moves_are_witnessed_and_renames_are_not_guessed() {
    let mut fx = Fx::new();
    fx.write("a.md", b"same bytes\n");
    fx.write("dir/x", b"x");
    let feed = fx.feed(Limits {
        part_effects: 8,
        ..limits()
    });
    let mut replica = Replica::default();
    let cursor = replica.take(&feed, feed.snapshot("f").unwrap());
    let before = fx.manifest();
    move_path(&mut fx.folder, &fx.ws, "a.md", "b.md").unwrap();
    let Changes::Commit(page) = feed.changes("f", &cursor).unwrap() else {
        panic!("a commit");
    };
    let after = fx.manifest();
    assert_eq!(
        page.moves,
        [WitnessedMove {
            from: "a.md".into(),
            to: "b.md".into(),
            from_version: after["a.md"].version,
            to_version: after["b.md"].version,
        }]
    );
    assert!(
        matches!(&page.patches[0], Patch::Tombstone { prior: Some(v), .. } if *v == before["a.md"].version)
    );
    let cursor = replica.take(&feed, *page);
    move_path(&mut fx.folder, &fx.ws, "dir/", "moved/").unwrap();
    let Changes::Commit(page) = feed.changes("f", &cursor).unwrap() else {
        panic!("a commit");
    };
    let ends: Vec<_> = page
        .moves
        .iter()
        .map(|m| (m.from.as_str(), m.to.as_str()))
        .collect();
    assert_eq!(ends, [("dir/x", "moved/x")]);
    let cursor = replica.take(&feed, *page);
    // Same bytes under another name, without a move: no lineage.
    fs::rename(fx.tmp.path().join("b.md"), fx.tmp.path().join("c.md")).unwrap();
    fx.scan();
    let Changes::Commit(page) = feed.changes("f", &cursor).unwrap() else {
        panic!("a commit");
    };
    let kinds: Vec<_> = page
        .patches
        .iter()
        .map(|p| match p {
            Patch::Tombstone { entry, .. } => format!("tombstone {}", entry.path),
            Patch::Upsert { entry, .. } => format!("upsert {}", entry.path),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(kinds, ["tombstone b.md", "upsert c.md"]);
    assert!(page.moves.is_empty());
    replica.take(&feed, *page);
    assert_eq!(replica.0, fx.manifest());
}

#[test]
fn pages_decode_strictly() {
    let mut fx = Fx::new();
    fx.write("a", b"x");
    let feed = fx.feed(limits());
    let page = feed.snapshot("f").unwrap();
    let bytes = page.encode();
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(matches!(Page::decode(&longer), Err(Error::Invalid(_))));
    assert!(matches!(
        Page::decode(&bytes[..bytes.len() - 1]),
        Err(Error::Invalid(_))
    ));
    let mut version = bytes.clone();
    version[0] = 2;
    assert!(matches!(
        Page::decode(&version),
        Err(Error::Incompatible(_))
    ));
    let mut format = bytes.clone();
    format[4] ^= 1;
    assert!(matches!(Page::decode(&format), Err(Error::Incompatible(_))));
    let mut other = page.clone();
    other.part = other.header.parts;
    assert!(Page::decode(&other.encode()).is_err(), "part past the last");
    let mut other = page.clone();
    other.header.seq += 1;
    assert!(Page::decode(&other.encode()).is_err(), "cursor not its own");
    let mut other = page.clone();
    other.patches.push(other.patches[0].clone());
    assert!(Page::decode(&other.encode()).is_err(), "a path twice");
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
    assert_eq!(h.expires_ms, 1_000_000 + 1000);
    fx.advance(999);
    assert!(feed.part("f", &h.pin, 1).is_ok(), "before expiry");
    fx.advance(1);
    assert!(matches!(feed.part("f", &h.pin, 1), Err(FeedError::Expired)));
    assert_eq!(feed.charged(), (0, 0, 0), "an expired pin holds nothing");
    let mut replica = Replica::default();
    let cursor = replica.take(&feed, feed.snapshot("f").unwrap());
    fx.write("later", b"1");
    fx.write("later", b"2");
    let Changes::Commit(page) = feed.changes("f", &cursor).unwrap() else {
        panic!("a commit");
    };
    assert_eq!(page.header.seq, cursor.seq + 1);
    fx.advance(1000);
    let Changes::Commit(again) = feed.changes("f", &cursor).unwrap() else {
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
fn objects_are_served_only_from_the_pins_closure() {
    let mut fx = Fx::new();
    fx.write("a", b"content");
    let feed = fx.feed(limits());
    let old = fx.manifest()["a"].version;
    fx.write("a", b"newer");
    let snap = feed.snapshot("f").unwrap();
    let pin = snap.header.pin;
    let root = content(&feed, &snap);
    let stored = fx.folder.store.get(&root).unwrap();
    assert_eq!(feed.object("f", &pin, &root).unwrap(), stored);
    assert!(fx.folder.store.has(&old).unwrap());
    assert!(matches!(
        feed.object("f", &pin, &old),
        Err(FeedError::NotInPin)
    ));
    assert!(matches!(
        feed.object("g", &pin, &root),
        Err(FeedError::Expired)
    ));
    let now = fx.now.clone();
    fault::hook("feed-object", move || {
        now.fetch_add(5000, Ordering::SeqCst);
    });
    assert!(matches!(
        feed.object("f", &pin, &root),
        Err(FeedError::Expired)
    ));
}

#[test]
fn a_read_in_flight_keeps_its_charge_after_release() {
    let mut fx = Fx::new();
    fx.write("a", b"content");
    let feed = Arc::new(fx.feed(limits()));
    let snap = feed.snapshot("f").unwrap();
    let pin = snap.header.pin;
    let root = content(&feed, &snap);
    let held = feed.charged();
    assert!(held.0 > 0 && held.1 > 0 && held.2 == 1, "{held:?}");
    let (f2, seen) = (feed.clone(), Arc::new(Mutex::new(None)));
    let s2 = seen.clone();
    fault::hook("feed-object", move || {
        f2.release("f", &pin);
        *s2.lock().unwrap() = Some(f2.charged());
    });
    assert!(matches!(
        feed.object("f", &pin, &root),
        Err(FeedError::Expired)
    ));
    assert_eq!(
        seen.lock().unwrap().unwrap(),
        held,
        "the read still owns it"
    );
    assert_eq!(feed.charged(), (0, 0, 0));
}

#[test]
fn quotas_refuse_before_pinning() {
    let mut fx = Fx::new();
    for i in 0..5 {
        fx.write(&format!("{i}"), b"x");
    }
    let feed = fx.feed(Limits {
        pins_per_peer: 1,
        ..limits()
    });
    let pin = feed.snapshot("f").unwrap().header.pin;
    assert!(matches!(feed.snapshot("f"), Err(FeedError::Busy(_))));
    feed.snapshot("g").unwrap();
    feed.release("f", &pin);
    feed.snapshot("f").unwrap();
    let too_large = |l: Limits| {
        let r = fx.feed(l).snapshot("f");
        assert!(matches!(r, Err(FeedError::TooLarge(_))), "{r:?}");
    };
    too_large(Limits {
        commit_effects: 4,
        ..limits()
    });
    too_large(Limits {
        commit_parts: 2,
        ..limits()
    });
    too_large(Limits {
        closure_ids: 2,
        ..limits()
    });
    too_large(Limits {
        pin_bytes: 100,
        ..limits()
    });
    // Room for one pin's bytes: a second, sharing the same objects but
    // with its own pages, waits.
    let one = fx.feed(limits());
    one.snapshot("f").unwrap();
    let need = one.charged().0;
    let feed = fx.feed(Limits {
        pin_bytes: need + need / 4,
        ..limits()
    });
    feed.snapshot("f").unwrap();
    assert!(matches!(feed.snapshot("f"), Err(FeedError::Busy(_))));
    // Backing bytes: none fit, so nothing is captured.
    let feed = fx.feed(Limits {
        segment_bytes: 10,
        ..limits()
    });
    assert!(matches!(feed.snapshot("f"), Err(FeedError::Busy(_))));
    assert_eq!(feed.charged(), (0, 0, 0));
    let clock: Clock = Arc::new(|| 0);
    for bad in [
        Limits {
            part_effects: 257,
            ..limits()
        },
        Limits {
            generations: 0,
            ..limits()
        },
        Limits {
            segment_bytes: 0,
            ..limits()
        },
    ] {
        assert!(Feed::new(&fx.folder, "p", "v", bad, clock.clone()).is_err());
    }
    for name in ["", ".", "..", "a/b", "ä", &"n".repeat(129)] {
        assert!(Feed::new(&fx.folder, name, "v", limits(), clock.clone()).is_err());
    }
}

#[test]
fn distinct_generations_and_acquisitions_are_bounded() {
    let mut fx = Fx::new();
    fx.write("a", b"1");
    let feed = Arc::new(fx.feed(Limits {
        generations: 1,
        pending: 1,
        ..limits()
    }));
    let f = feed.snapshot("f").unwrap().header.pin;
    let g = feed.snapshot("g").unwrap().header.pin;
    fx.write("a", b"2");
    assert!(
        matches!(feed.snapshot("f"), Err(FeedError::Busy(_))),
        "a second generation"
    );
    feed.release("f", &f);
    feed.release("g", &g);
    let (f2, seen) = (feed.clone(), Arc::new(Mutex::new(Vec::new())));
    let s2 = seen.clone();
    fault::hook("feed-acquire", move || {
        s2.lock().unwrap().push(f2.snapshot("h").map(|_| ()));
    });
    assert!(feed.snapshot("f").is_ok());
    assert!(matches!(seen.lock().unwrap()[0], Err(FeedError::Busy(_))));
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
    let mismatch = GapReason::RootMismatch {
        seq: cursor.seq,
        expected_root: forged.root,
        actual_root: cursor.root,
    };
    assert!(matches!(refused(&forged), FeedError::Gap(r) if r == mismatch));
    let future = Cursor {
        seq: cursor.seq + 5,
        ..cursor.clone()
    };
    let ahead = GapReason::FutureSeq {
        latest_seq: cursor.seq,
        requested_seq: cursor.seq + 5,
    };
    assert!(matches!(refused(&future), FeedError::Gap(r) if r == ahead));
    let old_epoch = Cursor {
        epoch: [0; 16],
        ..cursor.clone()
    };
    let FeedError::EpochChanged { expected, actual } = refused(&old_epoch) else {
        panic!()
    };
    assert_eq!((expected, actual), ([0; 16], cursor.epoch));
    // Garbage collection drops the records before the head.
    let old = cursor.clone();
    fx.write("a", b"y");
    gc(&fx.folder, now_secs() + 31 * DAY).unwrap();
    assert!(matches!(
        refused(&old),
        FeedError::Gap(GapReason::Retention { requested_seq, .. }) if requested_seq == old.seq
    ));
    drop(feed);
    drop(fx.folder);
    Folder::reset_feed(fx.tmp.path()).unwrap();
    fx.folder = Folder::open_unsynced(fx.tmp.path()).unwrap();
    fx.folder.enable_feed().unwrap();
    let feed = fx.feed(limits());
    assert!(matches!(
        feed.changes("f", &old).unwrap_err(),
        FeedError::EpochChanged { .. }
    ));
}

#[test]
fn a_pin_keeps_its_generation_through_garbage_collection() {
    let mut fx = Fx::new();
    fx.write("a.bin", b"old content");
    let feed = fx.feed(limits());
    let snap = feed.snapshot("f").unwrap();
    let root = content(&feed, &snap);
    let stored = fx.folder.store.get(&root).unwrap();
    fx.write("a.bin", b"new content");
    let r = gc(&fx.folder, now_secs() + 31 * DAY).unwrap();
    assert!(r.removed > 0);
    assert!(!fx.folder.store.has(&root).unwrap(), "collected");
    assert_eq!(feed.object("f", &snap.header.pin, &root).unwrap(), stored);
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
        let page = f2.snapshot("f").unwrap();
        let root = content(&f2, &page);
        let got = f2.object("f", &page.header.pin, &root).map(|_| ());
        s2.lock().unwrap().push(got);
    });
    gc(&fx.folder, now_secs() + 31 * DAY).unwrap();
    let seen = seen.lock().unwrap();
    assert!(matches!(
        seen[0],
        Err(FeedError::Gap(GapReason::Retention { .. }))
    ));
    assert!(seen[1].is_ok());
    drop(seen);
    let page = feed.snapshot("f").unwrap();
    let root = content(&feed, &page);
    let stored = fx.folder.store.get(&root).unwrap();
    assert_eq!(feed.object("f", &page.header.pin, &root).unwrap(), stored);
}

#[test]
fn notices_are_hints_and_an_overflow_asks_for_a_replay() {
    let mut fx = Fx::new();
    let feed = fx.feed(Limits {
        subscribers_per_peer: 1,
        ..limits()
    });
    let a = feed.subscribe("f").unwrap();
    assert!(matches!(feed.subscribe("f"), Err(FeedError::Busy(_))));
    let b = feed.subscribe("g").unwrap();
    assert!(matches!(feed.subscribe("h"), Err(FeedError::Busy(_))));
    drop(b);
    let _b = feed.subscribe("h").unwrap();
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

#[test]
fn a_move_onto_old_history_is_witnessed_by_its_join_alone() {
    let mut fx = Fx::new();
    fx.write("a.md", b"moving\n");
    fx.write("b.md", b"was here\n");
    fx.remove("b.md");
    let feed = fx.feed(Limits {
        part_effects: 8,
        ..limits()
    });
    let mut replica = Replica::default();
    let cursor = replica.take(&feed, feed.snapshot("f").unwrap());
    let before = fx.manifest();
    move_path(&mut fx.folder, &fx.ws, "a.md", "b.md").unwrap();
    let Changes::Commit(page) = feed.changes("f", &cursor).unwrap() else {
        panic!("a commit");
    };
    let [m] = &page.moves[..] else {
        panic!("{:?}", page.moves)
    };
    assert_eq!((m.from.as_str(), m.to.as_str()), ("a.md", "b.md"));
    let pin = &page.header.pin;
    let to = Record::decode(&feed.object("f", pin, &m.to_version).unwrap()).unwrap();
    let join = Record::decode(&feed.object("f", pin, &to.parents[0]).unwrap()).unwrap();
    assert!(join.is_merge() && join.parents.contains(&before["a.md"].version));
    // Nothing further back is admitted.
    assert!(matches!(
        feed.object("f", pin, &before["b.md"].version),
        Err(FeedError::NotInPin)
    ));
    replica.take(&feed, *page);
    assert_eq!(replica.0, fx.manifest());
}

/// A store that records the largest object read and the bytes read, in
/// itself and in every view of it.
struct Recording(Arc<dyn ObjectStore>, Arc<Mutex<(u64, u64)>>);

impl ObjectStore for Recording {
    fn read_view_within(
        &self,
        max: u64,
    ) -> crate::error::Result<Option<(Arc<dyn ObjectStore>, u64)>> {
        let view = self.0.read_view_within(max)?;
        Ok(view.map(|(v, n)| {
            (
                Arc::new(Recording(v, self.1.clone())) as Arc<dyn ObjectStore>,
                n,
            )
        }))
    }
    fn has(&self, id: &Hash) -> crate::error::Result<bool> {
        self.0.has(id)
    }
    fn size(&self, id: &Hash) -> crate::error::Result<u64> {
        self.0.size(id)
    }
    fn get(&self, id: &Hash) -> crate::error::Result<Vec<u8>> {
        let b = self.0.get(id)?;
        let mut r = self.1.lock().unwrap();
        r.0 = r.0.max(b.len() as u64);
        r.1 += b.len() as u64;
        Ok(b)
    }
    fn put(&self, b: &[u8]) -> crate::error::Result<Hash> {
        self.0.put(b)
    }
    fn put_known(&self, id: &Hash, b: &[u8]) -> crate::error::Result<()> {
        self.0.put_known(id, b)
    }
    fn remove(&self, id: &Hash) -> crate::error::Result<()> {
        self.0.remove(id)
    }
    fn ids(&self) -> crate::error::Result<Vec<Hash>> {
        self.0.ids()
    }
}

#[test]
fn acquisition_reads_nothing_beyond_its_bounds() {
    let mut fx = Fx::new();
    fx.write("big", &vec![7; 200_000]);
    for i in 0..300 {
        fs::write(fx.tmp.path().join(format!("f{i:03}")), format!("{i}")).unwrap();
    }
    fx.scan();
    let seen = Arc::new(Mutex::new((0, 0)));
    fx.folder.store = Arc::new(Recording(fx.folder.store.clone(), seen.clone()));
    let refused = |l: Limits| {
        *seen.lock().unwrap() = (0, 0);
        let feed = fx.feed(l);
        let r = feed.snapshot("f");
        assert!(matches!(r, Err(FeedError::TooLarge(_))), "{r:?}");
        assert_eq!(feed.charged(), (0, 0, 0), "nothing kept");
        *seen.lock().unwrap()
    };
    let (largest, _) = refused(Limits {
        object_bytes: 200,
        ..limits()
    });
    assert!(largest <= 200, "read an object of {largest} bytes");
    let (_, read) = refused(Limits {
        read_bytes: 5000,
        ..limits()
    });
    assert!(read <= 5000, "read {read} bytes");
    let (_, read) = refused(Limits {
        pin_bytes: 5000,
        ..limits()
    });
    assert!(read <= 5000, "read {read} bytes");
    refused(Limits {
        commit_parts: 3,
        part_effects: 1,
        ..limits()
    });
    let feed = fx.feed(Limits {
        commit_parts: 151,
        ..limits()
    });
    let page = feed.snapshot("f").unwrap();
    assert_eq!(page.header.parts, 151);
}

#[test]
fn a_move_that_cannot_share_a_page_with_its_destination_is_left_out() {
    let mut fx = Fx::new();
    fx.write("a.md", b"x");
    let feed = fx.feed(Limits {
        part_effects: 1,
        ..limits()
    });
    let mut replica = Replica::default();
    let cursor = replica.take(&feed, feed.snapshot("f").unwrap());
    move_path(&mut fx.folder, &fx.ws, "a.md", "b.md").unwrap();
    let Changes::Commit(page) = feed.changes("f", &cursor).unwrap() else {
        panic!()
    };
    assert_eq!(page.header.parts, 2);
    let second = feed.part("f", &page.header.pin, 1).unwrap();
    assert!(page.moves.is_empty() && second.moves.is_empty());
    replica.take(&feed, *page);
    assert_eq!(replica.0, fx.manifest());
}

#[test]
fn page_frames_are_bounded_before_they_are_read() {
    let mut fx = Fx::new();
    for i in 0..3 {
        fx.write(&format!("{i}"), b"x");
    }
    let feed = fx.feed(Limits {
        part_effects: 3,
        ..limits()
    });
    let page = feed.snapshot("f").unwrap();
    let bytes = page.encode();
    assert_eq!(Page::decode_within(&bytes, bytes.len(), 3).unwrap(), page);
    assert!(Page::decode_within(&bytes, bytes.len() - 1, 3).is_err());
    assert!(Page::decode_within(&bytes, bytes.len(), 2).is_err());
    assert!(Page::decode(&vec![0; MAX_PART_BYTES + 1]).is_err());
    // A count past the ceiling is refused before anything is read.
    let at = bytes.len() - 4 - page.patches.iter().map(page_patch_len).sum::<usize>() - 4;
    let mut many = bytes.clone();
    many[at..at + 4].copy_from_slice(&(MAX_PART_EFFECTS as u32 + 1).to_le_bytes());
    assert!(matches!(Page::decode(&many), Err(Error::Invalid(m)) if m.contains("patches")));
    let mut empty = page.clone();
    empty.header.parts = 2;
    empty.patches.clear();
    assert!(
        Page::decode(&empty.encode()).is_err(),
        "an empty page of two"
    );
}

#[test]
fn a_pin_expiring_while_a_page_is_made_is_never_served() {
    let mut fx = Fx::new();
    for i in 0..3 {
        fx.write(&format!("{i}"), b"x");
    }
    let feed = fx.feed(limits());
    let now = fx.now.clone();
    fault::hook("feed-pin", move || {
        now.fetch_add(1000, Ordering::SeqCst);
    });
    assert!(matches!(feed.snapshot("f"), Err(FeedError::Expired)));
    assert_eq!(feed.charged(), (0, 0, 0));
    let page = feed.snapshot("f").unwrap();
    let now = fx.now.clone();
    fault::hook("feed-page", move || {
        now.fetch_add(1000, Ordering::SeqCst);
    });
    assert!(matches!(
        feed.part("f", &page.header.pin, 1),
        Err(FeedError::Expired)
    ));
}

#[test]
fn a_pinned_view_is_charged_what_it_holds_through_later_writes() {
    let mut fx = Fx::new();
    fx.write("a.bin", b"old content");
    let feed = fx.feed(limits());
    let snap = feed.snapshot("f").unwrap();
    let (_, backing, _) = feed.charged();
    let held: u64 = fs::read_dir(fx.tmp.path().join(".kide/objects"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".seg"))
        .map(|e| e.metadata().unwrap().len())
        .sum();
    assert_eq!(backing, held, "every segment, whole");
    fx.write("a.bin", &vec![1; 100_000]);
    gc(&fx.folder, now_secs() + 31 * DAY).unwrap();
    assert_eq!(feed.charged().1, backing);
    let root = content(&feed, &snap);
    assert!(feed.object("f", &snap.header.pin, &root).is_ok());
}

#[test]
fn working_bytes_are_reserved_before_they_are_held() {
    let mut fx = Fx::new();
    let long = "d".repeat(200);
    // Kept, so that removing the others is not a mass deletion.
    for i in 0..110 {
        fs::write(fx.tmp.path().join(format!("k{i}")), b"k").unwrap();
    }
    for i in 0..100 {
        let p = fx.tmp.path().join(format!("{long}{i:03}"));
        fs::write(p, format!("{i}")).unwrap();
    }
    fx.scan();
    let wide = Limits {
        part_effects: 256,
        ..limits()
    };
    let mut replica = Replica::default();
    let feed = fx.feed(wide.clone());
    let cursor = replica.take(&feed, feed.snapshot("f").unwrap());
    for i in 0..100 {
        fs::remove_file(fx.tmp.path().join(format!("{long}{i:03}"))).unwrap();
    }
    fx.scan();
    let seen = Arc::new(Mutex::new((0, 0)));
    fx.folder.store = Arc::new(Recording(fx.folder.store.clone(), seen.clone()));
    let read = |scratch: u64| {
        *seen.lock().unwrap() = (0, 0);
        let feed = fx.feed(Limits {
            scratch_bytes: scratch,
            ..wide.clone()
        });
        let r = feed.changes("f", &cursor).map(|_| ());
        (r, seen.lock().unwrap().1)
    };
    // Each tombstone kept to witness a move holds its path.
    let (r, small) = read(1000);
    assert!(matches!(r, Err(FeedError::TooLarge(_))), "{r:?}");
    let (r, whole) = read(1 << 20);
    r.unwrap();
    assert!(
        small < whole / 2,
        "stopped early: {small} of {whole} bytes read"
    );
    // Walking a snapshot holds each entry's version.
    let feed = fx.feed(Limits {
        scratch_bytes: 32,
        ..limits()
    });
    fx.write("a", b"1");
    fx.write("b", b"2");
    assert!(matches!(feed.snapshot("f"), Err(FeedError::TooLarge(_))));
}

#[test]
fn a_feed_behind_head_never_says_up_to_date() {
    let mut fx = Fx::new();
    fx.write("a.md", b"a\n");
    let feed = fx.feed(limits());
    let first = feed.snapshot("f").unwrap();
    let mut replica = Replica::default();
    let mut cursor = replica.take(&feed, first);
    let unavailable =
        |r: FeedResult<Changes>| matches!(r, Err(FeedError::Failed(Error::Unavailable(_))));
    // HEAD moves on, and recording it fails: after the first write, and
    // after the second (before it too for HEAD's directory; an append that
    // failed to sync is made durable and kept when the log is reopened).
    for (point, times) in [("head-dir", 3), ("feed-append", 2)] {
        let sub = feed.subscribe("f").unwrap();
        fault::arm(point, times);
        fx.write("a.md", format!("{point}\n").as_bytes());
        assert!(
            fx.folder.feed_problem().is_some(),
            "{point}: the write succeeded"
        );
        assert_eq!(sub.wait(Duration::ZERO), Notice::Resync, "{point}");
        assert!(
            unavailable(feed.changes("f", &cursor)),
            "{point}: not UpToDate"
        );
        assert!(matches!(
            feed.snapshot("f"),
            Err(FeedError::Failed(Error::Unavailable(_)))
        ));
        assert!(matches!(
            feed.subscribe("f"),
            Err(FeedError::Failed(Error::Unavailable(_)))
        ));
        let fresh = fx.feed(limits());
        assert!(
            unavailable(fresh.changes("f", &cursor)),
            "{point}: a new handle too"
        );
        fx.write("b.md", point.as_bytes());
        assert!(
            unavailable(feed.changes("f", &cursor)),
            "{point}: still behind"
        );
        // The next publication records: the feed catches up to HEAD.
        fx.write("c.md", point.as_bytes());
        assert!(fx.folder.feed_problem().is_none(), "{point}");
        let sub = feed.subscribe("f").unwrap();
        cursor = replica.follow(&feed, cursor);
        assert_eq!(cursor.root, fx.folder.head, "{point}: caught up to HEAD");
        assert_eq!(replica.0, fx.manifest());
        fx.write("d.md", point.as_bytes());
        assert!(matches!(sub.wait(Duration::ZERO), Notice::Published(_)));
        cursor = replica.follow(&feed, cursor);
    }
}

#[test]
fn a_subscription_never_outlives_a_fence_it_raced() {
    let fx = Fx::new();
    let feed = fx.feed(limits());
    let shared = fx.folder.feed().unwrap().clone();
    // A failed publication fences the feed just before the subscription
    // checks and registers: it is refused.
    let s = shared.clone();
    fault::hook("feed-subscribe", move || s.fence("injected".into()));
    assert!(matches!(
        feed.subscribe("f"),
        Err(FeedError::Failed(Error::Unavailable(_)))
    ));
    shared.unfence();
    // Just after it registered: it is ended, so its follower replays.
    let s = shared.clone();
    fault::hook("feed-subscribed", move || s.fence("injected".into()));
    let sub = feed.subscribe("f").unwrap();
    assert_eq!(sub.wait(Duration::ZERO), Notice::Resync);
}
