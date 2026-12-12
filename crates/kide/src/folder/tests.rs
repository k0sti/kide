use super::*;
use crate::conformance::TempDir;
use crate::load::read_manifest;

#[test]
fn init_then_open() {
    let tmp = TempDir::new("folder");
    Folder::init(tmp.path()).unwrap();
    let kide = tmp.path().join(".kide");
    for p in [
        "config", "format", "HEAD", "index", "roots", "lock", "objects", "staging", "trash",
    ] {
        assert!(kide.join(p).exists(), "{p}");
    }
    let f = Folder::open(tmp.path()).unwrap();
    assert_eq!(f.config, Config::default());
    assert!(f.index.0.is_empty());
    assert!(
        read_manifest(&*f.store, &f.head).unwrap().is_empty(),
        "HEAD is stored"
    );
    assert!(f.roots().unwrap().is_empty());
}

#[test]
fn init_twice_and_open_without_init_are_refused() {
    let tmp = TempDir::new("folder");
    assert!(matches!(Folder::open(tmp.path()), Err(Error::Invalid(_))));
    Folder::init(tmp.path()).unwrap();
    assert!(matches!(Folder::init(tmp.path()), Err(Error::Invalid(_))));
}

#[test]
fn the_lock_is_exclusive_and_reading_needs_none() {
    let tmp = TempDir::new("folder");
    Folder::init(tmp.path()).unwrap();
    let first = Folder::open(tmp.path()).unwrap();
    assert!(matches!(
        Folder::open(tmp.path()),
        Err(Error::Unavailable(_))
    ));
    let mut ro = Folder::open_read_only(tmp.path()).unwrap();
    assert_eq!(ro.head, first.head);
    assert!(matches!(ro.set_head(Hash([1; 32])), Err(Error::Invalid(_))));
    drop(first);
    Folder::open(tmp.path()).unwrap();
}

#[test]
#[cfg(unix)]
fn dropping_unlocks_while_an_inherited_descriptor_is_open() {
    let tmp = TempDir::new("folder");
    Folder::init(tmp.path()).unwrap();
    let first = Folder::open_unsynced(tmp.path()).unwrap();
    // dup and fork share the same open file description. Keeping a duplicate
    // alive reproduces a child between fork and exec without a timing race.
    let inherited = first.lock.as_ref().unwrap().try_clone().unwrap();
    assert!(matches!(
        Folder::open_unsynced(tmp.path()),
        Err(Error::Unavailable(_))
    ));
    drop(first);
    let reopened = Folder::open_unsynced(tmp.path()).unwrap();
    drop(inherited);
    assert!(matches!(
        Folder::open_unsynced(tmp.path()),
        Err(Error::Unavailable(_))
    ));
    drop(reopened);
    Folder::open_unsynced(tmp.path()).unwrap();
}

#[test]
fn head_is_rewritten_and_the_old_root_retained() {
    let tmp = TempDir::new("folder");
    Folder::init(tmp.path()).unwrap();
    let mut f = Folder::open_unsynced(tmp.path()).unwrap();
    let first = f.head;
    f.set_head(Hash([7; 32])).unwrap();
    drop(f);
    let f = Folder::open_unsynced(tmp.path()).unwrap();
    assert_eq!(f.head, Hash([7; 32]));
    let roots = f.roots().unwrap();
    assert_eq!(roots.iter().map(|r| r.1).collect::<Vec<_>>(), [first]);
    assert!(roots[0].0 > 1_700_000_000);
    let names: Vec<_> = fs::read_dir(f.kide())
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert!(
        !names
            .iter()
            .any(|n| n.to_string_lossy().ends_with(".kide-tmp"))
    );
}

#[test]
fn bad_config_is_invalid() {
    let tmp = TempDir::new("folder");
    Folder::init(tmp.path()).unwrap();
    fs::write(tmp.path().join(".kide/config"), "colour = blue\n").unwrap();
    assert!(matches!(Folder::open(tmp.path()), Err(Error::Invalid(_))));
}

#[test]
fn a_folder_of_another_format_is_incompatible() {
    let tmp = TempDir::new("folder");
    Folder::init(tmp.path()).unwrap();
    let format = tmp.path().join(".kide/format");
    assert_eq!(fs::read_to_string(&format).unwrap(), format!("{FORMAT}\n"));
    fs::write(&format, "9\n").unwrap();
    let r = Folder::open(tmp.path());
    assert!(matches!(r, Err(Error::Incompatible(m)) if m.contains("format 9")));
    fs::remove_file(&format).unwrap();
    assert!(matches!(
        Folder::open_read_only(tmp.path()),
        Err(Error::Incompatible(_))
    ));
    assert!(matches!(
        Folder::open(tmp.path()),
        Err(Error::Incompatible(_))
    ));
    assert!(
        !format.exists(),
        "missing markers are never inferred or migrated"
    );
}

/// A writable folder with its feed enabled.
fn with_feed(tmp: &TempDir) -> Folder {
    Folder::init(tmp.path()).unwrap();
    let mut f = Folder::open_unsynced(tmp.path()).unwrap();
    f.enable_feed().unwrap();
    f
}

#[test]
fn a_folder_without_a_feed_never_makes_one() {
    let tmp = TempDir::new("folder");
    Folder::init(tmp.path()).unwrap();
    let feed = tmp.path().join(".kide/feed");
    let mut f = Folder::open_unsynced(tmp.path()).unwrap();
    let head = f.head;
    f.set_head(head).unwrap();
    drop(f);
    let f = Folder::open_unsynced(tmp.path()).unwrap();
    crate::folder::gc::gc(&f, crate::time::now_secs() + 40 * 86_400).unwrap();
    assert!(f.feed().is_none() && f.feed_problem().is_none());
    assert!(
        !feed.exists(),
        "opening, writing, reopening and GC made none"
    );
}

#[test]
fn every_publication_is_recorded_in_the_feed_once() {
    let tmp = TempDir::new("folder");
    let mut f = with_feed(&tmp);
    let empty = f.head;
    let epoch = f.feed().unwrap().log().epoch;
    assert_eq!(
        f.feed().unwrap().log().last(),
        Some((0, empty)),
        "on enabling"
    );
    f.set_head(Hash([7; 32])).unwrap();
    f.set_head(Hash([7; 32])).unwrap();
    f.set_head(Hash([8; 32])).unwrap();
    assert_eq!(f.feed().unwrap().log().last(), Some((2, Hash([8; 32]))));
    assert!(Folder::open_read_only(tmp.path()).unwrap().feed().is_none());
    drop(f);
    let mut f = Folder::open_unsynced(tmp.path()).unwrap();
    let log = f.feed().unwrap().log().clone();
    assert_eq!((log.epoch, log.first, log.roots.len()), (epoch, 0, 3));
    f.enable_feed().unwrap();
    assert_eq!(
        f.feed().unwrap().log().epoch,
        epoch,
        "enabling again changes nothing"
    );
}

#[test]
fn a_head_written_without_its_record_is_recorded_on_opening() {
    let tmp = TempDir::new("folder");
    let mut f = with_feed(&tmp);
    f.set_head(Hash([7; 32])).unwrap();
    let epoch = f.feed().unwrap().log().epoch;
    drop(f);
    // A crash between HEAD and its record: the record is torn or absent.
    let feed = tmp.path().join(".kide/feed");
    let text = fs::read_to_string(&feed).unwrap();
    let torn = &text[..text.len() - 10];
    for cut in [torn, &text[..text.rfind("\n1 ").unwrap() + 1]] {
        fs::write(&feed, cut).unwrap();
        let f = Folder::open_unsynced(tmp.path()).unwrap();
        let log = f.feed().unwrap().log().clone();
        assert_eq!((log.epoch, log.last()), (epoch, Some((1, Hash([7; 32])))));
    }
}

#[test]
fn a_failed_record_never_fails_the_publication() {
    let tmp = TempDir::new("folder");
    let mut f = with_feed(&tmp);
    let feed = tmp.path().join(".kide/feed");
    let aside = tmp.path().join(".kide/feed-aside");
    let (b, c) = (Hash([7; 32]), Hash([8; 32]));
    let fail = || {
        fs::rename(&feed, &aside).unwrap();
        fs::create_dir(&feed).unwrap();
    };
    let heal = || {
        fs::remove_dir(&feed).unwrap();
        fs::rename(&aside, &feed).unwrap();
    };
    fail();
    f.set_head(b).unwrap();
    assert!(f.feed_problem().is_some(), "noted, not refused");
    heal();
    f.set_head(c).unwrap();
    assert!(f.feed_problem().is_none());
    let roots = f.feed().unwrap().log().roots.clone();
    assert_eq!(roots[1..], [b, c], "the later publication records it first");
    fail();
    f.set_head(b).unwrap();
    drop(f);
    heal();
    let f = Folder::open_unsynced(tmp.path()).unwrap();
    assert_eq!(
        f.feed().unwrap().log().last(),
        Some((3, b)),
        "recorded on opening"
    );
}

#[test]
fn a_head_not_made_durable_is_recorded_later_or_skipped() {
    use super::feed::fault;
    let tmp = TempDir::new("folder");
    let mut f = with_feed(&tmp);
    let (b, c, d) = (Hash([7; 32]), Hash([8; 32]), Hash([9; 32]));
    let last = |f: &Folder| f.feed().unwrap().state().last;
    // HEAD is renamed into place, then making its directory durable fails:
    // it is never recorded before it is durable.
    fault::arm("head-dir", 1);
    f.set_head(b).unwrap();
    assert_eq!((f.head, last(&f).unwrap().0), (b, 0));
    f.set_head(c).unwrap();
    assert_eq!(f.feed().unwrap().log().roots[1..], [b, c]);
    fault::arm("head-dir", 1);
    f.set_head(d).unwrap();
    assert_eq!(last(&f).unwrap().0, 2, "d is not durable yet");
    drop(f);
    let f = Folder::open_unsynced(tmp.path()).unwrap();
    assert_eq!(last(&f), Some((3, d)), "recorded on opening");
}

#[test]
fn a_feed_not_in_use_never_stops_the_folder() {
    let tmp = TempDir::new("folder");
    let f = with_feed(&tmp);
    let epoch = f.feed().unwrap().state().epoch;
    drop(f);
    let feed = tmp.path().join(".kide/feed");
    let big = vec![b'x'; (8 << 20) + 1];
    let bad: [(&str, &dyn Fn()); 3] = [
        ("malformed", &|| {
            fs::write(&feed, "kide-feed nonsense\n").unwrap()
        }),
        ("oversized", &|| fs::write(&feed, &big).unwrap()),
        ("unreadable", &|| fs::create_dir(&feed).unwrap()),
    ];
    for (what, make) in bad {
        let _ = fs::remove_file(&feed);
        let _ = fs::remove_dir(&feed);
        make();
        let mut f = Folder::open_unsynced(tmp.path()).unwrap();
        assert!(f.feed().is_none() && f.feed_problem().is_some(), "{what}");
        f.set_head(Hash([7; 32])).unwrap();
        drop(f);
        let mut f = Folder::open_unsynced(tmp.path()).unwrap();
        assert!(matches!(f.enable_feed(), Err(Error::Refused(_))), "{what}");
        let clock: crate::folder::feed::Clock = std::sync::Arc::new(|| 0);
        let limits = crate::folder::feed::Limits {
            pins: 1,
            pins_per_peer: 1,
            generations: 1,
            pending: 1,
            pin_bytes: 1,
            segment_bytes: 1,
            closure_ids: 1,
            commit_effects: 1,
            commit_parts: 1,
            part_effects: 1,
            part_bytes: 16 << 10,
            object_bytes: 1,
            read_bytes: 1,
            scratch_bytes: 1,
            ttl_ms: 1,
            subscribers: 1,
            subscribers_per_peer: 1,
            notices: 1,
        };
        let r = crate::folder::feed::Feed::new(&f, "p", "v", limits, clock);
        assert!(matches!(r, Err(Error::Refused(_))), "{what}");
    }
    // The evidence is kept until reset; enabling then starts a new epoch.
    let aside = Folder::reset_feed(tmp.path()).unwrap().unwrap();
    assert!(aside.is_dir());
    let mut f = Folder::open_unsynced(tmp.path()).unwrap();
    assert!(
        f.feed().is_none() && f.feed_problem().is_none(),
        "reset disables it"
    );
    f.enable_feed().unwrap();
    assert_ne!(f.feed().unwrap().state().epoch, epoch);
    assert!(matches!(
        Folder::reset_feed(tmp.path()),
        Err(Error::Unavailable(_))
    ));
}

#[test]
fn the_feed_keeps_a_bounded_number_of_records() {
    use super::feed::log::MAX_RECORDS;
    let tmp = TempDir::new("folder");
    let mut f = with_feed(&tmp);
    for i in 0..3 * MAX_RECORDS as u8 {
        f.set_head(Hash([i + 1; 32])).unwrap();
    }
    let log = f.feed().unwrap().log().clone();
    assert!(log.roots.len() <= MAX_RECORDS);
    assert_eq!(log.last().unwrap().0, 3 * MAX_RECORDS as u64);
    drop(f);
    let f = Folder::open_unsynced(tmp.path()).unwrap();
    assert_eq!(f.feed().unwrap().log().clone(), log);
}

/// What the feed costs a publication, synced, and how its file grows.
/// Prints its figures; `KIDE_FULL=1` only.
#[test]
fn the_feed_cost_is_measured() {
    if std::env::var_os("KIDE_FULL").is_none() {
        return;
    }
    let n = 300u32;
    for enabled in [false, true] {
        let tmp = TempDir::new("folder-cost");
        Folder::init(tmp.path()).unwrap();
        let mut f = Folder::open(tmp.path()).unwrap();
        if enabled {
            f.enable_feed().unwrap();
        }
        let start = std::time::Instant::now();
        for i in 0..n {
            let mut b = [0; 32];
            b[..4].copy_from_slice(&i.to_le_bytes());
            f.set_head(Hash(b)).unwrap();
        }
        let per = start.elapsed() / n;
        let bytes = fs::metadata(tmp.path().join(".kide/feed")).map_or(0, |m| m.len());
        let open = std::time::Instant::now();
        drop(f);
        drop(Folder::open(tmp.path()).unwrap());
        eprintln!(
            "feed {enabled}: {per:?} per publication, feed file {bytes} bytes after {n}, reopening {:?}",
            open.elapsed()
        );
    }
}
