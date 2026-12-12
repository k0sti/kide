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

#[test]
fn every_publication_is_recorded_in_the_feed_once() {
    let tmp = TempDir::new("folder");
    Folder::init(tmp.path()).unwrap();
    let mut f = Folder::open_unsynced(tmp.path()).unwrap();
    let empty = f.head;
    let epoch = f.feed().unwrap().log().epoch;
    assert_eq!(
        f.feed().unwrap().log().last(),
        Some((0, empty)),
        "on opening"
    );
    f.set_head(Hash([7; 32])).unwrap();
    f.set_head(Hash([7; 32])).unwrap();
    f.set_head(Hash([8; 32])).unwrap();
    assert_eq!(f.feed().unwrap().log().last(), Some((2, Hash([8; 32]))));
    assert!(Folder::open_read_only(tmp.path()).unwrap().feed().is_none());
    drop(f);
    let f = Folder::open_unsynced(tmp.path()).unwrap();
    let log = f.feed().unwrap().log().clone();
    assert_eq!((log.epoch, log.first, log.roots.len()), (epoch, 0, 3));
}

#[test]
fn a_head_written_without_its_record_is_recorded_on_opening() {
    let tmp = TempDir::new("folder");
    Folder::init(tmp.path()).unwrap();
    let mut f = Folder::open_unsynced(tmp.path()).unwrap();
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
fn a_failed_record_is_completed_before_the_next_head_or_on_opening() {
    let tmp = TempDir::new("folder");
    Folder::init(tmp.path()).unwrap();
    let mut f = Folder::open_unsynced(tmp.path()).unwrap();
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
    assert!(f.set_head(b).is_err(), "HEAD is written, its record is not");
    assert_eq!(f.head, b);
    heal();
    f.set_head(c).unwrap();
    let roots = f.feed().unwrap().log().roots.clone();
    assert_eq!(roots[1..], [b, c], "the later publication does not skip it");
    fail();
    assert!(f.set_head(b).is_err());
    drop(f);
    heal();
    let f = Folder::open_unsynced(tmp.path()).unwrap();
    assert_eq!(f.feed().unwrap().log().last(), Some((3, b)));
}

#[test]
fn a_head_not_made_durable_is_settled_before_the_next_head_or_on_opening() {
    use super::feed::fault;
    let tmp = TempDir::new("folder");
    Folder::init(tmp.path()).unwrap();
    let mut f = Folder::open_unsynced(tmp.path()).unwrap();
    let (b, c, d) = (Hash([7; 32]), Hash([8; 32]), Hash([9; 32]));
    let last = |f: &Folder| f.feed().unwrap().state().last;
    // HEAD is renamed into place, then making its directory durable fails.
    fault::arm("head-dir", 1);
    assert!(f.set_head(b).is_err());
    assert_eq!((f.head, last(&f)), (b, Some((0, f.roots().unwrap()[0].1))));
    // Until b is settled, nothing more is written.
    fault::arm("head-dir", 1);
    assert!(f.set_head(c).is_err(), "b cannot be settled");
    assert_eq!((f.head, last(&f).unwrap().0), (b, 0));
    f.set_head(c).unwrap();
    let roots = f.feed().unwrap().log().roots.clone();
    assert_eq!(roots[1..], [b, c]);
    fault::arm("head-dir", 1);
    assert!(f.set_head(d).is_err());
    drop(f);
    let f = Folder::open_unsynced(tmp.path()).unwrap();
    assert_eq!(last(&f), Some((3, d)), "settled on opening");
}

#[test]
fn a_malformed_feed_refuses_opening_until_reset() {
    let tmp = TempDir::new("folder");
    Folder::init(tmp.path()).unwrap();
    let f = Folder::open_unsynced(tmp.path()).unwrap();
    let epoch = f.feed().unwrap().state().epoch;
    drop(f);
    let feed = tmp.path().join(".kide/feed");
    fs::write(&feed, "kide-feed nonsense\n").unwrap();
    let r = Folder::open_unsynced(tmp.path());
    assert!(matches!(r, Err(Error::Refused(_))));
    Folder::open_read_only(tmp.path()).unwrap();
    let aside = Folder::reset_feed(tmp.path()).unwrap().unwrap();
    assert_eq!(fs::read_to_string(aside).unwrap(), "kide-feed nonsense\n");
    let f = Folder::open_unsynced(tmp.path()).unwrap();
    assert_ne!(f.feed().unwrap().state().epoch, epoch);
    assert!(matches!(
        Folder::reset_feed(tmp.path()),
        Err(Error::Unavailable(_))
    ));
}
