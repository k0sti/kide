use super::*;
use crate::conformance::TempDir;

fn root(i: u8) -> Hash {
    Hash([i; 32])
}

fn feed(tmp: &TempDir) -> PathBuf {
    tmp.path().join("feed")
}

/// The names in the directory other than `feed`.
fn others(tmp: &TempDir) -> Vec<String> {
    let names = fs::read_dir(tmp.path()).unwrap().flatten();
    let names = names.map(|e| e.file_name().to_string_lossy().into_owned());
    names.filter(|n| n != "feed").collect()
}

#[test]
fn records_survive_reopening_and_repeats_are_not_recorded() {
    let tmp = TempDir::new("feed");
    let mut log = Log::open(&feed(&tmp), false).unwrap();
    assert_eq!(log.last(), None);
    assert_eq!(log.record(root(1)).unwrap(), 0);
    assert_eq!(log.record(root(1)).unwrap(), 0, "unchanged");
    assert_eq!(log.record(root(2)).unwrap(), 1);
    assert_eq!(log.record(root(1)).unwrap(), 2, "a root may return");
    let again = Log::open(&feed(&tmp), false).unwrap();
    assert_eq!(again, log);
    assert_eq!(again.root(1), Some(root(2)));
    assert_eq!(again.root(3), None);
    assert!(others(&tmp).is_empty());
}

#[test]
fn a_torn_last_line_is_cut_and_the_epoch_kept() {
    let tmp = TempDir::new("feed");
    let mut log = Log::open(&feed(&tmp), false).unwrap();
    log.record(root(1)).unwrap();
    let whole = fs::read(feed(&tmp)).unwrap();
    for torn in [&b"1 0202"[..], b"1 ", b"1"] {
        let mut bytes = whole.clone();
        bytes.extend(torn);
        fs::write(feed(&tmp), bytes).unwrap();
        let mut again = Log::open(&feed(&tmp), false).unwrap();
        assert_eq!((again.epoch, again.last()), (log.epoch, Some((0, root(1)))));
        again.record(root(3)).unwrap();
        assert_eq!(
            Log::open(&feed(&tmp), false).unwrap().root(1),
            Some(root(3))
        );
        fs::write(feed(&tmp), &whole).unwrap();
    }
}

#[test]
fn a_malformed_feed_is_kept_aside_and_a_new_epoch_starts() {
    let tmp = TempDir::new("feed");
    let mut log = Log::open(&feed(&tmp), false).unwrap();
    log.record(root(1)).unwrap();
    log.record(root(2)).unwrap();
    let text = fs::read_to_string(feed(&tmp)).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let swapped = format!("{}\n{}\n{}\n", lines[0], lines[2], lines[1]);
    let other_root = lines[2].replace(&root(2).to_hex(), &root(3).to_hex());
    for bad in [
        text.replace(" 0101", " zz01"),
        swapped,
        format!("{}\n{}\n{other_root}\n", lines[0], lines[1]),
        text.replace(MAGIC, "kide-feeds"),
        text[..10].to_string(),
    ] {
        fs::write(feed(&tmp), &bad).unwrap();
        let fresh = Log::open(&feed(&tmp), false).unwrap();
        assert_ne!(fresh.epoch, log.epoch);
        assert_eq!(fresh.last(), None);
        let kept = others(&tmp);
        assert_eq!(kept.len(), 1, "{kept:?}");
        assert_eq!(fs::read_to_string(tmp.path().join(&kept[0])).unwrap(), bad);
        fs::remove_file(tmp.path().join(&kept[0])).unwrap();
    }
    fs::remove_file(feed(&tmp)).unwrap();
    assert_ne!(Log::open(&feed(&tmp), false).unwrap().epoch, log.epoch);
    assert!(others(&tmp).is_empty(), "a missing feed is no evidence");
}

#[test]
fn records_of_another_epoch_do_not_check() {
    let tmp = TempDir::new("feed");
    let mut a = Log::open(&feed(&tmp), false).unwrap();
    a.record(root(1)).unwrap();
    let a_text = fs::read_to_string(feed(&tmp)).unwrap();
    fs::remove_file(feed(&tmp)).unwrap();
    let b = Log::open(&feed(&tmp), false).unwrap();
    let b_header = fs::read_to_string(feed(&tmp)).unwrap();
    let a_record = a_text.lines().nth(1).unwrap();
    fs::write(feed(&tmp), format!("{b_header}{a_record}\n")).unwrap();
    let c = Log::open(&feed(&tmp), false).unwrap();
    assert_ne!(c.epoch, b.epoch);
    assert_eq!(c.last(), None);
}

#[test]
fn a_failed_append_fences_until_the_file_is_read_again() {
    let tmp = TempDir::new("feed");
    let mut log = Log::open(&feed(&tmp), false).unwrap();
    log.record(root(1)).unwrap();
    // The append fails after writing its line whole: it reached the file,
    // not the log in memory.
    let path = feed(&tmp);
    let aside = tmp.path().join("aside");
    let mut text = fs::read_to_string(&path).unwrap();
    text.push_str(&format!(
        "1 {} {}\n",
        root(2),
        check(&log.epoch, 1, &root(2))
    ));
    fs::write(&aside, &text).unwrap();
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(log.record(root(2)).is_err());
    assert_eq!(log.last(), Some((0, root(1))), "not acknowledged");
    fs::remove_dir(&path).unwrap();
    fs::rename(&aside, &path).unwrap();
    assert_eq!(log.record(root(2)).unwrap(), 1, "read, not appended again");
    assert_eq!(log.record(root(3)).unwrap(), 2);
    let again = Log::open(&path, false).unwrap();
    assert_eq!(again.roots, [root(1), root(2), root(3)]);
}

#[test]
fn retaining_drops_the_oldest_records_only() {
    let tmp = TempDir::new("feed");
    let mut log = Log::open(&feed(&tmp), false).unwrap();
    for i in 1..=5 {
        log.record(root(i)).unwrap();
    }
    // Root 2 is gone, so 1 and 2 go although 1 is kept elsewhere.
    let keep = |r: &Hash| *r != root(2);
    assert_eq!(log.retain(&keep).unwrap(), 2);
    assert_eq!((log.first, log.last()), (2, Some((4, root(5)))));
    assert_eq!(Log::open(&feed(&tmp), false).unwrap(), log);
    assert_eq!(log.root(1), None);
    assert_eq!(log.record(root(6)).unwrap(), 5);
    assert_eq!(log.retain(&|_| false).unwrap(), 4);
    assert_eq!((log.first, log.last()), (6, None));
    assert_eq!(log.record(root(7)).unwrap(), 6, "numbers are not reused");
    log.retain(&|_| false).unwrap();
    let mut again = Log::open(&feed(&tmp), false).unwrap();
    assert_eq!(again.record(root(8)).unwrap(), 7, "nor after reopening");
}
