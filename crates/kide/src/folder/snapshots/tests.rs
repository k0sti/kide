use super::*;
use crate::auth::{PeerKey, Secret};
use crate::change::Rescan;
use crate::conformance::TempDir;
use crate::error::Error;
use crate::folder::gc::gc;
use crate::folder::net::served;
use crate::folder::pull::{Pulling, pull};
use crate::folder::scan::scan;
use crate::format::snapshot::Signed;
use crate::names::Platform;
use crate::resolve::DecisionTable;
use crate::time::now_secs;
use crate::transport::InProcess;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

pub(super) const SOON: Duration = Duration::from_millis(200);

pub(super) struct Fx {
    tmp: TempDir,
    pub share: PathBuf,
    time: u64,
}

fn key(i: u8) -> Secret {
    Secret::from_bytes(&[i; 32]).unwrap()
}

impl Fx {
    pub fn new() -> Fx {
        let tmp = TempDir::new("snapshots");
        let share = tmp.subdir();
        Folder::init(&share).unwrap();
        Fx {
            tmp,
            share,
            time: 1,
        }
    }

    fn dir(&self, files: &[(&str, &str)]) -> PathBuf {
        let dir = self.tmp.subdir();
        for (p, text) in files {
            let p = dir.join(p);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, text).unwrap();
        }
        dir
    }

    pub fn folder(&self) -> Folder {
        Folder::open_read_only(&self.share).unwrap()
    }

    pub fn set(&self) -> Snapshots {
        Snapshots::of(&self.folder()).unwrap()
    }

    /// A snapshot of `files`, signed by `by`.
    pub fn take(
        &mut self,
        files: &[(&str, &str)],
        parents: &[Hash],
        name: Option<&str>,
        by: Option<&Secret>,
    ) -> Hash {
        let r = self.request(files, parents, name, by);
        let id = r.add[0];
        assert_eq!(submit(r, SOON).unwrap(), Reply::Done);
        id
    }

    pub fn request(
        &mut self,
        files: &[(&str, &str)],
        parents: &[Hash],
        name: Option<&str>,
        by: Option<&Secret>,
    ) -> Request {
        let dir = self.dir(files);
        let mut r = Request::new(&self.share).unwrap();
        let rules = self.folder().config.rules.clone();
        self.time += 1;
        let mut s = Snapshot {
            tree: tree_of_dir(r.store(), &dir, &rules, &[]).unwrap(),
            parents: parents.to_vec(),
            name: name.map(Into::into),
            time: self.time,
            message: "m".into(),
            credits: Vec::new(),
            signed: None,
        };
        s.signed = by.map(|k| Signed {
            key: k.public(),
            sig: k.sign_id(&s.event_id(&k.public())).unwrap(),
        });
        r.add(&s).unwrap();
        r
    }

    pub fn merge(&self, a: Hash, b: Hash) -> (Vec<(String, String)>, Vec<Conflict>) {
        let (f, dir) = (self.folder(), self.tmp.subdir());
        let m = merge(&*f.store, &self.set(), &a, &b).unwrap();
        checkout(&*f.store, &m.entries, &dir, &|r| m.content.get(r).cloned()).unwrap();
        let text = |e: &crate::format::tree::TreeEntry| {
            let t = fs::read_to_string(dir.join(&e.path)).unwrap();
            (e.path.clone(), t)
        };
        (m.entries.iter().map(text).collect(), m.conflicts)
    }
}

fn texts(files: &[(&str, &str)]) -> Vec<(String, String)> {
    let own = |(a, b): &(&str, &str)| (a.to_string(), b.to_string());
    files.iter().map(own).collect()
}

fn conflicts(c: &[Conflict]) -> Vec<(&str, &str)> {
    c.iter().map(|c| (c.path.as_str(), c.kind)).collect()
}

#[test]
fn a_snapshot_is_never_on_disk_and_survives_scans_and_gc() {
    let mut fx = Fx::new();
    fs::write(fx.share.join("live"), "x").unwrap();
    let id = fx.take(&[("a", "1"), ("b/c", "2")], &[], None, None);
    let mut f = Folder::open(&fx.share).unwrap();
    let ws = f.workspace();
    let r = scan(&mut f, &ws, &mut Rescan, &Platform::LINUX).unwrap();
    assert_eq!((r.versions, r.tombstones, r.held.len()), (1, 0, 0));
    gc(&f, now_secs() + 90 * 86_400).unwrap();
    assert!(
        crate::folder::verify::verify(&*f.store, &f.head)
            .unwrap()
            .ok()
    );
    drop(f);
    let out = fx.tmp.subdir();
    let (f, set) = (fx.folder(), fx.set());
    let entries = read_tree(&*f.store, &set.all[&id].tree).unwrap();
    checkout(&*f.store, &entries, &out, &|_| None).unwrap();
    assert_eq!(fs::read_to_string(out.join("b/c")).unwrap(), "2");
    assert!(!fx.share.join(".kide/snapshots").exists());
    assert!(
        checkout(&*f.store, &entries, &out, &|_| None).is_err(),
        "not empty"
    );
}

#[test]
fn equal_files_give_equal_trees_everywhere() {
    let files = [("a", "1"), ("b/c", "2")];
    let (mut x, mut y) = (Fx::new(), Fx::new());
    y.take(&[("a", "0")], &[], None, None);
    let (a, b) = (
        x.take(&files, &[], None, None),
        y.take(&files, &[], None, None),
    );
    assert_eq!(x.set().all[&a].tree, y.set().all[&b].tree);
}

#[test]
fn snapshots_travel_with_a_pull_and_restoring_files_keeps_them() {
    let mut a = Fx::new();
    let id = a.take(&[("a", "1")], &[], Some("main"), None);
    let b = Fx::new();
    let net = InProcess::default();
    let from = a.folder();
    let head = from.head;
    net.register("a", served(from.store.clone(), move || head));
    let mut f = Folder::open(&b.share).unwrap();
    let empty = f.head;
    let ws = f.workspace();
    let with = Pulling {
        ws: &ws,
        source: &mut Rescan,
        resolver: &DecisionTable,
        transport: &net,
        platform: &Platform::LINUX,
        review: None,
    };
    pull(&mut f, with, "a").unwrap();
    assert_eq!(f.head, head);
    let head = f.head;
    let r = crate::folder::restore::restore_tree(&mut f, &ws, &empty, &head).unwrap();
    assert!(r.skipped.is_empty(), "{:?}", r.skipped);
    drop(f);
    let set = b.set();
    assert_eq!(set.find("@main", &[]).unwrap(), id);
    let store = b.folder().store.clone();
    Whole::new(&*store).tree(&set.all[&id].tree).unwrap();
}

#[test]
fn a_label_names_the_newest_and_only_what_is_trusted() {
    let mut fx = Fx::new();
    let (boss, agent) = (key(1), key(2));
    let one = fx.take(&[("a", "1")], &[], Some("main"), Some(&boss));
    let two = fx.take(&[("a", "2")], &[one], Some("main"), Some(&boss));
    // An agent's own snapshot that follows main and says it is main.
    let fake = fx.take(&[("a", "3")], &[two], Some("main"), Some(&agent));
    let by = |k: &Secret| -> Vec<PeerKey> { vec![k.public()] };
    assert_eq!(fx.set().find("@main", &[]).unwrap(), fake);
    assert_eq!(fx.set().find("@main", &by(&boss)).unwrap(), two);
    let short = &fake.to_hex()[..12];
    assert_eq!(fx.set().find(short, &[]).unwrap(), fake);
    assert!(fx.set().find(short, &by(&boss)).is_err());
    assert!(fx.set().find(&short[..11], &[]).is_err());
    let npub = crate::folder::npub::Key(boss.public());
    fs::write(
        fx.share.join(".kide/config"),
        format!("trust = main {npub}\ntrust = other {}\n", "ab".repeat(32)),
    )
    .unwrap();
    assert_eq!(fx.set().find("@main", &[]).unwrap(), two);
    assert!(fx.set().find("@main", &by(&agent)).is_err());
    // Two that do not follow each other are never guessed between.
    let side = fx.take(&[("a", "4")], &[one], Some("main"), Some(&boss));
    assert!(fx.set().find("@main", &[]).is_err());
    let mut r = Request::new(&fx.share).unwrap();
    r.drop.push(side);
    submit(r, SOON).unwrap();
    assert_eq!(fx.set().find("@main", &[]).unwrap(), two);
}

#[test]
fn an_expectation_that_fails_changes_nothing() {
    let mut fx = Fx::new();
    let one = fx.take(&[("a", "1")], &[], Some("main"), None);
    let expect = |is| {
        Some(Expect {
            label: "main".into(),
            by: Vec::new(),
            is,
        })
    };
    for (is, want) in [
        (None, Reply::Moved),
        (Some(one), Reply::Done),
        (Some(one), Reply::Moved),
    ] {
        let mut r = fx.request(&[("a", "2")], &[one], Some("main"), None);
        r.expect = expect(is);
        assert_eq!(submit(r, SOON).unwrap(), want, "{is:?}");
    }
    assert_eq!(fx.set().all.len(), 2);
    let left = fs::read_dir(fx.share.join(".kide/incoming"))
        .unwrap()
        .count();
    assert_eq!(left, 0);
}

#[test]
fn whoever_holds_the_lock_takes_the_snapshot() {
    let mut fx = Fx::new();
    let r = fx.request(&[("a", "1")], &[], None, None);
    let mut daemon = Folder::open(&fx.share).unwrap();
    let e = submit(r, SOON).unwrap_err();
    assert!(matches!(e, Error::Unavailable(_)), "nobody polls: {e}");
    assert!(!poll(&mut daemon).unwrap(), "taken back");
    let r = fx.request(&[("a", "1")], &[], None, None);
    let id = r.add[0];
    let asker = std::thread::spawn(move || submit(r, Duration::from_secs(20)));
    while !asker.is_finished() {
        poll(&mut daemon).unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(asker.join().unwrap().unwrap(), Reply::Done);
    assert!(Snapshots::of(&daemon).unwrap().all.contains_key(&id));
}

#[test]
fn fetching_brings_ancestors_within_a_budget() {
    let mut a = Fx::new();
    let one = a.take(&[("a", "1")], &[], None, None);
    let two = a.take(&[("a", "2"), ("b", &"x".repeat(5000))], &[one], None, None);
    let b = Fx::new();
    let (from, set) = (a.folder(), a.set());
    let ids = set.ordered(&set.reach([two]));
    assert_eq!(ids, [two, one]);
    for (budget, ok) in [(3000, false), (1 << 20, true)] {
        let mut r = Request::new(&b.share).unwrap();
        let known = b.folder().store.clone();
        let got = r.fetch(&*from.store, &set, &ids, &*known, budget);
        assert_eq!(got.is_ok(), ok);
        if ok {
            submit(r, SOON).unwrap();
        }
    }
    assert_eq!(b.set().all, set.all);
}

#[test]
fn a_file_that_looks_like_a_node_does_not_stand_in_for_one() {
    // The store holds an object's bytes as a file, without what it links to.
    let mut fx = Fx::new();
    let mut other = Fx::new();
    let id = other.take(&[("big", &"line\n".repeat(4000))], &[], None, None);
    let (from, set) = (other.folder(), other.set());
    let tree = read_tree(&*from.store, &set.all[&id].tree).unwrap();
    let node = from.store.get(&tree[0].root).unwrap();
    let f = Folder::open(&fx.share).unwrap();
    f.store.put(&node).unwrap();
    f.store.sync().unwrap(); // seen by the asker, who leaves out the rest
    drop(f);
    let mut r = Request::new(&fx.share).unwrap();
    r.fetch(&*from.store, &set, &[id], &*fx.folder().store, u64::MAX)
        .unwrap();
    assert!(submit(r, SOON).is_err());
    assert!(fx.set().all.is_empty());
    fx.take(&[("a", "1")], &[], None, None);
}

#[test]
fn a_rule_that_hides_a_known_file_is_noticed() {
    let mut fx = Fx::new();
    let id = fx.take(&[("a", "1"), ("out/x", "2")], &[], None, None);
    let known = read_tree(&*fx.folder().store, &fx.set().all[&id].tree).unwrap();
    let mut rules = crate::folder::rules::Rules::default();
    rules.add(false, "out").unwrap();
    let store = crate::store::MemStore::new();
    let dir = fx.dir(&[("a", "1"), ("out/x", "2")]);
    assert!(tree_of_dir(&store, &dir, &rules, &known).is_err());
    assert!(tree_of_dir(&store, &dir, &rules, &known[..1]).is_ok());
}

#[test]
fn separate_changes_merge_and_the_rest_are_conflicts() {
    let mut fx = Fx::new();
    let text = "1\n2\n3\n4\n5\n";
    let base = [
        ("both", text),
        ("clash", text),
        ("gone", "x\n"),
        ("kept", "x\n"),
        ("moved", "x\n"),
    ];
    let o = fx.take(&base, &[], None, None);
    let a = fx.take(
        &[
            ("both", "0\n2\n3\n4\n5\n"),
            ("clash", "1\n2\na\n4\n5\n"),
            ("dir", "a file\n"),
            ("kept", "x\n"),
            ("moved", "changed\n"),
            ("new", "a\n"),
        ],
        &[o],
        None,
        None,
    );
    let b = fx.take(
        &[
            ("both", "1\n2\n3\n4\n6\n"),
            ("clash", "1\n2\nb\n4\n5\n"),
            ("dir/x", "b\n"),
            ("gone", "x\n"),
            ("kept", "y\n"),
        ],
        &[o],
        None,
        None,
    );
    let (files, c) = fx.merge(a, b);
    let marked = "1\n2\n<<<<<<< ours\na\n||||||| base\n3\n=======\nb\n>>>>>>> theirs\n4\n5\n";
    let want = [
        ("both", "0\n2\n3\n4\n6\n"),
        ("clash", marked),
        ("dir/x", "b\n"),
        ("kept", "y\n"),
        ("moved", "changed\n"),
        ("new", "a\n"),
    ];
    assert_eq!(files, texts(&want));
    let want = [
        ("clash", "content"),
        ("dir", "nesting"),
        ("moved", "delete"),
    ];
    assert_eq!(conflicts(&c), want);
    assert_eq!(fx.merge(o, a).0, fx.merge(a, a).0, "what only one changed");
}

#[test]
fn several_ancestors_are_merged_first_so_nothing_removed_comes_back() {
    let mut fx = Fx::new();
    let m1 = fx.take(&[("a", "old\n"), ("m", "1\n")], &[], None, None);
    let m2 = fx.take(&[("a", "old\n"), ("m", "2\n")], &[m1], None, None);
    // Alice removes `a`; main accepts it while Alice takes in main.
    let a1 = fx.take(&[("m", "1\n")], &[m1], None, None);
    let m3 = fx.take(&[("m", "2\n")], &[m2, a1], None, None);
    let a2 = fx.take(&[("m", "2\n"), ("n", "new\n")], &[a1, m2], None, None);
    let set = fx.set();
    assert_eq!(set.bases(&[m3].into(), &[a2].into()), [a1, m2].into());
    let (files, c) = fx.merge(m3, a2);
    assert_eq!(files, texts(&[("m", "2\n"), ("n", "new\n")]));
    assert!(c.is_empty(), "{c:?}");
    // Someone brings `a` back on one side only: that is a change.
    let a3 = fx.take(&[("a", "old\n"), ("m", "2\n")], &[a2], None, None);
    assert_eq!(fx.merge(m3, a3).0, texts(&[("a", "old\n"), ("m", "2\n")]));
}

#[test]
fn a_long_history_that_keeps_crossing_merges_quickly() {
    let mut fx = Fx::new();
    let start = fx.take(&[("n", "0\n")], &[], None, None);
    let (mut x, mut y) = (start, fx.take(&[("n", "0\n")], &[start], None, None));
    for i in 1..12 {
        let (a, b) = (format!("{i}\n"), format!("-{i}\n"));
        let files = [("n", "0\n"), ("x", a.as_str()), ("y", b.as_str())];
        let next = fx.take(&files, &[x, y], None, None);
        y = fx.take(&files, &[y, x], None, None);
        x = next;
    }
    assert!(fx.merge(x, y).1.is_empty());
}

#[test]
fn a_diff_names_every_change() {
    let mut fx = Fx::new();
    let a = fx.take(&[("a", "1\n"), ("b", "x\n"), ("c", "\0")], &[], None, None);
    let b = fx.take(
        &[("a", "2\n"), ("c", "\0\0"), ("d", "y\n")],
        &[a],
        None,
        None,
    );
    let (f, set) = (fx.folder(), fx.set());
    let d = diff(&*f.store, &set.all[&a].tree, &set.all[&b].tree).unwrap();
    let got: Vec<_> = d
        .iter()
        .map(|c| {
            let text = c
                .text
                .as_ref()
                .map(|t| String::from_utf8_lossy(t).into_owned());
            (c.path.as_str(), c.old.is_some(), c.new.is_some(), text)
        })
        .collect();
    let some = |s: &str| Some(s.to_string());
    let want = [
        ("a", true, true, some("@@ -1,1 +1,1 @@\n-1\n+2\n")),
        ("b", true, false, some("@@ -1,1 +0,0 @@\n-x\n")),
        ("c", true, true, None),
        ("d", false, true, some("@@ -0,0 +1,1 @@\n+y\n")),
    ];
    assert_eq!(got, want);
}
