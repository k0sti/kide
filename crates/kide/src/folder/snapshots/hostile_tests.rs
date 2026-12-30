//! Snapshots others made to do harm, and requests cut off halfway.

use super::tests::{Fx, SOON};
use super::*;
use crate::change::Rescan;
use crate::error::Error;
use crate::folder::gc::gc;
use crate::folder::net::served;
use crate::folder::pull::{Pulling, pull};
use crate::folder::scan::scan;
use crate::format::W;
use crate::format::content::write_content;
use crate::format::node::{Entry as Child, encode_node};
use crate::format::tree::{TreeEntry, build_tree};
use crate::iface::ObjectStore;
use crate::names::Platform;
use crate::resolve::DecisionTable;
use crate::time::now_secs;
use crate::transport::InProcess;
use std::fs;
use std::time::Duration;

fn pull_from(a: &Fx, f: &mut Folder) -> Result<()> {
    let (net, from) = (InProcess::default(), a.folder());
    let head = from.head;
    net.register("a", served(from.store.clone(), move || head));
    let ws = f.workspace();
    let with = Pulling {
        ws: &ws,
        source: &mut Rescan,
        resolver: &DecisionTable,
        transport: &net,
        platform: &Platform::LINUX,
        review: None,
    };
    pull(f, with, "a").map(drop)
}

/// Content that is `leaf` repeated W^levels times, in a few objects.
fn repeated(store: &dyn ObjectStore, leaf: &[u8], levels: u8) -> (Hash, u64) {
    let mut e = chunk_entry(leaf);
    store.put(leaf).unwrap();
    for level in 1..=levels {
        e = Child {
            id: store.put(&encode_node(level, &[e; W])).unwrap(),
            height: 0,
            bytes: e.bytes * W as u64,
        };
    }
    (e.id, e.bytes)
}

fn bare(tree: Hash) -> Snapshot {
    Snapshot {
        tree,
        parents: vec![],
        name: None,
        time: 0,
        message: String::new(),
        credits: vec![],
        signed: None,
    }
}

#[test]
fn a_pull_brings_what_the_store_has_only_as_a_file() {
    let (mut a, b) = (Fx::new(), Fx::new());
    let r = a.request(&[("f", "content\n")], &[], None, None);
    let id = r.add[0];
    fs::write(a.share.join("x.bin"), r.store().get(&id).unwrap()).unwrap();
    let mut f = Folder::open(&a.share).unwrap();
    let ws = f.workspace();
    scan(&mut f, &ws, &mut Rescan, &Platform::LINUX).unwrap();
    drop(f);
    let mut to = Folder::open(&b.share).unwrap();
    pull_from(&a, &mut to).unwrap();
    assert_eq!(submit(r, SOON).unwrap(), Reply::Done);
    pull_from(&a, &mut to).unwrap();
    let set = Snapshots::of(&to).unwrap();
    Whole::new(&*to.store).tree(&set.all[&id].tree).unwrap();
    gc(&to, now_secs()).unwrap();
}

#[test]
fn a_snapshot_longer_than_any_is_not_read() {
    let mut a = Fx::new();
    let id = a.take(&[("a", "1")], &[], Some("main"), None);
    let mut f = Folder::open(&a.share).unwrap();
    let (root, size) = repeated(&*f.store, &f.store.get(&id).unwrap(), 7);
    let r = Record {
        change: vec![],
        parents: vec![],
        root,
        state: Kind::Snapshot.state(),
    };
    let e = Entry {
        kind: Some(Kind::Snapshot),
        size,
        ..Entry::tombstone(f.store.put(&r.encode().unwrap()).unwrap())
    };
    f.index.0.insert(snapshot_path(&id), e);
    write_manifest(&mut f, true).unwrap();
    assert!(Snapshots::of(&f).unwrap().all.is_empty());
    drop(f);
    let b = Fx::new();
    let mut to = Folder::open(&b.share).unwrap();
    let before = to.head;
    assert!(pull_from(&a, &mut to).is_err());
    assert_eq!(to.head, before);
}

#[test]
fn a_tree_holds_no_snapshots() {
    let fx = Fx::new();
    let mut r = Request::new(&fx.share).unwrap();
    let mut s = bare(r.store().put(&encode_node(1, &[])).unwrap());
    for _ in 0..30_000 {
        let b = s.encode().unwrap();
        r.store().put(&b).unwrap();
        s.tree = r.store().put(&encode_node(1, &[chunk_entry(&b)])).unwrap();
    }
    r.add(&s).unwrap();
    assert!(submit(r, SOON).is_err());
}

#[test]
fn a_file_of_few_objects_is_looked_at_once() {
    let fx = Fx::new();
    let mut r = Request::new(&fx.share).unwrap();
    let (root, size) = repeated(r.store(), &[0; 8192], 8);
    let mut e = TreeEntry {
        path: "z".into(),
        kind: Kind::Regular,
        root,
        size,
    };
    let tree = |r: &Request, e: &TreeEntry| {
        let mut put = |id: &Hash, b: &[u8]| r.store().put_known(id, b);
        build_tree(std::slice::from_ref(e), &mut put).unwrap().id
    };
    let good = bare(tree(&r, &e));
    r.add(&good).unwrap();
    assert_eq!(submit(r, SOON).unwrap(), Reply::Done);

    // It is not fetched, though: its files are longer than the budget.
    let other = Fx::new();
    let (from, set) = (fx.folder(), fx.set());
    let mut r = Request::new(&other.share).unwrap();
    let known = other.folder().store.clone();
    let ids = [good.id().unwrap()];
    let got = r.fetch(&*from.store, &set, &ids, &*known, 1 << 30);
    assert!(got.is_err());

    // Nor is a tree taken that says a file is short.
    e.size = 5;
    let mut r = Request::new(&fx.share).unwrap();
    repeated(r.store(), &[0; 8192], 8);
    let s = bare(tree(&r, &e));
    r.add(&s).unwrap();
    assert!(submit(r, SOON).is_err());
}

#[test]
fn a_request_done_before_its_reply_was_written_stays_done() {
    let mut fx = Fx::new();
    let one = fx.take(&[("a", "1")], &[], Some("main"), None);
    let mut r = fx.request(&[("a", "2")], &[one], Some("main"), None);
    r.expect = Some(Expect {
        label: "main".into(),
        by: vec![],
        is: Some(one),
    });
    r.store().sync().unwrap();
    fs::write(r.dir.join("request"), r.encode()).unwrap();
    let mut f = Folder::open(&fx.share).unwrap();
    assert!(poll(&mut f).unwrap());
    fs::remove_file(r.dir.join("reply")).unwrap();
    assert!(!poll(&mut f).unwrap());
    let reply = fs::read_to_string(r.dir.join("reply")).unwrap();
    assert_eq!(reply, "done -");
}

#[test]
fn a_stray_file_does_not_stop_garbage_collection() {
    let mut fx = Fx::new();
    fx.take(&[("a", "1")], &[], None, None);
    let p = fx.share.join(".kide/incoming/stray");
    fs::write(&p, "x").unwrap();
    let old = std::time::SystemTime::now() - Duration::from_secs(200_000);
    let f = fs::File::options().write(true).open(&p).unwrap();
    f.set_modified(old).unwrap();
    gc(&Folder::open(&fx.share).unwrap(), now_secs()).unwrap();
}

/// Two sides differ, each settles it its own way, and they meet again: that
/// neither way was chosen has to be told.
#[test]
fn what_two_sides_settled_differently_is_a_conflict_again() {
    type Files = &'static [(&'static str, &'static str)];
    let cases: [(&str, Files, Files, Files); 4] = [
        (
            "binary",
            &[("f", "\0")],
            &[("f", "\0one")],
            &[("f", "\0two")],
        ),
        ("delete", &[("f", "x\n")], &[], &[("f", "changed\n")]),
        ("nesting", &[], &[("f", "file\n")], &[("f/g", "below\n")]),
        (
            "nesting",
            &[("f", "x\n")],
            &[("f", "y\n")],
            &[("f/g", "z\n")],
        ),
    ];
    for (kind, base, one, two) in cases {
        let mut fx = Fx::new();
        // An empty tree is a tree, but give each a file they share.
        let mut take = |files: Files, parents: &[Hash]| {
            let all = [&[("k", "0")], files].concat();
            fx.take(&all, parents, None, None)
        };
        let o = take(base, &[]);
        let (a, b) = (take(one, &[o]), take(two, &[o]));
        let (a2, b2) = (take(one, &[a, b]), take(two, &[b, a]));
        for (x, y) in [(a, b), (a2, b2), (b2, a2)] {
            let c = fx.merge(x, y).1;
            assert!(c.iter().any(|c| c.kind == kind), "{kind}: {c:?}");
        }
    }
}

/// A, B and C differ; X and Y each merge all three, in different orders, and
/// choose. Unless they choose the same, the choice has to be told.
#[test]
fn what_three_sides_settled_differently_is_a_conflict_again() {
    type Files = &'static [(&'static str, &'static str)];
    let cases: [(Files, [Files; 3]); 4] = [
        (
            &[("f", "\0")],
            [&[("f", "\0a")], &[("f", "\0b")], &[("f", "\0c")]],
        ),
        (&[("f", "x\n")], [&[], &[("f", "b\n")], &[("f", "c\n")]]),
        (
            &[("f", "x\n")],
            [&[("f", "a\n")], &[("f/g", "b\n")], &[("f/h", "c\n")]],
        ),
        (&[("f", "x\n")], [&[], &[("f", "")], &[("f", "c\n")]]),
    ];
    for (base, sides) in cases {
        let mut fx = Fx::new();
        let mut take = |files: Files, parents: &[Hash]| {
            let all = [&[("k", "0")], files].concat();
            fx.take(&all, parents, None, None)
        };
        let o = take(base, &[]);
        let s = sides.map(|f| take(f, &[o]));
        let ab = take(sides[0], &[s[0], s[1]]);
        let bc = take(sides[1], &[s[1], s[2]]);
        // Going back to what was there before is a choice too.
        let choices = [sides[0], sides[1], sides[2], base];
        let x = choices.map(|f| take(f, &[ab, s[2]]));
        let y = choices.map(|f| take(f, &[bc, s[0]]));
        for (i, x) in x.iter().enumerate() {
            for (j, y) in y.iter().enumerate() {
                let c = fx.merge(*x, *y).1;
                assert_eq!(c.is_empty(), i == j, "{sides:?} {i} {j}: {c:?}");
            }
        }
    }
}

#[test]
fn only_the_mode_is_disputed_after_a_mode_conflict() {
    let fx = Fx::new();
    let mut time = 0;
    let mut take = |text: &str, kind: Kind, parents: &[Hash]| {
        let mut r = Request::new(&fx.share).unwrap();
        let c = write_content(text.as_bytes(), &mut |id, b| r.store().put_known(id, b)).unwrap();
        let e = TreeEntry {
            path: "f".into(),
            kind,
            root: c.id,
            size: text.len() as u64,
        };
        let mut put = |id: &Hash, b: &[u8]| r.store().put_known(id, b);
        time += 1;
        let s = Snapshot {
            parents: parents.to_vec(),
            time,
            ..bare(build_tree(&[e], &mut put).unwrap().id)
        };
        r.add(&s).unwrap();
        assert_eq!(submit(r, SOON).unwrap(), Reply::Done);
        s.id().unwrap()
    };
    let (run, plain) = (Kind::Executable, Kind::Regular);
    let a = take("1\n2\n3\n", run, &[]);
    let b = take("1\n2\n3\n", plain, &[]);
    let x = take("one\n2\n3\n", run, &[a, b]);
    let y = take("1\n2\nthree\n", run, &[b, a]);
    let z = take("1\n2\nthree\n", plain, &[b, a]);
    let (files, c) = fx.merge(x, y);
    assert!(c.is_empty(), "{c:?}");
    assert_eq!(files[0].1, "one\n2\nthree\n");
    let c = fx.merge(x, z).1;
    assert_eq!(c.iter().map(|c| c.kind).collect::<Vec<_>>(), ["mode"]);
}

#[test]
fn a_chunk_is_as_long_as_its_node_says() {
    let fx = Fx::new();
    let mut r = Request::new(&fx.share).unwrap();
    let chunk = b"ten bytes.";
    r.store().put(chunk).unwrap();
    let short = Child {
        bytes: 5,
        ..chunk_entry(chunk)
    };
    let e = TreeEntry {
        path: "f".into(),
        kind: Kind::Regular,
        root: r.store().put(&encode_node(1, &[short])).unwrap(),
        size: 5,
    };
    let mut put = |id: &Hash, b: &[u8]| r.store().put_known(id, b);
    let s = bare(build_tree(&[e], &mut put).unwrap().id);
    r.add(&s).unwrap();
    assert!(submit(r, SOON).is_err());
}

#[test]
fn a_request_brings_what_the_store_has_only_as_a_file() {
    let mut fx = Fx::new();
    let r = fx.request(&[("f", "content\n")], &[], None, None);
    let s = Snapshot::decode(&r.store().get(&r.add[0]).unwrap()).unwrap();
    let root = read_tree(r.store(), &s.tree).unwrap()[0].root;
    for (i, id) in [s.tree, root].iter().enumerate() {
        let to = fx.share.join(format!("{i}.bin"));
        fs::write(to, r.store().get(id).unwrap()).unwrap();
    }
    let mut f = Folder::open(&fx.share).unwrap();
    let ws = f.workspace();
    scan(&mut f, &ws, &mut Rescan, &Platform::LINUX).unwrap();
    drop(f);
    assert_eq!(submit(r, SOON).unwrap(), Reply::Done);
}

/// As above, where an empty directory `f/` was at first, and one side goes
/// back to it.
#[test]
fn a_disputed_empty_directory_stays_disputed() {
    let mut fx = Fx::new();
    let empty = |r: &Request| TreeEntry {
        path: "f/".into(),
        kind: Kind::Directory,
        root: write_content(b"", &mut |id, b| r.store().put_known(id, b))
            .unwrap()
            .id,
        size: 0,
    };
    let mut time = 100;
    let mut dir = |fx: &Fx, parents: &[Hash]| {
        let mut r = Request::new(&fx.share).unwrap();
        let mut put = |id: &Hash, b: &[u8]| r.store().put_known(id, b);
        let tree = build_tree(&[empty(&r)], &mut put).unwrap().id;
        time += 1;
        let s = Snapshot {
            parents: parents.to_vec(),
            time,
            ..bare(tree)
        };
        r.add(&s).unwrap();
        assert_eq!(submit(r, SOON).unwrap(), Reply::Done);
        s.id().unwrap()
    };
    let o = dir(&fx, &[]);
    let sides = [("f", "a\n"), ("f/g/i", "b\n"), ("f", "c\n")];
    let s = sides.map(|f| fx.take(&[f], &[o], None, None));
    let x = fx.take(&[], &s, None, None);
    let y = dir(&fx, &[s[2], s[1], s[0]]);
    let f = fx.folder();
    for (a, b) in [(x, y), (y, x)] {
        let m = merge(&*f.store, &fx.set(), &a, &b).unwrap();
        assert!(!m.conflicts.is_empty());
    }
}

/// 16 snapshots in each layer follow all of the layer before.
#[test]
fn a_tangled_history_is_refused_soon() {
    if !crate::conformance::full_tests() {
        return; // some seconds of merging
    }
    let fx = Fx::new();
    let mut r = Request::new(&fx.share).unwrap();
    let mut layer: Vec<Hash> = Vec::new();
    let mut time = 0;
    for i in 0..80 {
        let wide = if i == 79 { 2 } else { 16 };
        let mut next = Vec::new();
        for _ in 0..wide {
            time += 1;
            let e = TreeEntry {
                path: "f".into(),
                kind: Kind::Regular,
                root: write_content(&[time as u8], &mut |id, b| r.store().put_known(id, b))
                    .unwrap()
                    .id,
                size: 1,
            };
            let mut put = |id: &Hash, b: &[u8]| r.store().put_known(id, b);
            let s = Snapshot {
                parents: layer.clone(),
                time,
                ..bare(build_tree(&[e], &mut put).unwrap().id)
            };
            next.push(r.add(&s).unwrap());
        }
        layer = next;
    }
    assert_eq!(submit(r, SOON).unwrap(), Reply::Done);
    let m = merge(&*fx.folder().store, &fx.set(), &layer[0], &layer[1]);
    assert!(matches!(m, Err(Error::Invalid(_))));
}

/// A file holds the record that a file's history has, or the manifest's root
/// node, without what these link to.
#[test]
fn a_pull_brings_what_the_store_has_only_as_files() {
    let cases = [
        ("bin.png", 0),
        ("bin.png", 1),
        ("note.md", 0),
        ("note.md", 1),
    ];
    for (name, known) in cases {
        for root in [false, true] {
            let (a, b) = (Fx::new(), Fx::new());
            let mut to = Folder::open(&b.share).unwrap();
            let mut f = Folder::open(&a.share).unwrap();
            let ws = f.workspace();
            let mut versions = Vec::new();
            for i in 0..4 {
                if i == known {
                    drop(f);
                    pull_from(&a, &mut to).unwrap();
                    f = Folder::open(&a.share).unwrap();
                }
                fs::write(a.share.join(name), format!("{i}{}", "x".repeat(i))).unwrap();
                scan(&mut f, &ws, &mut Rescan, &Platform::LINUX).unwrap();
                versions.push(f.index.0[name].version);
            }
            let look = if root { f.head } else { versions[2] };
            fs::write(b.share.join("look.png"), f.store.get(&look).unwrap()).unwrap();
            drop(f);
            pull_from(&a, &mut to).unwrap();
            gc(&to, now_secs()).unwrap();
            for v in versions {
                assert!(to.store.has(&v).unwrap(), "{name} {known} {root}");
            }
        }
    }
}

/// A path that holds no text keeps no earlier contents, but a note does.
#[test]
fn a_binary_moved_to_a_note_leaves_its_history_behind() {
    let (a, b) = (Fx::new(), Fx::new());
    let mut f = Folder::open(&a.share).unwrap();
    f.config.keep_days = 0;
    let ws = f.workspace();
    for i in 0..3 {
        fs::write(a.share.join("x.png"), format!("{i}{}", "x".repeat(i))).unwrap();
        scan(&mut f, &ws, &mut Rescan, &Platform::LINUX).unwrap();
    }
    gc(&f, now_secs() + 1).unwrap();
    let old = f.index.0["x.png"].version;
    crate::folder::moves::move_path(&mut f, &ws, "x.png", "x.md").unwrap();
    gc(&f, now_secs() + 1).unwrap();
    let r = crate::load::record(&*f.store, &f.index.0["x.md"].version).unwrap();
    assert!(r.parents.len() == 1 && r.parents[0] != old && !r.change.is_empty());
    let gone = crate::load::record(&*f.store, &f.index.0["x.png"].version).unwrap();
    assert_eq!(gone.parents, [old]);
    // With all there, or to another binary's path, the lineage stays.
    fs::write(a.share.join("y.png"), "y").unwrap();
    scan(&mut f, &ws, &mut Rescan, &Platform::LINUX).unwrap();
    for (from, to) in [("y.png", "z.png"), ("z.png", "z.md")] {
        let old = f.index.0[from].version;
        crate::folder::moves::move_path(&mut f, &ws, from, to).unwrap();
        let r = crate::load::record(&*f.store, &f.index.0[to].version).unwrap();
        assert_eq!(r.parents, [old]);
    }
    drop(f);
    let mut to = Folder::open(&b.share).unwrap();
    pull_from(&a, &mut to).unwrap();
    gc(&to, now_secs()).unwrap();
}
