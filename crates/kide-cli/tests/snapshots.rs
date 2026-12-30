//! The snapshot commands (§5.10), with and without a running daemon.
#![cfg(unix)]

use kide::conformance::TempDir;
use std::fs;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

fn kide(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kide"))
        .args(args)
        .output()
        .unwrap()
}

fn code(args: &[&str]) -> i32 {
    kide(args).status.code().unwrap()
}

fn ok(args: &[&str]) -> String {
    let out = kide(args);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "kide {args:?}: {err}");
    String::from_utf8(out.stdout).unwrap()
}

fn field(out: &str, key: &str) -> String {
    let value = out.lines().find_map(|l| l.strip_prefix(&format!("{key} ")));
    value
        .unwrap_or_else(|| panic!("{key} missing from:\n{out}"))
        .into()
}

struct Share(TempDir);

impl Share {
    fn new(name: &str) -> Share {
        let t = TempDir::new(name);
        ok(&["init", t.path().to_str().unwrap()]);
        Share(t)
    }

    fn dir(&self) -> &str {
        self.0.path().to_str().unwrap()
    }

    /// The id of a snapshot of `files`, made in a directory of its own.
    fn take(&self, files: &[(&str, &str)], more: &[&str]) -> String {
        let t = TempDir::new("snap-tree");
        for (name, text) in files {
            fs::write(t.path().join(name), text).unwrap();
        }
        let tree = t.path().to_str().unwrap();
        let args = ["-C", self.dir(), "snapshot", "-m", "text", "--tree", tree];
        field(&ok(&[&args[..], more].concat()), "snapshot")
    }
}

fn text(dir: &Path, name: &str) -> String {
    fs::read_to_string(dir.join(name)).unwrap()
}

/// A daemon that is killed with the test.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn a_share_records_its_own_files() {
    let s = Share::new("snap-own");
    let d = s.dir();
    fs::write(s.0.path().join("a.txt"), "one\n").unwrap();
    let first = field(
        &ok(&["-C", d, "snapshot", "-m", "First\n\nmore"]),
        "snapshot",
    );
    fs::write(s.0.path().join("a.txt"), "two\n").unwrap();
    let json = ok(&[
        "-C", d, "snapshot", "-m", "Second", "--name", "main", "--json",
    ]);
    assert!(
        json.contains(&format!("\"parents\":[\"{first}\"]")),
        "{json}"
    );
    assert!(json.contains("\"signer\":null"), "{json}");
    let log = ok(&["-C", d, "snapshots"]);
    let titles: Vec<&str> = log.lines().map(|l| &l[12..]).collect();
    assert_eq!(titles, [" @main nobody Second", " nobody First"]);
    let diff = ok(&["-C", d, "diff", "@main"]);
    assert!(diff.starts_with("changed a.txt\n"), "{diff}");
    assert!(diff.contains("-one\n+two\n"), "{diff}");
    assert_eq!(field(&ok(&["-C", d, "show", &first[..12]]), "files"), "1");
    let out = s.0.path().with_extension("out");
    ok(&["-C", d, "checkout", &first, out.to_str().unwrap()]);
    assert_eq!(text(&out, "a.txt"), "one\n");
    fs::remove_dir_all(&out).unwrap();
    // The files themselves sync as before; a snapshot is none of them.
    let ls = ok(&["-C", d, "ls"]);
    assert!(ls.contains("snapshot") && !ls.contains("held"), "{ls}");
    ok(&["-C", d, "verify"]);
    ok(&["-C", d, "drop", &first]);
    assert_eq!(ok(&["-C", d, "snapshots"]).lines().count(), 1);
}

#[test]
fn proposals_merge_and_labels_move_as_expected() {
    let s = Share::new("snap-merge");
    let d = s.dir();
    let base = s.take(
        &[("a", "1\n2\n3\n")],
        &["--name", "main", "--expect", "none"],
    );
    let ours = s.take(
        &[("a", "one\n2\n3\n")],
        &["--parent", &base, "--name", "main"],
    );
    let theirs = s.take(&[("a", "1\n2\nthree\n")], &["--parent", &base]);
    let out = TempDir::new("snap-merged");
    let o = out.path().to_str().unwrap();
    let merged = ok(&["-C", d, "merge", "@main", &theirs, o]);
    assert_eq!(field(&merged, "base"), base);
    assert_eq!(text(out.path(), "a"), "one\n2\nthree\n");
    let accept = |expect: &str| {
        code(&[
            "-C", d, "snapshot", "-m", "Accept", "--tree", o, "--parent", &ours, "--parent",
            &theirs, "--name", "main", "--expect", expect,
        ])
    };
    assert_eq!((accept(&base), accept(&ours)), (4, 0));
    assert_eq!(accept(&ours), 4, "main has moved on");

    let clash = s.take(&[("a", "uno\n2\n3\n")], &["--parent", &base]);
    let out = TempDir::new("snap-clash");
    let o = out.path().to_str().unwrap();
    let r = kide(&["-C", d, "merge", "@main", &clash, o, "--json"]);
    assert_eq!(r.status.code(), Some(3));
    let json = String::from_utf8(r.stdout).unwrap();
    assert!(
        json.contains(r#""conflicts":[{"path":"a","kind":"content"}]"#),
        "{json}"
    );
    assert!(text(out.path(), "a").contains("<<<<<<< ours\none\n"));
}

#[test]
fn a_signer_signs_and_by_and_trust_choose() {
    let s = Share::new("snap-sign");
    let d = s.dir();
    let key = s.0.path().join(".kide/test.key");
    fs::write(&key, "07".repeat(32)).unwrap();
    let kf = key.to_str().unwrap();
    let signer = format!("{} sign {kf}", env!("CARGO_BIN_EXE_kide"));
    let hex = ok(&["sign", kf, "pubkey"]).trim().to_string();
    let credit = format!("{hex}:author");
    let options = ["--name", "main", "--signer", &signer, "--credit", &credit];
    let signed = s.take(&[("a", "1")], &options);
    s.take(&[("a", "2")], &["--name", "main"]);
    let show = |more: &[&str]| kide(&[&["-C", d, "show", "@main"][..], more].concat());
    let id = |o: Output| field(&String::from_utf8(o.stdout).unwrap(), "snapshot");
    assert_ne!(id(show(&[])), signed, "without a rule, the newest");
    let by = show(&["--by", &hex]);
    assert_eq!(id(by), signed);
    let config = s.0.path().join(".kide/config");
    let old = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("{old}\ntrust = main {hex}\n")).unwrap();
    assert_eq!(id(show(&[])), signed, "only the trusted key's");
    s.take(&[("a", "3")], &["--parent", &signed]);
    let next = s.take(&[("a", "4")], &options);
    let parent = field(&ok(&["-C", d, "show", &next]), "parent");
    assert_eq!(parent, signed, "a label goes on from where it is");
    assert_ne!(
        code(&["-C", d, "snapshot", "-m", "x", "--signer", "false"]),
        0
    );
}

#[test]
fn a_daemon_takes_what_others_fetch_into_its_share() {
    let (a, b) = (Share::new("snap-a"), Share::new("snap-b"));
    let one = a.take(&[("f", "1")], &["--name", "topic"]);
    let two = a.take(&[("f", "2")], &["--name", "topic"]);
    let config = b.0.path().join(".kide/config");
    let old = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("{old}\nscan_interval = 1\n")).unwrap();
    let mut run = Command::new(env!("CARGO_BIN_EXE_kide"));
    run.args(["-C", b.dir(), "run"]);
    let _daemon = Daemon(
        run.stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    std::thread::sleep(Duration::from_millis(500));
    let out = ok(&["-C", b.dir(), "fetch", a.dir(), "@topic"]);
    assert_eq!(out, format!("fetched {two}\nfetched {one}\n"));
    assert_eq!(ok(&["-C", b.dir(), "fetch", a.dir()]), "", "nothing new");
    assert_eq!(
        field(&ok(&["-C", b.dir(), "show", "@topic"]), "snapshot"),
        two
    );
}

#[test]
fn wrong_usage_is_told() {
    let s = Share::new("snap-usage");
    let d = s.dir();
    assert_eq!(code(&["-C", d, "snapshot"]), 2, "no message");
    assert_eq!(code(&["-C", d, "snapshot", "-m"]), 2, "no value");
    assert_eq!(code(&["-C", d, "snapshot", "-m", "a", "-m", "b"]), 2);
    assert_eq!(
        code(&["-C", d, "snapshot", "-m", "a", "--expect", "none"]),
        2
    );
    assert_eq!(code(&["-C", d, "show", "@none"]), 6, "names none");
    s.take(&[("a", "1")], &["--parent", "none", "--name", "x"]);
    s.take(&[("a", "2")], &["--parent", "none", "--name", "x"]);
    assert_eq!(code(&["-C", d, "show", "@x"]), 5, "names several");
    assert_eq!(code(&["-C", d, "snapshot", "-m", "a"]), 2, "follows which?");
}
