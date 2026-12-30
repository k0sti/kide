//! The snapshot commands (§5.10).

use crate::args::{Args, Fail, Out, failed, usage};
use crate::json;
use kide::auth::{PeerKey, Secret};
use kide::folder::Folder;
use kide::folder::npub::Key;
use kide::folder::snapshots::{
    self as snaps, Change, Expect, Reply, Request, Snapshots, Whole, submit, tree_of_dir,
};
use kide::format::snapshot::{Credit, Signed, Snapshot, id_to_sign};
use kide::format::tree::TreeEntry;
use kide::hash::{Hash, from_hex, to_hex};
use kide::time::now_secs;
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// The exit code of a merge with conflicts.
const CONFLICTS: u8 = 3;
/// The exit code when `--expect` does not hold.
const MOVED: u8 = 4;
/// The exit code when a ref names several snapshots.
const AMBIGUOUS: u8 = 5;
/// The exit code when a ref names none.
const NONE: u8 = 6;
/// How long to wait for a daemon to take a request, in seconds.
const WAIT: u64 = 60;
/// The most one `fetch` copies, in MiB.
const MAX_MIB: u64 = 1024;

/// Records a tree as a snapshot.
pub fn snapshot(a: &Args) -> Out<()> {
    let options = [
        "by", "credit", "expect", "json", "message", "name", "parent", "signer", "tree", "wait",
    ];
    a.expect(0..=0, &options)?;
    let Some(message) = a.value("message")? else {
        return usage("snapshot needs -m <text>");
    };
    let (folder, set, by) = open(a)?;
    let name = a.value("name")?;
    let given: Vec<&str> = a.values("parent").collect();
    let parents = match given[..] {
        [] => match name.map(|n| set.labelled(n, &by)).unwrap_or_default()[..] {
            [] => newest(&set)?,
            [id] => vec![id],
            _ => vec![find(&set, &format!("@{}", name.unwrap_or_default()), &by)?],
        },
        ["none"] => Vec::new(),
        _ => given
            .iter()
            .map(|p| find(&set, p, &[]))
            .collect::<Out<_>>()?,
    };
    let mut r = Request::new(&a.dir())?;
    if let Some(e) = a.value("expect")? {
        let Some(label) = name else {
            return usage("--expect needs --name");
        };
        r.expect = Some(Expect {
            label: label.into(),
            is: match e {
                "none" => None,
                e => Some(find(&set, e, &by)?),
            },
            by: by.clone(),
        });
    }
    let mut known = Vec::new();
    for p in parents.iter().filter_map(|p| set.all.get(p)) {
        known.extend(snaps::read_tree(&*folder.store, &p.tree)?);
    }
    let dir = a.value("tree")?.map_or(folder.root.clone(), PathBuf::from);
    let mut s = Snapshot {
        tree: tree_of_dir(r.store(), &dir, &folder.config.rules, &known)?,
        parents,
        name: name.map(Into::into),
        time: now_secs(),
        message: message.into(),
        credits: a.values("credit").map(credit).collect::<Out<_>>()?,
        signed: None,
    };
    if let Some(cmd) = a.value("signer")? {
        let key = bytes(&ask(cmd, "pubkey", "")?)?;
        let sig = bytes(&ask(cmd, "sign", &s.event(&key))?)?;
        s.signed = Some(Signed { key, sig });
    }
    let id = r.add(&s)?;
    done(a, r)?;
    match a.flag("json") {
        true => println!("{}", describe(&id, &s)),
        false => println!("snapshot {id}"),
    }
    Ok(())
}

/// The parent of a snapshot that names none: the only newest one, if there
/// are any.
fn newest(set: &Snapshots) -> Out<Vec<Hash>> {
    let older: BTreeSet<Hash> = set.all.values().flat_map(|s| &s.parents).copied().collect();
    let new: Vec<Hash> = set
        .all
        .keys()
        .filter(|id| !older.contains(id))
        .copied()
        .collect();
    match new.len() {
        0 | 1 => Ok(new),
        n => usage(format!(
            "{n} snapshots are the newest: say with --parent which one this follows"
        )),
    }
}

/// Every snapshot, or a ref and what it follows, newest first.
pub fn log(a: &Args) -> Out<()> {
    a.expect(0..=1, &["by", "json"])?;
    let (_, set, by) = open(a)?;
    let ids = match a.pos.first() {
        Some(r) => set.reach([find(&set, r, &by)?]),
        None => set.all.keys().copied().collect(),
    };
    let ids = set.ordered(&ids);
    let all = ids.iter().filter_map(|id| Some((id, set.all.get(id)?)));
    if a.flag("json") {
        println!("{}", json::array(all.map(|(id, s)| describe(id, s))));
        return Ok(());
    }
    for (id, s) in all {
        let label = s.name.as_ref().map_or(String::new(), |n| format!(" @{n}"));
        let title = s.message.lines().next().unwrap_or("");
        println!("{}{label} {} {title}", &id.to_hex()[..12], signer(s));
    }
    Ok(())
}

/// One snapshot, once its signature and every file are checked.
pub fn show(a: &Args) -> Out<()> {
    a.expect(1..=1, &["by", "json"])?;
    let (folder, set, by) = open(a)?;
    let (id, s) = get(&set, &a.pos[0], &by)?;
    Whole::new(&*folder.store).tree(&s.tree)?;
    let files = snaps::read_tree(&*folder.store, &s.tree)?;
    if a.flag("json") {
        println!("{}", describe(&id, s));
        return Ok(());
    }
    println!("snapshot {id}\ntree {}", s.tree);
    s.parents.iter().for_each(|p| println!("parent {p}"));
    s.name.iter().for_each(|n| println!("label {n}"));
    println!("signed by {}\ntime {}", signer(s), s.time);
    for c in &s.credits {
        println!("credit {} {}", Key(c.key), c.role);
    }
    println!("files {}\n\n{}", files.len(), s.message);
    Ok(())
}

/// Removes snapshots from the folder.
pub fn drop_snapshots(a: &Args) -> Out<()> {
    a.expect(1..=usize::MAX, &["by", "json", "wait"])?;
    let (_, set, by) = open(a)?;
    let mut r = Request::new(&a.dir())?;
    for x in &a.pos {
        r.drop.push(find(&set, x, &by)?);
    }
    let ids = r.drop.clone();
    done(a, r)?;
    match a.flag("json") {
        true => println!("{}", json::object(&[("dropped", json::strings(ids))])),
        false => ids.iter().for_each(|id| println!("dropped {id}")),
    }
    Ok(())
}

/// Copies snapshots from another folder on this machine.
pub fn fetch(a: &Args) -> Out<()> {
    a.expect(1..=2, &["by", "json", "max-mib", "wait"])?;
    let from = Folder::open_read_only(Path::new(&a.pos[0]))?;
    let theirs = Snapshots::of(&from)?;
    let by = keys(a)?;
    let wanted = match a.pos.get(1) {
        Some(r) => theirs.reach([find(&theirs, r, &by)?]),
        None => theirs.all.keys().copied().collect(),
    };
    let (folder, ours, _) = open(a)?;
    let mut ids = theirs.ordered(&wanted);
    ids.retain(|id| !ours.all.contains_key(id));
    let mut r = Request::new(&a.dir())?;
    let budget = number(a, "max-mib", MAX_MIB)?.saturating_mul(1 << 20);
    r.fetch(&*from.store, &theirs, &ids, &*folder.store, budget)?;
    if !ids.is_empty() {
        done(a, r)?;
    }
    match a.flag("json") {
        true => println!("{}", json::object(&[("fetched", json::strings(ids))])),
        false => ids.iter().for_each(|id| println!("fetched {id}")),
    }
    Ok(())
}

/// Writes a snapshot's files into a directory, if the argument names one:
/// a full id may be a root's instead.
pub fn checkout(a: &Args, folder: &Folder) -> Out<bool> {
    let r = &a.pos[0];
    if !r.starts_with('@') && !r.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Ok(false);
    }
    let set = Snapshots::of(folder)?;
    let full = Hash::from_hex(r).ok();
    if full.is_some_and(|id| !set.all.contains_key(&id)) {
        return Ok(false);
    }
    let (id, s) = get(&set, r, &keys(a)?)?;
    let files = snaps::read_tree(&*folder.store, &s.tree)?;
    let dir = Path::new(&a.pos[1]);
    snaps::checkout(&*folder.store, &files, dir, &|_| None)?;
    match a.flag("json") {
        true => println!("{}", describe(&id, s)),
        false => println!("snapshot {id}\nwritten {}", files.len()),
    }
    Ok(true)
}

/// Merges two snapshots into an empty directory.
pub fn merge(a: &Args) -> Out<()> {
    a.expect(3..=3, &["by", "json"])?;
    let (folder, set, by) = open(a)?;
    let ours = find(&set, &a.pos[0], &by)?;
    // The other side is whoever's: only `ours` is what `--by` vouches for.
    let theirs = find(&set, &a.pos[1], &[])?;
    let m = snaps::merge(&*folder.store, &set, &ours, &theirs)?;
    let dir = Path::new(&a.pos[2]);
    let content = |root: &Hash| m.content.get(root).cloned();
    snaps::checkout(&*folder.store, &m.entries, dir, &content)?;
    if a.flag("json") {
        let conflict = |c: &snaps::Conflict| {
            json::object(&[
                ("path", json::string(&c.path)),
                ("kind", json::string(c.kind)),
            ])
        };
        let fields = [
            ("parents", json::strings([ours, theirs])),
            ("bases", json::strings(&m.bases)),
            ("conflicts", json::array(m.conflicts.iter().map(conflict))),
        ];
        println!("{}", json::object(&fields));
    } else {
        println!("parent {ours}\nparent {theirs}");
        m.bases.iter().for_each(|b| println!("base {b}"));
        for c in &m.conflicts {
            println!("conflict {} {}", c.kind, c.path);
        }
    }
    match m.conflicts.is_empty() {
        true => Ok(()),
        false => Err(Fail::Exit(CONFLICTS)),
    }
}

/// What changed between two snapshots, or in one since its first parent.
pub fn diff(a: &Args) -> Out<()> {
    a.expect(1..=2, &["by", "json"])?;
    let (folder, set, by) = open(a)?;
    let store = &*folder.store;
    let (_, first) = get(&set, &a.pos[0], &by)?;
    let (old, new) = match a.pos.get(1) {
        Some(r) => (first.tree, get(&set, r, &by)?.1.tree),
        None => match first.parents.first().map(|p| (p, set.all.get(p))) {
            Some((_, Some(p))) => (p.tree, first.tree),
            Some((p, None)) => return failed(format!("its parent {p} is not here")),
            None => return failed("it has no parent; name two snapshots"),
        },
    };
    let changes = snaps::diff(store, &old, &new)?;
    if a.flag("json") {
        println!("{}", json::array(changes.iter().map(change)));
        return Ok(());
    }
    let mut out = std::io::stdout().lock();
    for c in &changes {
        write!(out, "{} {}", status(c), c.path)?;
        if let (Some(x), Some(y)) = (&c.old, &c.new)
            && x.kind != y.kind
        {
            write!(out, " ({:?} -> {:?})", x.kind, y.kind)?;
        }
        writeln!(out)?;
        match &c.text {
            Some(t) => out.write_all(t)?,
            None => writeln!(out, "no text to compare")?,
        }
    }
    Ok(())
}

fn status(c: &Change) -> &'static str {
    match (&c.old, &c.new) {
        (None, _) => "added",
        (_, None) => "deleted",
        _ => "changed",
    }
}

fn change(c: &Change) -> String {
    let side = |e: &Option<TreeEntry>| match e {
        None => "null".into(),
        Some(e) => json::object(&[
            (
                "kind",
                json::string(&format!("{:?}", e.kind).to_lowercase()),
            ),
            ("root", json::string(&e.root.to_hex())),
            ("size", e.size.to_string()),
        ]),
    };
    json::object(&[
        ("path", json::string(&c.path)),
        ("status", json::string(status(c))),
        ("old", side(&c.old)),
        ("new", side(&c.new)),
        (
            "diff",
            json::optional(c.text.as_ref().map(|t| String::from_utf8_lossy(t))),
        ),
    ])
}

/// A signer that holds its key in a file: `kide sign <file> pubkey` prints
/// the public key, `kide sign <file> sign` signs the event on standard
/// input, after computing its id itself.
pub fn sign(a: &Args) -> Out<()> {
    a.expect(2..=2, &[])?;
    let text = std::fs::read_to_string(&a.pos[0])?;
    let secret = Secret::from_bytes(&bytes(&text)?)?;
    match a.pos[1].as_str() {
        "pubkey" => println!("{}", to_hex(&secret.public())),
        "sign" => {
            let mut event = String::new();
            std::io::stdin().take(1 << 20).read_to_string(&mut event)?;
            let id = id_to_sign(&event, &secret.public())?;
            println!("{}", to_hex(&secret.sign_id(&id)?));
        }
        other => return usage(format!("sign: pubkey or sign, not {other:?}")),
    }
    Ok(())
}

/// Runs a signer: `cmd` is split at spaces, and `what` is its last argument.
fn ask(cmd: &str, what: &str, input: &str) -> Out<String> {
    let mut words = cmd.split_whitespace();
    let Some(program) = words.next() else {
        return usage("--signer needs a command");
    };
    let mut child = Command::new(program)
        .args(words)
        .arg(what)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // A signer may end without reading; its exit code says how it went.
        let _ = stdin.write_all(input.as_bytes());
    }
    let out = child.wait_with_output()?;
    match out.status.success() {
        true => Ok(String::from_utf8_lossy(&out.stdout).into_owned()),
        false => failed(format!("the signer failed: {}", out.status)),
    }
}

/// `N` bytes in hex.
fn bytes<const N: usize>(text: &str) -> Out<[u8; N]> {
    match from_hex(text.trim())?.try_into() {
        Ok(b) => Ok(b),
        Err(_) => failed(format!("not {N} bytes in hex")),
    }
}

/// A key, as npub or in hex.
fn key(s: &str) -> Out<PeerKey> {
    Ok(Key::parse(s)?.0)
}

fn keys(a: &Args) -> Out<Vec<PeerKey>> {
    a.values("by").map(key).collect()
}

fn credit(s: &str) -> Out<Credit> {
    let Some((k, role)) = s.split_once(':') else {
        return usage("--credit <key>:<role>");
    };
    Ok(Credit {
        key: key(k)?,
        role: role.into(),
    })
}

fn number(a: &Args, name: &str, default: u64) -> Out<u64> {
    match a.value(name)?.map(str::parse) {
        None => Ok(default),
        Some(Ok(n)) => Ok(n),
        Some(Err(_)) => usage(format!("--{name} needs a number")),
    }
}

/// The folder, its snapshots and the keys of `--by`.
fn open(a: &Args) -> Out<(Folder, Snapshots, Vec<PeerKey>)> {
    let by = keys(a)?;
    let folder = Folder::open_read_only(&a.dir())?;
    let set = Snapshots::of(&folder)?;
    Ok((folder, set, by))
}

/// The one snapshot `r` names; else says why not, with an exit code.
fn find(set: &Snapshots, r: &str, by: &[PeerKey]) -> Out<Hash> {
    let code = match set.matching(r, by)?[..] {
        [id] => return Ok(id),
        [] => NONE,
        _ => AMBIGUOUS,
    };
    if let Err(e) = set.find(r, by) {
        eprintln!("kide: {e}");
    }
    Err(Fail::Exit(code))
}

fn get<'a>(set: &'a Snapshots, r: &str, by: &[PeerKey]) -> Out<(Hash, &'a Snapshot)> {
    let id = find(set, r, by)?;
    match set.all.get(&id) {
        Some(s) => Ok((id, s)),
        None => failed(format!("no snapshot {r}")),
    }
}

/// Has the request carried out.
fn done(a: &Args, r: Request) -> Out<()> {
    let wait = Duration::from_secs(number(a, "wait", WAIT)?);
    match submit(r, wait)? {
        Reply::Done => Ok(()),
        Reply::Moved => {
            eprintln!("kide: the label no longer names what --expect says; nothing changed");
            Err(Fail::Exit(MOVED))
        }
    }
}

fn signer(s: &Snapshot) -> String {
    let key = s.signed.as_ref().map(|x| Key(x.key).to_string());
    key.unwrap_or("nobody".into())
}

fn describe(id: &Hash, s: &Snapshot) -> String {
    let credit = |c: &Credit| {
        json::object(&[
            ("key", json::string(&to_hex(&c.key))),
            ("role", json::string(&c.role)),
        ])
    };
    json::object(&[
        ("id", json::string(&id.to_hex())),
        ("tree", json::string(&s.tree.to_hex())),
        ("parents", json::strings(&s.parents)),
        ("name", json::optional(s.name.as_ref())),
        ("time", s.time.to_string()),
        ("message", json::string(&s.message)),
        ("credits", json::array(s.credits.iter().map(credit))),
        (
            "signer",
            json::optional(s.signed.as_ref().map(|x| to_hex(&x.key))),
        ),
    ])
}
