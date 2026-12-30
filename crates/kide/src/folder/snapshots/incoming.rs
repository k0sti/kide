//! Taking snapshots into a folder (§5.10). A daemon holds a folder's lock
//! for as long as it runs, so a request is prepared beside the folder's
//! state, in `.kide/incoming/<name>/`, and carried out by whoever has the
//! lock: the daemon, or the asker itself when none runs. Nothing changes
//! unless all of a request can be done.
//!
//! `objects/` holds what the folder may lack, `request` says what to do and
//! is written last, and `reply` what became of it.

use super::set::Snapshots;
use super::trees::read_tree;
use super::{Whole, record};
use crate::auth::PeerKey;
use crate::error::{Error, Result, invalid};
use crate::file::write_atomic;
use crate::folder::Folder;
use crate::format::path::snapshot_path;
use crate::format::snapshot::{Snapshot, is_label};
use crate::format::tree;
use crate::hash::{Hash, from_hex, to_hex};
use crate::iface::{Link, ObjectStore, Profile, Want};
use crate::store::PackStore;
use crate::time;
use crate::walk::{Kind, children};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// The most snapshots one request takes, or drops.
pub const MAX_ADD: usize = 10_000;
/// The longest request.
const MAX_REQUEST: u64 = 4 << 20;
/// How long leftovers of killed askers stay.
const STALE: Duration = Duration::from_secs(86_400);

/// What a label must name, by whom, for a request to be done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expect {
    pub label: String,
    /// Only snapshots signed by one of these count, if there are any.
    pub by: Vec<PeerKey>,
    /// `None`: no snapshot has the label.
    pub is: Option<Hash>,
}

/// A request being prepared; its directory goes when it is dropped.
pub struct Request {
    share: PathBuf,
    pub(super) dir: PathBuf,
    store: PackStore,
    pub add: Vec<Hash>,
    pub drop: Vec<Hash>,
    pub expect: Option<Expect>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Done,
    /// The expectation did not hold; nothing changed.
    Moved,
}

impl Drop for Request {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir); // else `prune` does it
    }
}

impl Request {
    /// An empty request to the folder at `share`.
    pub fn new(share: &Path) -> Result<Request> {
        let name = format!("{}-{}", std::process::id(), time::now());
        let dir = share.join(".kide/incoming").join(name);
        fs::create_dir_all(&dir)?;
        let store = PackStore::open(dir.join("objects"))?.without_fsync();
        Ok(Request {
            share: share.into(),
            dir,
            store,
            add: Vec::new(),
            drop: Vec::new(),
            expect: None,
        })
    }

    /// Where the objects of new snapshots go.
    pub fn store(&self) -> &dyn ObjectStore {
        &self.store
    }

    /// Adds a snapshot whose tree is in `store()`.
    pub fn add(&mut self, s: &Snapshot) -> Result<Hash> {
        let id = self.store.put(&s.encode()?)?;
        self.add.push(id);
        Ok(id)
    }

    /// Adds `ids` of `set` from the store `from`, with what `known` lacks
    /// of their trees: at most `budget` bytes, and no tree of files longer
    /// than that together, which few objects can make.
    pub fn fetch(
        &mut self,
        from: &dyn ObjectStore,
        set: &Snapshots,
        ids: &[Hash],
        known: &dyn ObjectStore,
        budget: u64,
    ) -> Result<()> {
        let mut c = Copy {
            from,
            into: &self.store,
            known,
            all: false,
            left: budget,
            done: HashSet::new(),
        };
        for s in ids.iter().filter_map(|id| set.all.get(id)) {
            let long = |n: u64, e: &tree::TreeEntry| n.saturating_add(e.size);
            if read_tree(from, &s.tree)?.iter().fold(0, long) > budget {
                return invalid("the snapshots are larger than allowed");
            }
            c.tree(&s.tree)?;
            self.add.push(self.store.put(&s.encode()?)?);
        }
        Ok(())
    }

    pub(super) fn encode(&self) -> String {
        let mut o = String::new();
        self.add.iter().for_each(|id| o += &format!("add {id}\n"));
        self.drop.iter().for_each(|id| o += &format!("drop {id}\n"));
        if let Some(e) = &self.expect {
            let is = e.is.map_or("-".into(), |id| id.to_hex());
            o += &format!("expect {} {is}", e.label);
            e.by.iter().for_each(|k| o += &format!(" {}", to_hex(k)));
            o += "\n";
        }
        o
    }
}

/// Has `r` done, by this process or by the daemon that holds the lock;
/// waits for that at most `wait`.
pub fn submit(r: Request, wait: Duration) -> Result<Reply> {
    check_count(&r.add, &r.drop)?;
    r.store.sync()?; // another opens it
    let (request, reply) = (r.dir.join("request"), r.dir.join("reply"));
    write_atomic(&request, r.encode().as_bytes(), false)?;
    let until = Instant::now() + wait;
    loop {
        if reply.exists() {
            return read_reply(&fs::read_to_string(&reply)?);
        }
        match Folder::open(&r.share) {
            Ok(mut folder) => {
                poll(&mut folder)?;
                if !reply.exists() {
                    let why = "the request was seen, but its reply could not be written";
                    return Err(std::io::Error::other(why).into());
                }
            }
            // Too late to take it back once it is being done.
            Err(Error::Unavailable(_)) if Instant::now() > until => {
                if fs::rename(&request, r.dir.join("withdrawn")).is_ok() {
                    return Err(Error::Unavailable(format!(
                        "{} is in use by a program that takes no snapshots",
                        r.share.display()
                    )));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(Error::Unavailable(_)) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(e),
        }
    }
}

fn read_reply(text: &str) -> Result<Reply> {
    match text.trim_end().split_once(' ').unwrap_or((text, "")) {
        ("done", _) => Ok(Reply::Done),
        ("moved", _) => Ok(Reply::Moved),
        ("locked", why) => Err(Error::Unavailable(why.into())),
        (_, why) => invalid(why.to_string()),
    }
}

/// Does what is asked of `folder`; whether its `HEAD` moved.
pub fn poll(folder: &mut Folder) -> Result<bool> {
    let dir = folder.kide().join("incoming");
    let names = match fs::read_dir(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        r => r?,
    };
    let before = folder.head;
    for e in names {
        let dir = e?.path();
        let (request, taken, reply) = (dir.join("request"), dir.join("taken"), dir.join("reply"));
        // `taken` alone: whoever began it was killed, so it is done again.
        let again = fs::rename(&request, &taken).is_err();
        if (again && !taken.exists()) || reply.exists() {
            continue;
        }
        let answer = match carry_out(folder, &dir, &taken, again) {
            Ok(Reply::Done) => "done -".to_string(),
            Ok(Reply::Moved) => "moved -".to_string(),
            Err(Error::Unavailable(why)) => format!("locked {why}"),
            Err(Error::Invalid(why)) => format!("failed {why}"),
            Err(e) => format!("failed {e}"),
        };
        // An asker that is gone took its directory with it.
        if let Err(e) = write_atomic(&reply, answer.as_bytes(), false) {
            crate::log!("reply {}: {e}", reply.display());
        }
    }
    Ok(folder.head != before)
}

fn carry_out(folder: &mut Folder, dir: &Path, request: &Path, again: bool) -> Result<Reply> {
    if fs::metadata(request)?.len() > MAX_REQUEST {
        return invalid("a request too long");
    }
    let (add, drop, expect) = parse(&fs::read_to_string(request)?)?;
    check_count(&add, &drop)?;
    // Whoever began it may have been killed after `HEAD` moved.
    let live = |id: &Hash| {
        let e = folder.index.0.get(&snapshot_path(id));
        e.is_some_and(|e| e.is_live())
    };
    if again && add.iter().all(live) && !drop.iter().any(live) {
        return Ok(Reply::Done);
    }
    if let Some(e) = &expect {
        let now = Snapshots::of(folder)?.labelled(&e.label, &e.by);
        if now != e.is.into_iter().collect::<Vec<_>>() {
            return Ok(Reply::Moved);
        }
    }
    let from = PackStore::open_read_only(dir.join("objects"))?;
    let store = folder.store.clone();
    let mut c = Copy {
        from: &from,
        into: &*store,
        known: &*store,
        all: true,
        left: u64::MAX,
        done: HashSet::new(),
    };
    let mut new = Vec::new();
    let mut whole = Whole::new(&*store);
    for id in add {
        let s = Snapshot::decode(&from.get(&id)?)?;
        c.tree(&s.tree)?;
        whole.tree(&s.tree)?;
        new.push(s);
    }
    record(folder, &new, &drop)?;
    Ok(Reply::Done)
}

fn check_count(add: &[Hash], drop: &[Hash]) -> Result<()> {
    match add.len().max(drop.len()) {
        n if n > MAX_ADD => invalid(format!("{n} snapshots, over {MAX_ADD}")),
        _ => Ok(()),
    }
}

type Parsed = (Vec<Hash>, Vec<Hash>, Option<Expect>);

fn parse(text: &str) -> Result<Parsed> {
    let (mut add, mut drop, mut expect) = (Vec::new(), Vec::new(), None);
    for line in text.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        match words[..] {
            ["add", id] => add.push(Hash::from_hex(id)?),
            ["drop", id] => drop.push(Hash::from_hex(id)?),
            ["expect", label, is, ref by @ ..] if is_label(label) => {
                let key = |k: &&str| match from_hex(k)?.try_into() {
                    Ok(k) => Ok(k),
                    Err(_) => invalid("a key is 32 bytes"),
                };
                expect = Some(Expect {
                    label: label.into(),
                    is: match is {
                        "-" => None,
                        id => Some(Hash::from_hex(id)?),
                    },
                    by: by.iter().map(key).collect::<Result<_>>()?,
                });
            }
            _ => return invalid(format!("a request line {line:?}")),
        }
    }
    Ok((add, drop, expect))
}

/// Removes what killed askers left a day ago.
pub fn prune(folder: &Folder) {
    let Ok(names) = fs::read_dir(folder.kide().join("incoming")) else {
        return; // none yet
    };
    for e in names {
        // Only a hint fails here: what is left is tried again tomorrow, and
        // an asker may remove its own directory meanwhile.
        let Ok((path, Ok(m))) = e.map(|e| (e.path(), e.metadata())) else {
            continue;
        };
        let age = m.modified().map(|t| SystemTime::now().duration_since(t));
        if m.is_dir() && matches!(age, Ok(Ok(a)) if a > STALE) {
            let _ = fs::remove_dir_all(path);
        }
    }
}

/// A tree and nothing else: below it are files, not other trees or
/// snapshots, so `Copy` goes no deeper than two contents' nodes.
struct Tree;

impl Profile for Tree {
    fn root(&self) -> Want {
        Want::Objects
    }

    fn children(&self, bytes: &[u8]) -> Result<Vec<Link>> {
        let files = tree::decode_chunk(bytes)?.into_iter();
        Ok(files
            .map(|e| Link {
                id: e.root,
                want: Want::Content,
                label: None,
            })
            .collect())
    }
}

/// Copies trees, everything below an object before it, so that a store
/// never holds one without the other (§4.1).
struct Copy<'a> {
    from: &'a dyn ObjectStore,
    into: &'a dyn ObjectStore,
    /// Has some of it already.
    known: &'a dyn ObjectStore,
    /// Whether to look below what `known` has too: it may have a node as
    /// some file's content only, without what is below.
    all: bool,
    /// The bytes that may still be copied.
    left: u64,
    done: HashSet<Hash>,
}

impl Copy<'_> {
    fn tree(&mut self, root: &Hash) -> Result<()> {
        self.object(root, Want::Objects.into())
    }

    fn object(&mut self, id: &Hash, kind: Kind) -> Result<()> {
        if self.done.contains(id) || (self.known.has(id)? && !(self.all && self.from.has(id)?)) {
            return Ok(());
        }
        let bytes = self.from.get(id)?;
        let Some(left) = self.left.checked_sub(bytes.len() as u64) else {
            return invalid("the snapshots are larger than allowed");
        };
        self.left = left;
        for c in children(&Tree, id, kind, &bytes)? {
            self.object(&c.id, c.kind)?;
        }
        self.into.put_known(id, &bytes)?;
        self.done.insert(*id);
        Ok(())
    }
}
