//! The three-way merge of two snapshots, and their difference (§5.10).
//! Where several nearest common ancestors exist, they are merged first and
//! the result is the base, so nothing removed on one side comes back.

use super::set::Snapshots;
use super::trees::{check_size, read_tree};
use crate::error::{Result, invalid};
use crate::format::content::write_content;
use crate::format::manifest::Kind;
use crate::format::tree::TreeEntry;
use crate::hash::Hash;
use crate::iface::ObjectStore;
use crate::load::read_content;
use crate::text::{is_text, merge3_marked, unified};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The longest file merged or compared line by line.
const MAX_TEXT: u64 = 16 << 20;
/// How many levels of common ancestors are merged with one another.
const MAX_DEPTH: usize = 500;
/// How many times ancestors are merged for one merge.
const MAX_MERGES: usize = 1000;

/// A path both sides changed in ways that do not combine. The merge keeps
/// something there; a person or an agent decides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub path: String,
    /// `content`: marked in the text. `binary`, `mode` (only one of the two
    /// is executable) or `type` (a link and a file): ours is kept.
    /// `delete`: one side removed what the other changed, which is kept.
    /// `nesting`: a file where the other side has a directory; the file is
    /// left out.
    pub kind: &'static str,
}

/// The files of a merge; `content` holds what is in no store, by its root.
pub struct Merged {
    pub entries: Vec<TreeEntry>,
    pub conflicts: Vec<Conflict>,
    pub bases: BTreeSet<Hash>,
    pub content: HashMap<Hash, Vec<u8>>,
}

/// What a merge has at a path. Only merged ancestors have more than files:
/// neither side of a later merge may look unchanged against what the
/// ancestors disagreed on, or its decision would be lost untold.
#[derive(Clone, PartialEq, Eq)]
enum Side {
    File(TreeEntry),
    /// One of the two is executable; the content is agreed, or marked.
    Mode(TreeEntry),
    Disputed,
}

impl Side {
    fn entry(&self) -> Option<&TreeEntry> {
        match self {
            Side::File(e) | Side::Mode(e) => Some(e),
            Side::Disputed => None,
        }
    }
}

type Files = BTreeMap<String, Side>;

/// Merges `theirs` into `ours`, both in `set`.
pub fn merge(
    store: &dyn ObjectStore,
    set: &Snapshots,
    ours: &Hash,
    theirs: &Hash,
) -> Result<Merged> {
    let mut m = Merger {
        store,
        set,
        content: HashMap::new(),
        known: HashMap::new(),
        depth: 0,
        merges: 0,
    };
    let (a, b) = ([*ours].into(), [*theirs].into());
    let bases = set.bases(&a, &b);
    let (files, conflicts) = m.merge(&a, &b)?;
    Ok(Merged {
        entries: files
            .into_values()
            .filter_map(|s| s.entry().cloned())
            .collect(),
        conflicts,
        bases,
        content: m.content,
    })
}

struct Merger<'a> {
    store: &'a dyn ObjectStore,
    set: &'a Snapshots,
    content: HashMap<Hash, Vec<u8>>,
    /// The files of the snapshots merged so far, by which they are.
    known: HashMap<BTreeSet<Hash>, Files>,
    depth: usize,
    merges: usize,
}

impl Merger<'_> {
    fn merge(&mut self, a: &BTreeSet<Hash>, b: &BTreeSet<Hash>) -> Result<(Files, Vec<Conflict>)> {
        let base = self.files(&self.set.bases(a, b))?;
        let (a, b) = (self.files(a)?, self.files(b)?);
        self.three_way(&base, &a, &b, false)
    }

    /// The files of `ids`: none for none, one snapshot's, or all merged.
    fn files(&mut self, ids: &BTreeSet<Hash>) -> Result<Files> {
        if let Some(f) = self.known.get(ids) {
            return Ok(f.clone());
        }
        let often = "the two histories cross too often to be merged";
        if self.depth == MAX_DEPTH {
            return invalid(often);
        }
        self.depth += 1;
        let mut rest = ids.iter();
        let mut done: BTreeSet<Hash> = rest.next().copied().into_iter().collect();
        let mut files = match done.first().and_then(|id| self.set.all.get(id)) {
            Some(s) => {
                let entries = read_tree(self.store, &s.tree)?.into_iter();
                entries.map(|e| (e.path.clone(), Side::File(e))).collect()
            }
            None => Files::new(),
        };
        for id in rest {
            self.merges += 1;
            if self.merges > MAX_MERGES {
                return invalid(often);
            }
            let one = [*id].into();
            let base = self.files(&self.set.bases(&done, &one))?;
            let next = self.files(&one)?;
            // Only the last merge's conflicts are anybody's to resolve.
            files = self.three_way(&base, &files, &next, true)?.0;
            done.insert(*id);
        }
        self.depth -= 1;
        self.known.insert(ids.clone(), files.clone());
        Ok(files)
    }

    /// Merges `a`, which may be merged ancestors, and `b`, one snapshot. The
    /// result is a base itself if `ancestors`: it says what is disputed.
    fn three_way(
        &mut self,
        base: &Files,
        a: &Files,
        b: &Files,
        ancestors: bool,
    ) -> Result<(Files, Vec<Conflict>)> {
        let (mut out, mut conflicts) = (Files::new(), Vec::new());
        let paths: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
        for path in paths {
            let (o, x, y) = (base.get(path), a.get(path), b.get(path));
            let agreed = matches!(o, None | Some(Side::File(_)));
            let (kept, kinds) = match (x, y) {
                _ if x == y || (agreed && y == o) => (x.cloned(), vec![]),
                _ if agreed && x == o => (y.cloned(), vec![]),
                (Some(Side::Disputed), _) => (x.cloned(), vec![]),
                (Some(Side::File(a) | Side::Mode(a)), Some(Side::File(b))) => {
                    let (e, kinds) = self.both(o, a, b)?;
                    let unsure = kinds.contains(&"mode") || matches!(x, Some(Side::Mode(_)));
                    let kept = match ancestors {
                        true if kinds.iter().any(|k| !["mode", "content"].contains(k)) => {
                            Side::Disputed
                        }
                        true if unsure => Side::Mode(e),
                        _ => Side::File(e),
                    };
                    (Some(kept), kinds)
                }
                _ if ancestors => (Some(Side::Disputed), vec!["delete"]),
                _ => (x.or(y).cloned(), vec!["delete"]),
            };
            out.extend(kept.map(|e| (path.clone(), e)));
            conflicts.extend(kinds.into_iter().map(|kind| Conflict {
                path: path.clone(),
                kind,
            }));
        }
        nest(&mut out, &mut conflicts, ancestors.then_some(base));
        Ok((out, conflicts))
    }

    /// Both sides have the path and changed it differently.
    fn both(
        &mut self,
        o: Option<&Side>,
        a: &TreeEntry,
        b: &TreeEntry,
    ) -> Result<(TreeEntry, Vec<&'static str>)> {
        let file = |e: &TreeEntry| matches!(e.kind, Kind::Regular | Kind::Executable);
        if !file(a) || !file(b) {
            return Ok((a.clone(), vec!["type"]));
        }
        let mode = match o {
            _ if a.kind == b.kind => Some(a.kind),
            Some(Side::File(o)) if file(o) && a.kind == o.kind => Some(b.kind),
            Some(Side::File(o)) if file(o) => Some(a.kind),
            _ => None,
        };
        let o = o.and_then(Side::entry).filter(|o| file(o));
        let mut out = a.clone();
        out.kind = mode.unwrap_or(a.kind);
        let mut conflicts: Vec<_> = mode.is_none().then_some("mode").into_iter().collect();
        let from = o.map(|o| o.root);
        if a.root == b.root || from == Some(b.root) {
            return Ok((out, conflicts));
        }
        if from == Some(a.root) {
            (out.root, out.size) = (b.root, b.size);
            return Ok((out, conflicts));
        }
        let base = o.map(|o| self.text(o)).transpose()?;
        // `Some(None)`: there is a base, but it is no text.
        let (false, Some(x), Some(y)) = (base == Some(None), self.text(a)?, self.text(b)?) else {
            conflicts.push("binary");
            return Ok((out, conflicts));
        };
        let Some((text, clashes)) = merge3_marked(base.flatten().as_deref(), &x, &y) else {
            conflicts.push("binary"); // too different to compare
            return Ok((out, conflicts));
        };
        if clashes > 0 {
            conflicts.push("content");
        }
        out.root = write_content(&text, &mut |_, _| Ok(()))?.id;
        out.size = text.len() as u64;
        self.content.insert(out.root, text);
        Ok((out, conflicts))
    }

    /// The text of `e`, unless it is none or too long.
    fn text(&self, e: &TreeEntry) -> Result<Option<Vec<u8>>> {
        if let Some(t) = self.content.get(&e.root) {
            return Ok(Some(t.clone()));
        }
        text(self.store, e)
    }
}

fn text(store: &dyn ObjectStore, e: &TreeEntry) -> Result<Option<Vec<u8>>> {
    if e.size > MAX_TEXT || e.kind == Kind::Symlink {
        return Ok(None);
    }
    check_size(store, e)?;
    Ok(Some(read_content(store, &e.root)?).filter(|b| is_text(b)))
}

/// Makes the merged paths a tree again: an empty directory that has files
/// now goes, and a file where a directory is goes too, as a conflict; with
/// `base`, all that is there or was becomes disputed. An empty directory
/// stays disputed if it was, or if only disputed paths are below it.
fn nest(files: &mut Files, conflicts: &mut Vec<Conflict>, base: Option<&Files>) {
    let paths: Vec<String> = files.keys().cloned().collect();
    let below = |p: &str, files: &Files| {
        let dir = format!("{}/", p.strip_suffix('/').unwrap_or(p));
        let from = files.range(dir.clone()..);
        from.take_while(|(q, _)| q.starts_with(&dir))
            .any(|(q, _)| q != p)
    };
    for path in paths {
        if !files.contains_key(&path) || !below(&path, files) {
            continue;
        }
        let was = files.remove(&path);
        if path.ends_with('/') {
            let from = files.range(path.clone()..);
            let mut there = from.take_while(|(q, _)| q.starts_with(&path));
            let unsure = there.all(|(_, s)| *s == Side::Disputed);
            if unsure || was == Some(Side::Disputed) {
                files.insert(path.clone(), Side::Disputed);
            }
        }
        if let Some(base) = base.filter(|_| !path.ends_with('/')) {
            let dir = format!("{path}/");
            let here = |p: &str| p == path || p.starts_with(&dir);
            let all = files.keys().chain(base.keys());
            let mut there: Vec<_> = all.filter(|p| here(p)).cloned().collect();
            there.push(path.clone());
            files.extend(there.into_iter().map(|p| (p, Side::Disputed)));
        }
        if !path.ends_with('/') {
            conflicts.retain(|c| c.path != path);
            conflicts.push(Conflict {
                path,
                kind: "nesting",
            });
        }
    }
    conflicts.sort_by(|a, b| a.path.cmp(&b.path));
}

/// One path that differs between two trees.
pub struct Change {
    pub path: String,
    pub old: Option<TreeEntry>,
    pub new: Option<TreeEntry>,
    /// Unified hunks, if both sides are text or absent.
    pub text: Option<Vec<u8>>,
}

/// Every path that differs from the tree `a` to the tree `b`, in order.
pub fn diff(store: &dyn ObjectStore, a: &Hash, b: &Hash) -> Result<Vec<Change>> {
    if a == b {
        return Ok(Vec::new());
    }
    let files = |root| -> Result<BTreeMap<String, TreeEntry>> {
        let entries = read_tree(store, root)?.into_iter();
        Ok(entries.map(|e| (e.path.clone(), e)).collect())
    };
    let (mut a, mut b) = (files(a)?, files(b)?);
    let paths: BTreeSet<String> = a.keys().chain(b.keys()).cloned().collect();
    let mut out = Vec::new();
    for path in paths {
        let (old, new) = (a.remove(&path), b.remove(&path));
        if old == new {
            continue;
        }
        let side = |e: &Option<TreeEntry>| match e {
            Some(e) => text(store, e),
            None => Ok(Some(Vec::new())),
        };
        let text = match (side(&old)?, side(&new)?) {
            (Some(x), Some(y)) => unified(&x, &y),
            _ => None,
        };
        out.push(Change {
            path,
            old,
            new,
            text,
        });
    }
    Ok(out)
}
