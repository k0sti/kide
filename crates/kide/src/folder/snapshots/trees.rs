//! Trees (§5.10): read from a directory, checked whole, and written out.

use crate::error::{Result, invalid};
use crate::folder::rules::Rules;
use crate::folder::scan::store_content;
use crate::format::manifest::Kind;
use crate::format::tree::{TreeEntry, build_tree, decode_chunk, validate};
use crate::hash::Hash;
use crate::iface::{ObjectStore, Workspace};
use crate::load::{self, ContentReader};
use crate::names::{Platform, held, nfc};
use crate::time;
use crate::workspace::PlainFolder;
use std::collections::BTreeSet;
use std::path::Path;

/// The entries of the tree `root`, checked as a whole.
pub fn read_tree(store: &dyn ObjectStore, root: &Hash) -> Result<Vec<TreeEntry>> {
    let mut r = ContentReader::open(store, root)?;
    let mut entries: Vec<TreeEntry> = Vec::new();
    while let Some(chunk) = r.next_chunk()? {
        let next = decode_chunk(&chunk)?;
        // Checked while reading: nodes may repeat a chunk without end.
        if let (Some(a), Some(b)) = (entries.last(), next.first())
            && a.path >= b.path
        {
            return invalid(format!("{:?} does not precede {:?}", a.path, b.path));
        }
        entries.extend(next);
    }
    validate(&entries)?;
    Ok(entries)
}

/// Stores the tree of the files in `dir` that `rules` do not ignore. An
/// ignored file that `known` has is refused: a changed rule would remove it
/// without a word. So is a file that changes meanwhile.
pub fn tree_of_dir(
    store: &dyn ObjectStore,
    dir: &Path,
    rules: &Rules,
    known: &[TreeEntry],
) -> Result<Hash> {
    let ws = PlainFolder::read_only(dir);
    let known: BTreeSet<&str> = known.iter().map(|e| e.path.as_str()).collect();
    let mut entries = Vec::new();
    for (path, m) in ws.list()? {
        if rules.ignores(&path) {
            if known.contains(path.as_str()) {
                return invalid(format!(
                    "{path:?} is in the snapshot before, but a rule ignores it now"
                ));
            }
            continue;
        }
        let root = store_content(store, &mut *ws.open(&path)?)?;
        if ws.stat(&path)? != Some(m) {
            return invalid(format!("{path:?} changed while it was read; try again"));
        }
        entries.push(TreeEntry {
            path,
            kind: m.kind,
            root: root.id,
            size: m.size,
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(build_tree(&entries, &mut |id, b| store.put_known(id, b))?.id)
}

/// The longest target of a link.
const MAX_LINK: u64 = 65_536;

/// A tree says how long its files are, and a node how long its content is:
/// they agree, so that nothing is read which is longer than it seemed.
pub(super) fn check_size(store: &dyn ObjectStore, e: &TreeEntry) -> Result<()> {
    if load::node(store, &e.root)?.bytes() != e.size {
        return invalid(format!("{:?} has another size than its tree says", e.path));
    }
    match e.kind == Kind::Symlink && e.size > MAX_LINK {
        true => invalid(format!("the link {:?} has a target too long", e.path)),
        false => Ok(()),
    }
}

/// Writes `entries` into the empty directory `dir`; `read` gives a file's
/// bytes if they are not in `store`. Refuses names this device would
/// confuse or cannot have, before writing anything. A crash may lose what was
/// written; the snapshot still has it.
pub fn checkout(
    store: &dyn ObjectStore,
    entries: &[TreeEntry],
    dir: &Path,
    read: &dyn Fn(&Hash) -> Option<Vec<u8>>,
) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    if std::fs::read_dir(dir)?.next().is_some() {
        return invalid(format!("{} is not empty", dir.display()));
    }
    validate(entries)?;
    let names: BTreeSet<_> = entries.iter().map(|e| nfc(&e.path)).collect();
    let live = entries.iter().map(|e| (e.path.as_str(), false));
    let (cannot, _) = held(live, &Platform::current());
    if names.len() != entries.len() || !cannot.is_empty() {
        return invalid(format!(
            "the tree has names this device would confuse or cannot have: {cannot:?}"
        ));
    }
    for e in entries.iter().filter(|e| read(&e.root).is_none()) {
        check_size(store, e)?;
    }
    let ws = PlainFolder::new(dir).without_fsync();
    let now = time::now();
    for e in entries {
        match read(&e.root) {
            Some(b) => ws.write(&e.path, e.kind, &mut &b[..], now)?,
            None => {
                let mut content = ContentReader::open(store, &e.root)?;
                ws.write(&e.path, e.kind, &mut content, now)?
            }
        };
    }
    Ok(())
}
