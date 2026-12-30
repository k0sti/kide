//! Whether everything a pull brings is stored with all it needs (§4.1). A
//! store tells no kinds apart: a file may hold the bytes of a record or a
//! node, whose links then lead nowhere, and a fetch takes it for the real
//! one. So before `HEAD` names a version, what is below it is looked for,
//! up to what `HEAD` names already.

use super::Folder;
use super::net::{Manifests, want};
use super::plan::Plan;
use crate::error::{Result, invalid};
use crate::hash::Hash;
use crate::walk::{Kind, children};
use std::collections::{HashMap, HashSet};

/// Checks every version `p` changes: `NotFound` for an object it needs and
/// the store lacks.
pub(super) fn closed(folder: &Folder, p: &Plan) -> Result<()> {
    let changes = p.changes(&folder.index).into_iter();
    needs(
        folder,
        changes.filter_map(|(path, t)| Some((path, t?.version))),
    )
}

/// Checks each version, as a version at its path.
pub(super) fn needs<'a>(
    folder: &Folder,
    versions: impl Iterator<Item = (&'a str, Hash)>,
) -> Result<()> {
    let store = &*folder.store;
    let kind = |path: &str| Kind::from(want(path));
    let mut known: HashMap<Hash, Vec<Kind>> = HashMap::new();
    for (path, e) in &folder.index.0 {
        known.entry(e.version).or_default().push(kind(path));
    }
    let mut todo: Vec<(Hash, Kind)> = versions.map(|(path, v)| (v, kind(path))).collect();
    let mut seen = HashSet::new();
    while let Some((id, kind)) = todo.pop() {
        let stored = known.get(&id).into_iter().flatten();
        if stored.copied().any(|k| k.covers(kind)) || !seen.insert((id, kind)) {
            continue;
        }
        if let Kind::Chunk { len, .. } = kind
            && kind.is_leaf()
        {
            let size = store.size(&id)?; // its bytes were checked when stored
            if size != len {
                return invalid(format!("chunk {id} of {size} bytes, not {len}"));
            }
            continue;
        }
        let below = children(&Manifests, &id, kind, &store.get(&id)?)?;
        todo.extend(below.into_iter().map(|c| (c.id, c.kind)));
    }
    Ok(())
}
