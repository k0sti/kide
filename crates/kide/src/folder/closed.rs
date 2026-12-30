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
    let known = Known::of(folder);
    let changes = p.changes(&folder.index).into_iter();
    let versions = changes.filter_map(|(path, t)| Some((t?.version, kind(path))));
    known.closed(folder, versions.collect())
}

fn kind(path: &str) -> Kind {
    Kind::from(want(path))
}

/// The versions `HEAD` names, with how each is wanted.
pub(super) struct Known(HashMap<Hash, Vec<Kind>>);

impl Known {
    pub(super) fn of(folder: &Folder) -> Known {
        let mut known: HashMap<Hash, Vec<Kind>> = HashMap::new();
        for (path, e) in &folder.index.0 {
            known.entry(e.version).or_default().push(kind(path));
        }
        Known(known)
    }

    /// Checks the version `id` as one at `path`.
    pub(super) fn needs(&self, folder: &Folder, path: &str, id: Hash) -> Result<()> {
        self.closed(folder, vec![(id, kind(path))])
    }

    fn closed(&self, folder: &Folder, mut todo: Vec<(Hash, Kind)>) -> Result<()> {
        let store = &*folder.store;
        let mut seen = HashSet::new();
        while let Some((id, kind)) = todo.pop() {
            let stored = self.0.get(&id).into_iter().flatten();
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
}
