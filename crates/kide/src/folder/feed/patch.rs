//! A commit's canonical patch (§5.9): every path whose entry differs
//! between two roots, once, in path order, with the version it had before;
//! and the moves its records witness, verified against both roots.

use crate::error::{Result, invalid};
use crate::folder::compare::compare_at_most;
use crate::format::change::Change;
use crate::format::manifest::{Kind, PathEntry};
use crate::format::record::Record;
use crate::hash::Hash;
use crate::iface::ObjectStore;
use crate::load;
use std::collections::{BTreeMap, HashMap, HashSet};

/// What a commit did to one path. `prior` is the path's version in the
/// prior root; `None` means proven absent there (always, in a snapshot).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Patch {
    /// A live entry.
    Upsert {
        entry: PathEntry,
        prior: Option<Hash>,
    },
    /// An entry whose record is a tombstone.
    Tombstone {
        entry: PathEntry,
        prior: Option<Hash>,
    },
    /// The path's entry is gone from the manifest.
    Remove { path: String, prior: Hash },
}

impl Patch {
    pub fn path(&self) -> &str {
        match self {
            Patch::Upsert { entry, .. } | Patch::Tombstone { entry, .. } => &entry.path,
            Patch::Remove { path, .. } => path,
        }
    }
}

/// A move whose records prove it (§5.2): `to`'s record moved `from`'s
/// prior version, and `from` became a tombstone after that version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessedMove {
    pub from: String,
    pub to: String,
    pub from_version: Hash,
    pub to_version: Hash,
}

/// A commit's patches, and its moves, each with the join record that
/// witnesses it if its destination's parent is one.
pub struct Commit {
    pub patches: Vec<Patch>,
    pub moves: Vec<(WitnessedMove, Option<Hash>)>,
}

/// The commit from `prior` (`None`: no entries) to `resulting`, or `None`
/// if more than `max` paths differ.
pub fn commit(
    store: &dyn ObjectStore,
    prior: Option<&Hash>,
    resulting: &Hash,
    max: usize,
) -> Result<Option<Commit>> {
    let Some(differ) = compare_at_most(store, prior, resulting, max)? else {
        return Ok(None);
    };
    let mut c = Commit {
        patches: Vec::with_capacity(differ.len()),
        moves: Vec::new(),
    };
    let mut records = HashMap::new();
    for d in differ {
        let before = d.local.as_ref().map(|e| e.version);
        let Some(entry) = d.remote else {
            let Some(prior) = before else {
                return invalid(format!("{} differs but is in neither root", d.path));
            };
            c.patches.push(Patch::Remove {
                path: d.path,
                prior,
            });
            continue;
        };
        let record = load::record(store, &entry.version)?;
        let live = Kind::of(&record)?.is_some();
        records.insert(entry.version, record);
        c.patches.push(match live {
            true => Patch::Upsert {
                entry,
                prior: before,
            },
            false => Patch::Tombstone {
                entry,
                prior: before,
            },
        });
    }
    if prior.is_some() {
        c.moves = witness_moves(store, &c.patches, &records)?;
    }
    Ok(Some(c))
}

/// Finds the moves the records prove. Each needs: the upsert's record
/// moves a path (exactly, or below a moved directory) to it; that path is
/// a tombstone in this commit whose record's one parent is the path's prior
/// version; and the upsert's record's parent is that version, or a join
/// whose parents include it. Nothing else is read; otherwise no move.
fn witness_moves(
    store: &dyn ObjectStore,
    patches: &[Patch],
    records: &HashMap<Hash, Record>,
) -> Result<Vec<(WitnessedMove, Option<Hash>)>> {
    let tombstones: BTreeMap<&str, (Hash, Option<Hash>)> = patches
        .iter()
        .filter_map(|p| match p {
            Patch::Tombstone { entry, prior } => {
                Some((entry.path.as_str(), (entry.version, *prior)))
            }
            _ => None,
        })
        .collect();
    let (mut used, mut moves) = (HashSet::new(), Vec::new());
    for p in patches {
        let Patch::Upsert { entry, .. } = p else {
            continue;
        };
        let record = &records[&entry.version];
        let Some(Change::Move { from, to }) = Change::decode(&record.change)? else {
            continue;
        };
        let Some(source) = moved_from(&entry.path, &from, &to) else {
            continue;
        };
        let Some(&(tombstone, Some(was))) = tombstones.get(source.as_str()) else {
            continue;
        };
        if records[&tombstone].parents != [was] || used.contains(&source) {
            continue;
        }
        // An operation record has exactly one parent (Kind::of checked it).
        let parent = record.parents[0];
        let mut witness = None;
        if parent != was {
            let join = load::record(store, &parent)?;
            if !join.is_merge() || !join.parents.contains(&was) {
                continue;
            }
            witness = Some(parent);
        }
        used.insert(source.clone());
        let m = WitnessedMove {
            from: source,
            to: entry.path.clone(),
            from_version: tombstone,
            to_version: entry.version,
        };
        moves.push((m, witness));
    }
    Ok(moves)
}

/// The source of `path` under a move of `from` to `to`: `from` itself, or
/// the same remainder below a moved directory.
fn moved_from(path: &str, from: &str, to: &str) -> Option<String> {
    if path == to {
        return Some(from.into());
    }
    let rest = path.strip_prefix(to).filter(|_| to.ends_with('/'))?;
    Some(format!("{from}{rest}"))
}
