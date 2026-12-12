//! A commit's effects (§5.9): the paths whose entries differ between two
//! roots, each an explicit upsert, tombstone, witnessed move or removal.

use crate::error::Result;
use crate::folder::compare::{Differ, compare_at_most};
use crate::format::change::Change;
use crate::format::manifest::{Kind, PathEntry};
use crate::hash::Hash;
use crate::iface::ObjectStore;
use crate::load;
use std::collections::HashSet;

/// What one commit did to one path. Entries are the resulting manifest's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// A live entry, new or changed; `content` is its record's content root.
    Upsert {
        entry: PathEntry,
        kind: Kind,
        content: Hash,
    },
    /// The entry's record is a tombstone.
    Tombstone { entry: PathEntry },
    /// A move witnessed by the record's own move metadata (§5.2): `from`
    /// became a tombstone in the same commit. It stands for both paths.
    Move {
        from: PathEntry,
        to: PathEntry,
        kind: Kind,
        content: Hash,
    },
    /// The path has no entry any more.
    Removed { path: String },
}

/// Metadata bytes an effect counts for against page and pin bounds: its
/// paths plus a fixed 160 for ids, numbers and framing.
const FIXED: usize = 160;

impl Effect {
    pub fn path(&self) -> &str {
        match self {
            Effect::Upsert { entry, .. } | Effect::Tombstone { entry } => &entry.path,
            Effect::Move { to, .. } => &to.path,
            Effect::Removed { path } => path,
        }
    }

    pub fn size(&self) -> usize {
        let from = match self {
            Effect::Move { from, .. } => from.path.len(),
            _ => 0,
        };
        FIXED + self.path().len() + from
    }
}

/// The effects from `prior` (`None`: no entries) to `resulting`, in path
/// order, or `None` if more than `max` paths differ. Moves are looked for
/// only between two roots.
pub fn effects(
    store: &dyn ObjectStore,
    prior: Option<&Hash>,
    resulting: &Hash,
    max: usize,
) -> Result<Option<Vec<Effect>>> {
    let Some(differ) = compare_at_most(store, prior, resulting, max)? else {
        return Ok(None);
    };
    let mut out = Vec::with_capacity(differ.len());
    for d in &differ {
        out.push(effect(store, d)?);
    }
    if prior.is_some() {
        pair_moves(&mut out);
    }
    Ok(Some(out))
}

fn effect(store: &dyn ObjectStore, d: &Differ) -> Result<Effect> {
    let Some(entry) = d.remote.clone() else {
        return Ok(Effect::Removed {
            path: d.path.clone(),
        });
    };
    let record = load::record(store, &entry.version)?;
    Ok(match Kind::of(&record)? {
        None => Effect::Tombstone { entry },
        Some(kind) => {
            let content = record.root;
            match Change::decode(&record.change)? {
                Some(Change::Move { from, to }) => match moved_from(&entry.path, &from, &to) {
                    Some(source) => Effect::Move {
                        from: PathEntry {
                            path: source,
                            version: Hash::ZERO,
                            size: 0,
                            mtime: 0,
                        },
                        to: entry,
                        kind,
                        content,
                    },
                    None => Effect::Upsert {
                        entry,
                        kind,
                        content,
                    },
                },
                _ => Effect::Upsert {
                    entry,
                    kind,
                    content,
                },
            }
        }
    })
}

/// The source of `path` under a move of `from` to `to`: the path itself,
/// or a descendant of a moved directory (§5.2).
fn moved_from(path: &str, from: &str, to: &str) -> Option<String> {
    if path == to {
        return Some(from.into());
    }
    let rest = path.strip_prefix(to).filter(|_| to.ends_with('/'))?;
    Some(format!("{from}{rest}"))
}

/// Keeps a move only where its source became a tombstone in this commit,
/// then drops that tombstone, folded into the move; other candidates
/// become upserts. No move is ever inferred from content.
fn pair_moves(out: &mut Vec<Effect>) {
    let tombstones: Vec<(String, PathEntry)> = out
        .iter()
        .filter_map(|e| match e {
            Effect::Tombstone { entry } => Some((entry.path.clone(), entry.clone())),
            _ => None,
        })
        .collect();
    let find = |p: &str| {
        tombstones
            .binary_search_by(|t| t.0.as_str().cmp(p))
            .ok()
            .map(|i| tombstones[i].1.clone())
    };
    let mut folded = HashSet::new();
    for e in out.iter_mut() {
        let Effect::Move {
            from,
            to,
            kind,
            content,
        } = e
        else {
            continue;
        };
        *e = match find(&from.path) {
            Some(tombstone) if folded.insert(tombstone.path.clone()) => Effect::Move {
                from: tombstone,
                to: to.clone(),
                kind: *kind,
                content: *content,
            },
            _ => Effect::Upsert {
                entry: to.clone(),
                kind: *kind,
                content: *content,
            },
        };
    }
    out.retain(|e| !matches!(e, Effect::Tombstone { entry } if folded.contains(&entry.path)));
}
