//! A commit's canonical patch (§5.9): every path whose entry differs
//! between two roots, once, in path order, with the version it had before;
//! and the moves its records witness, verified against both roots.

use super::bounded::Bounded;
use super::ledger::Closure;
use super::page::patch_len;
use super::source::{FeedError, FeedResult};
use crate::error::Error;
use crate::folder::compare::{Differ, compare_each};
use crate::format::change::Change;
use crate::format::manifest::{Kind, PathEntry};
use crate::hash::Hash;
use crate::load;
use std::collections::{HashMap, HashSet};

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

/// The commit from `prior` (`None`: no entries) to `resulting`, streamed
/// from the diff: each patch charged to `charge` before it is kept, and
/// what witnessing moves keeps charged to the scratch budget; `TooLarge`
/// if more than `max` paths differ.
pub(super) fn commit(
    store: &Bounded,
    prior: Option<&Hash>,
    resulting: &Hash,
    max: usize,
    charge: &mut Closure,
) -> FeedResult<Commit> {
    let mut w = Witness::default();
    let mut patches = Vec::new();
    let mut refused = None;
    let mut step = |d: Differ| -> FeedResult<()> {
        if patches.len() == max {
            return Err(FeedError::TooLarge(format!("more than {max} patches")));
        }
        let p = patch(store, d, prior.is_some(), &mut w)?;
        charge.charge(patch_len(&p) as u64)?;
        patches.push(p);
        Ok(())
    };
    let each = &mut |d| match step(d) {
        Ok(()) => Ok(true),
        Err(e) => {
            refused = Some(e);
            Ok(false)
        }
    };
    let done = compare_each(store, prior, resulting, each);
    if let Some(e) = refused {
        return Err(e);
    }
    done.map_err(|e| store.error(e))?;
    let moves = w.moves(store)?;
    Ok(Commit { patches, moves })
}

/// What witnessing moves needs of the patches, nothing more: each
/// tombstone whose record has one parent, by path, and each upsert whose
/// record carries a move.
#[derive(Default)]
struct Witness {
    tombstones: HashMap<String, (Hash, Hash)>,
    candidates: Vec<(String, Hash, String, Hash)>,
}

/// The patch of one differing path, noting its lineage in `w`.
fn patch(store: &Bounded, d: Differ, incremental: bool, w: &mut Witness) -> FeedResult<Patch> {
    let fail = |e| store.error(e);
    let before = d.local.as_ref().map(|e| e.version);
    let Some(entry) = d.remote else {
        let Some(prior) = before else {
            return Err(
                Error::Invalid(format!("{} differs but is in neither root", d.path)).into(),
            );
        };
        return Ok(Patch::Remove {
            path: d.path,
            prior,
        });
    };
    let record = load::record(store, &entry.version).map_err(fail)?;
    let live = Kind::of(&record).map_err(fail)?.is_some();
    let prior = before;
    if !incremental {
        return Ok(match live {
            true => Patch::Upsert { entry, prior },
            false => Patch::Tombstone { entry, prior },
        });
    }
    if !live {
        if let (Some(was), [parent]) = (prior, &record.parents[..])
            && was == *parent
        {
            store.scratch(entry.path.len() as u64 + 64)?;
            w.tombstones
                .insert(entry.path.clone(), (entry.version, was));
        }
        return Ok(Patch::Tombstone { entry, prior });
    }
    if let Some(Change::Move { from, to }) = Change::decode(&record.change).map_err(fail)?
        && let Some(source) = moved_from(&entry.path, &from, &to)
    {
        store.scratch((entry.path.len() + source.len()) as u64 + 64)?;
        // An operation record has exactly one parent (Kind::of checked it).
        let parent = record.parents[0];
        w.candidates
            .push((entry.path.clone(), entry.version, source, parent));
    }
    Ok(Patch::Upsert { entry, prior })
}

impl Witness {
    /// The moves the records prove. Each needs: the upsert's record moves a
    /// path (exactly, or below a moved directory) to it; that path is a
    /// tombstone in this commit whose record's one parent is the path's
    /// prior version; and the upsert's record's parent is that version, or
    /// a join whose parents include it. Nothing else is read.
    fn moves(self, store: &Bounded) -> FeedResult<Vec<(WitnessedMove, Option<Hash>)>> {
        let (mut used, mut moves) = (HashSet::new(), Vec::new());
        for (to, to_version, source, parent) in self.candidates {
            let Some(&(tombstone, was)) = self.tombstones.get(&source) else {
                continue;
            };
            if used.contains(&source) {
                continue;
            }
            let mut witness = None;
            if parent != was {
                let join = load::record(store, &parent).map_err(|e| store.error(e))?;
                if !join.is_merge() || !join.parents.contains(&was) {
                    continue;
                }
                witness = Some(parent);
            }
            used.insert(source.clone());
            let m = WitnessedMove {
                from: source,
                to,
                from_version: tombstone,
                to_version,
            };
            moves.push((m, witness));
        }
        Ok(moves)
    }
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
