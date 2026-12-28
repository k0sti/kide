//! One Space's access log as an indexed DAG. Events are ordered by
//! (number of ancestors, id): a causal order that is the same on every peer
//! and on every causally closed part of the log.

use crate::format::AccessEvent;
use crate::types::SpaceId;
use kide::hash::Hash;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A set of event indices.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Bits(Vec<u64>);

impl Bits {
    pub fn new(n: usize) -> Bits {
        Bits(vec![0; n.div_ceil(64)])
    }

    /// Adds `i`; whether it was absent.
    pub fn set(&mut self, i: usize) -> bool {
        let new = !self.has(i);
        self.0[i / 64] |= 1 << (i % 64);
        new
    }

    pub fn has(&self, i: usize) -> bool {
        self.0[i / 64] >> (i % 64) & 1 == 1
    }

    pub fn union(&mut self, other: &Bits) {
        self.0.iter_mut().zip(&other.0).for_each(|(a, b)| *a |= b);
    }

    pub fn minus(&self, other: &Bits) -> Bits {
        Bits(self.0.iter().zip(&other.0).map(|(a, b)| a & !b).collect())
    }

    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.0.len() * 64).filter(|i| self.has(*i))
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|w| *w == 0)
    }

    fn count(&self) -> u32 {
        self.0.iter().map(|w| w.count_ones()).sum()
    }
}

pub(crate) struct Log<'a> {
    pub ids: Vec<Hash>,
    pub events: Vec<&'a AccessEvent>,
    pub parents: Vec<Vec<usize>>,
    /// How many events cite each one.
    pub children: Vec<usize>,
    /// Strict ancestors.
    pub anc: Vec<Bits>,
    pub index: HashMap<Hash, usize>,
    /// Events of another Space.
    pub foreign: BTreeSet<Hash>,
    /// Events with an ancestor that is not here.
    pub incomplete: BTreeSet<Hash>,
}

impl<'a> Log<'a> {
    pub fn build(space: SpaceId, all: &'a BTreeMap<Hash, AccessEvent>) -> Log<'a> {
        let foreign: BTreeSet<Hash> = all
            .iter()
            .filter(|(_, e)| e.space != space)
            .map(|(id, _)| *id)
            .collect();
        // Any causal order first, to count ancestors.
        let mut waiting: HashMap<Hash, usize> = HashMap::new();
        let mut children: HashMap<Hash, Vec<Hash>> = HashMap::new();
        let mut ready = Vec::new();
        for (id, e) in all.iter().filter(|(id, _)| !foreign.contains(id)) {
            waiting.insert(*id, e.parents.len());
            e.parents
                .iter()
                .for_each(|p| children.entry(*p).or_default().push(*id));
            if e.parents.is_empty() {
                ready.push(*id);
            }
        }
        let mut order: Vec<Hash> = Vec::new();
        while let Some(id) = ready.pop() {
            order.push(id);
            for c in children.get(&id).into_iter().flatten() {
                if let Some(n) = waiting.get_mut(c) {
                    *n -= 1;
                    if *n == 0 {
                        ready.push(*c);
                    }
                }
            }
        }
        let n = order.len();
        let place: HashMap<Hash, usize> = order.iter().enumerate().map(|(i, x)| (*x, i)).collect();
        let mut anc: Vec<Bits> = Vec::with_capacity(n);
        for id in &order {
            let mut b = Bits::new(n);
            for p in &all[id].parents {
                b.union(&anc[place[p]]);
                b.set(place[p]);
            }
            anc.push(b);
        }
        // The canonical order, and everything renumbered to it.
        let mut by: Vec<usize> = (0..n).collect();
        by.sort_by_key(|i| (anc[*i].count(), order[*i]));
        let ids: Vec<Hash> = by.iter().map(|i| order[*i]).collect();
        let index: HashMap<Hash, usize> = ids.iter().enumerate().map(|(i, x)| (*x, i)).collect();
        let events: Vec<&AccessEvent> = ids.iter().map(|id| &all[id]).collect();
        let parents: Vec<Vec<usize>> = events
            .iter()
            .map(|e| e.parents.iter().map(|p| index[p]).collect())
            .collect();
        let mut anc: Vec<Bits> = Vec::with_capacity(n);
        let mut cited = vec![0; n];
        for ps in &parents {
            let mut b = Bits::new(n);
            for p in ps {
                cited[*p] += 1;
                b.union(&anc[*p]);
                b.set(*p);
            }
            anc.push(b);
        }
        let incomplete = all
            .keys()
            .filter(|id| !foreign.contains(id) && !index.contains_key(id))
            .copied()
            .collect();
        Log {
            ids,
            events,
            parents,
            children: cited,
            anc,
            index,
            foreign,
            incomplete,
        }
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn none(&self) -> Bits {
        Bits::new(self.len())
    }

    /// `heads` with all their ancestors; heads not in the log are skipped.
    pub fn closure<'h>(&self, heads: impl IntoIterator<Item = &'h Hash>) -> Bits {
        let mut out = self.none();
        for i in heads.into_iter().filter_map(|h| self.index.get(h)) {
            out.union(&self.anc[*i]);
            out.set(*i);
        }
        out
    }

    /// The members of `of` that no other member descends from.
    pub fn maximal(&self, of: &[usize]) -> Vec<usize> {
        let mut below = self.none();
        of.iter().for_each(|i| below.union(&self.anc[*i]));
        of.iter().filter(|i| !below.has(**i)).copied().collect()
    }

    pub fn concurrent(&self, a: usize, b: usize) -> bool {
        a != b && !self.anc[a].has(b) && !self.anc[b].has(a)
    }
}
