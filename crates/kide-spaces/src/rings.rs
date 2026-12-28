//! Which Spaces depend on one another.

use crate::types::SpaceId;
use std::collections::{BTreeSet, HashMap};

/// Those that `from` leads to by `next`, in groups that lead round to one
/// another, each group after those it leads to (Tarjan).
pub(crate) fn rings(
    from: SpaceId,
    next: impl Fn(&SpaceId) -> BTreeSet<SpaceId>,
) -> Vec<Vec<SpaceId>> {
    let mut out = Vec::new();
    // By Space, when it was met and the earliest one on `path` it leads to.
    let mut met: HashMap<SpaceId, (usize, usize)> = HashMap::from([(from, (0, 0))]);
    let mut done: BTreeSet<SpaceId> = BTreeSet::new();
    let mut path = vec![from];
    let mut work = vec![(from, next(&from).into_iter())];
    while let Some((s, left)) = work.last_mut() {
        let s = *s;
        if let Some(to) = left.next() {
            let n = met.len();
            match met.get(&to).copied() {
                None => {
                    met.insert(to, (n, n));
                    path.push(to);
                    work.push((to, next(&to).into_iter()));
                }
                Some((at, _)) if !done.contains(&to) => lower(&mut met, &s, at),
                Some(_) => {}
            }
            continue;
        }
        work.pop();
        let (at, low) = met[&s];
        if let Some((above, _)) = work.last() {
            lower(&mut met, above, low);
        }
        if at == low {
            let first = path.iter().rposition(|x| *x == s).unwrap_or(0);
            let ring = path.split_off(first);
            done.extend(&ring);
            out.push(ring);
        }
    }
    out
}

fn lower(met: &mut HashMap<SpaceId, (usize, usize)>, s: &SpaceId, to: usize) {
    if let Some((_, low)) = met.get_mut(s) {
        *low = to.min(*low);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kide::hash::Hash;

    #[test]
    fn what_leads_round_is_together_and_comes_after_what_it_leads_to() {
        // 0 -> 1 -> 2 -> 1, 2 -> 3, 0 -> 4 -> 4, 3 -> 5
        let edges = [(0, 1), (1, 2), (2, 1), (2, 3), (0, 4), (4, 4), (3, 5)];
        let id = |n: u8| SpaceId(Hash([n; 32]));
        let next = |s: &SpaceId| {
            let from = edges.iter().filter(|(a, _)| id(*a) == *s);
            from.map(|(_, b)| id(*b)).collect()
        };
        let mut all = rings(id(0), next);
        all.iter_mut().for_each(|r| r.sort());
        let at = |r: &[u8]| {
            let r: Vec<SpaceId> = r.iter().map(|n| id(*n)).collect();
            all.iter().position(|x| *x == r).unwrap()
        };
        assert_eq!(all.len(), 5);
        assert!(at(&[5]) < at(&[3]) && at(&[3]) < at(&[1, 2]));
        assert!(at(&[1, 2]) < at(&[0]) && at(&[4]) < at(&[0]));
    }
}
