//! Who gave whom their admin rights, and what a removal ends.
//!
//! Each event that makes someone an admin is a **grant**. It lies below the
//! grant its signer acted by and all that one lies below, which never
//! changes. If its signer held several, it goes by all of them, and someone
//! is above it who is above it on each of these ways (`Node::under`). A
//! removal ends only grants its signer is above, so no two admins can end
//! each other's, and nothing has to be ranked: whether a grant holds depends
//! only on grants above it. The owner of a Space or a group is above every
//! grant on its list.
//!
//! An event without effect is **void**:
//! - all grants its signer acted by were ended by someone above them who did
//!   not know the event, or were void themselves. Whoever is above vouches
//!   for an event by building on it or listing it (`seen`);
//! - the Space, or one on the way up to where its signer has their rights,
//!   moved or dropped its own list meanwhile, and they have no rights after
//!   that;
//! - it is a removal of someone who is still an admin, as its signer turned
//!   out not to be above all their grants. It still ends those they are above;
//! - its device was removed, and neither the removal, the person nor someone
//!   above vouches for it.
//!
//! Whoever leaves gives up their own grants, and that undoes nothing else.
//!
//! What an event may do is judged by what it cites, who is an admin now by
//! all that is known. In rare histories someone is shown as an admin whom the
//! events they build on do not make one: their changes are refused until
//! someone above adds them again, or the owner recovers the Space.
//!
//! Known limit: a peer that was invited and lacks the Spaces above cannot
//! tell when an event cites a false state of them. It takes what others
//! refuse, and they then refuse what it builds on that.

use crate::dag::{Eval, EvaluatedSpace, Raw, When, is_circle, key_owner};
use crate::error::{Error, Result};
use crate::format::{AccessEvent, CreateEvent};
use crate::log::{Bits, Log};
use crate::state::{State, Void, fold, makes_private};
use crate::types::{Role, RuleOp, SpaceId};
use kide::auth::PeerKey;
use kide::hash::{Hash, h};
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

/// The most grants from the owner down to an admin.
pub(crate) const MAX_GRANTS: usize = 64;

/// The most grants one admin holds that differ in who is above them. More
/// add nothing, unless they are nearer to the owner.
pub(crate) const MAX_HOLDS: usize = 16;

/// One grant of admin rights.
#[derive(Debug)]
pub(crate) struct Node {
    pub id: Hash,
    /// The grants its signer acted by; none for the owner.
    by: Vec<Rc<Node>>,
    /// Names the set `by`: whoever is above one grant is above all that have
    /// the same.
    pub ways: Hash,
    pub depth: usize,
}

impl Node {
    /// The grant `id` by someone who acted by `by`.
    pub fn below(id: Hash, by: &[Hold]) -> Node {
        Node::new(id, by.iter().map(|h| h.node.clone()).collect())
    }

    fn new(id: Hash, by: Vec<Rc<Node>>) -> Node {
        let ids: BTreeSet<Hash> = by.iter().map(|n| n.id).collect();
        let ids: Vec<u8> = ids.iter().flat_map(|x| x.0).collect();
        Node {
            id,
            ways: h(&ids),
            depth: by.iter().map(|n| n.depth + 1).max().unwrap_or(0),
            by,
        }
    }

    /// Whether this is the right of an owner.
    pub fn is_root(&self) -> bool {
        self.by.is_empty()
    }

    /// Whether the grants `has` accepts are together above this one: on each
    /// way from it up to the owner is one of them. So one more grant to
    /// someone never puts anyone else above those they add.
    pub fn under(&self, has: &mut dyn FnMut(&Hash) -> Result<bool>) -> Result<bool> {
        self.reach(has, &mut HashMap::new())
    }

    fn reach(
        &self,
        has: &mut dyn FnMut(&Hash) -> Result<bool>,
        met: &mut HashMap<Hash, bool>,
    ) -> Result<bool> {
        for n in &self.by {
            let ok = match met.get(&n.id) {
                Some(ok) => *ok,
                None => {
                    let ok = has(&n.id)? || n.reach(has, met)?;
                    met.insert(n.id, ok);
                    ok
                }
            };
            if !ok {
                return Ok(false);
            }
        }
        Ok(!self.by.is_empty())
    }
}

/// The right of whoever founded or owns `space`, which no one ends.
pub(crate) fn root(space: SpaceId, key: &PeerKey) -> Rc<Node> {
    Rc::new(Node::below(founding(space, key), &[]))
}

fn founding(space: SpaceId, key: &PeerKey) -> Hash {
    h(&[&space.0.0[..], &key[..]].concat())
}

/// The grant that is above all others on the list of a personal Space
/// or a group.
pub(crate) fn owning(space: SpaceId, create: &CreateEvent) -> Option<Hash> {
    key_owner(create).map(|k| founding(space, &k))
}

/// Where a grant that an event used is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// On the Space's own list: the granting event, or none for one of the first admins.
    Here(Option<usize>),
    There(SpaceId),
    Always,
}

#[derive(Clone, Debug)]
pub(crate) struct Hold {
    pub node: Rc<Node>,
    pub at: Place,
}

/// The grants each admin on a list holds.
pub(crate) type Holds = BTreeMap<PeerKey, Vec<Hold>>;
type ById = HashMap<Hash, Hold>;
/// Events that end someone's rights, or may.
type Ends = Vec<(usize, Result<()>)>;
type EndsOf = HashMap<(SpaceId, PeerKey, [bool; 2]), Rc<Ends>>;
/// A move, a signer, and whether they recover, move or make an admin.
type AfterMove = (usize, PeerKey, [bool; 3]);

/// What a closed part of a log adds up to.
#[derive(Clone)]
pub(crate) struct View {
    pub state: State,
    pub holds: Rc<Holds>,
    pub void: Rc<Void>,
    /// Whether one more event changes this only by what it says. Not if it
    /// may vouch for a void one, or free the last admin to leave.
    pub settled: bool,
}

#[derive(Clone, Debug)]
pub(crate) enum Status {
    Valid,
    Rejected(String),
    /// Something it depends on is not here.
    Pending(String),
}

/// What is known for good of a valid event.
#[derive(Clone, Default)]
pub(crate) struct Fact {
    /// The grants its signer acted by. Empty if only an invitation vouches
    /// for it.
    pub by: Vec<Hold>,
    /// The admin rights it gives, if its key had none as good.
    pub gives: Option<(PeerKey, Rc<Node>)>,
    /// The parent after it, if it moves the Space or drops its list.
    pub basis: Option<Option<SpaceId>>,
    /// The parent before it.
    pub parent: Option<SpaceId>,
    /// The other Spaces whose cited state it relies on.
    pub relies: Vec<SpaceId>,
    /// The grants it ended of someone else, as it cites them.
    pub ended: Vec<Hash>,
}

/// The grants the signer of an event had in the Spaces above, as cited.
#[derive(Clone, Debug, Default)]
pub(crate) struct Wide {
    /// Those found before the event cites wrongly or something is missing.
    pub holds: Vec<Hold>,
    /// Whether something was missing, so that there may be more.
    pub missing: bool,
}

/// What events relied on of another Space's log.
#[derive(Clone)]
pub(crate) struct Relied {
    /// With all that builds on.
    pub known: Bits,
    /// One that is not here.
    pub missing: Option<Hash>,
}

impl Relied {
    fn none(theirs: &Log) -> Relied {
        Relied {
            known: theirs.none(),
            missing: None,
        }
    }

    fn cited(heads: Option<&Vec<Hash>>, theirs: &Log) -> Rc<Relied> {
        let mut heads = heads.into_iter().flatten();
        Rc::new(Relied {
            known: theirs.closure(heads.clone()),
            missing: heads.find(|h| !theirs.index.contains_key(h)).copied(),
        })
    }
}

/// One log and the lasting verdicts on its events. The verdicts are never
/// borrowed while another Space is consulted: that may lead back here.
pub(crate) struct Checked<'a> {
    pub log: Log<'a>,
    pub raw: Raw<'a>,
    pub trusted: Bits,
    pub status: RefCell<Vec<Option<Status>>>,
    facts: RefCell<Vec<Rc<Fact>>>,
    /// Views after events, dropped once every event that cites one used it.
    pub after: RefCell<Vec<Option<Rc<View>>>>,
    first_admins: Holds,
    /// By key: the events that grant it admin rights, and that end them.
    grants: RefCell<HashMap<PeerKey, Vec<usize>>>,
    ends: HashMap<PeerKey, Vec<usize>>,
    /// The events that used each grant.
    used: RefCell<HashMap<Hash, Vec<usize>>>,
    /// The signer's grants in the Spaces above, as cited (`Eval::wide`).
    pub wide: RefCell<HashMap<usize, Rc<Wide>>>,
    /// By Space and event: what it and those before it relied on of that.
    relied: RefCell<HashMap<SpaceId, HashMap<usize, Rc<Relied>>>>,
}

/// The key that is no admin after `op`.
pub(crate) fn demoted(op: &RuleOp) -> Option<&PeerKey> {
    match op {
        RuleOp::MemberRemove { key } => Some(key),
        RuleOp::RoleSet { key, role } | RuleOp::MemberAdd { key, role, .. } => {
            (*role != Role::Admin).then_some(key)
        }
        _ => None,
    }
}

/// The key that is on the list as an admin after `ev`.
pub(crate) fn promoted(ev: &AccessEvent) -> Option<PeerKey> {
    match &ev.op {
        RuleOp::RoleSet { key, role } | RuleOp::MemberAdd { key, role, .. } => {
            (*role == Role::Admin).then_some(*key)
        }
        RuleOp::SetAccessMode { explicit: true } | RuleOp::AdminRecover { .. } => Some(ev.signer),
        _ => None,
    }
}

fn first_admins(id: SpaceId, create: &CreateEvent) -> Holds {
    let top = root(id, &create.signer);
    let hold = |k: &PeerKey| Hold {
        node: Rc::new(Node::new(founding(id, k), vec![top.clone()])),
        at: Place::Here(None),
    };
    create.admins.iter().map(|k| (*k, vec![hold(k)])).collect()
}

impl<'a> Checked<'a> {
    pub fn new(id: SpaceId, raw: Raw<'a>) -> Checked<'a> {
        let log = Log::build(id, raw.events);
        let n = log.len();
        let mut ends: HashMap<PeerKey, Vec<usize>> = HashMap::new();
        for (i, e) in log.events.iter().enumerate() {
            if let Some(k) = demoted(&e.op) {
                ends.entry(*k).or_default().push(i);
            }
        }
        Checked {
            trusted: log.closure(&raw.trust.heads),
            status: RefCell::new(vec![None; n]),
            facts: RefCell::new(vec![Rc::default(); n]),
            after: RefCell::new(vec![None; n]),
            first_admins: first_admins(id, raw.create),
            grants: RefCell::default(),
            ends,
            used: RefCell::default(),
            wide: RefCell::default(),
            relied: RefCell::default(),
            log,
            raw,
        }
    }

    pub fn fact(&self, i: usize) -> Rc<Fact> {
        self.facts.borrow()[i].clone()
    }

    pub fn learn(&self, i: usize, fact: Fact) {
        if let Some((key, _)) = &fact.gives {
            self.grants.borrow_mut().entry(*key).or_default().push(i);
        }
        for n in &fact.by {
            let mut used = self.used.borrow_mut();
            used.entry(n.node.id).or_default().push(i);
        }
        self.facts.borrow_mut()[i] = Rc::new(fact);
    }

    pub fn founding(&self) -> View {
        View {
            state: State::founding(self.raw.create),
            holds: Rc::new(self.first_admins.clone()),
            void: Rc::new(Void::none(&self.log)),
            settled: true,
        }
    }

    /// The view before event `i`, if it has at most one parent.
    pub fn before(&self, i: usize) -> Option<Rc<View>> {
        let mut after = self.after.borrow_mut();
        match self.log.parents[i][..] {
            [] => Some(Rc::new(self.founding())),
            // The only event to need it takes it, which saves a copy.
            [p] if self.log.children[p] == 1 => after[p].take(),
            [p] => after[p].clone(),
            _ => None,
        }
    }

    /// Keeps the view after event `i`, if an event that cites it needs it.
    pub fn put(&self, i: usize, before: Rc<View>) {
        if self.log.children[i] == 0 || !before.settled {
            return;
        }
        let ev = self.log.events[i];
        let mut v = Rc::unwrap_or_clone(before);
        v.state.apply_rights(self.raw.create, self.log.ids[i], ev);
        if let Some(k) = demoted(&ev.op)
            && v.holds.contains_key(k)
        {
            Rc::make_mut(&mut v.holds).remove(k);
        }
        if let Some((k, node)) = &self.fact(i).gives {
            let hold = Hold {
                node: node.clone(),
                at: Place::Here(Some(i)),
            };
            let holds = Rc::make_mut(&mut v.holds);
            holds.entry(*k).or_default().push(hold);
        }
        self.after.borrow_mut()[i] = Some(Rc::new(v));
    }

    /// What the events before `i` relied on of Space `s`, whose log is
    /// `theirs`, but for what those had to know that relied on it later.
    pub fn relied_before(&self, i: usize, s: &SpaceId, theirs: &Log) -> Rc<Relied> {
        let mut relied = self.relied.borrow_mut();
        let relied = relied.entry(*s).or_default();
        // Those to look at, each after what it builds on.
        let mut todo = self.log.none();
        let mut next = self.log.parents[i].clone();
        while let Some(j) = next.pop() {
            if !relied.contains_key(&j) && todo.set(j) && !self.fact(j).relies.contains(s) {
                next.extend(&self.log.parents[j]);
            }
        }
        for j in todo.iter() {
            let now = match self.fact(j).relies.contains(s) {
                true => Relied::cited(self.log.events[j].context.get(s), theirs),
                false => self.all_relied(j, relied, theirs),
            };
            relied.insert(j, now);
        }
        self.all_relied(i, relied, theirs)
    }

    /// What the events that `i` builds on relied on, together.
    fn all_relied(&self, i: usize, of: &HashMap<usize, Rc<Relied>>, theirs: &Log) -> Rc<Relied> {
        let mut all = self.log.parents[i].iter().map(|p| &of[p]);
        let Some(first) = all.next() else {
            return Rc::new(Relied::none(theirs));
        };
        // Most often it is the same.
        let mut out = first.clone();
        for r in all.filter(|r| !Rc::ptr_eq(r, first)) {
            let out = Rc::make_mut(&mut out);
            out.known.union(&r.known);
            out.missing = out.missing.or(r.missing);
        }
        out
    }

    /// Whether only an invitation vouches for the valid event `i`.
    fn free(&self, i: usize) -> bool {
        self.fact(i).by.is_empty()
    }
}

/// Judges the valid events of the closed `set`. `now`: with what is known of
/// other Spaces and devices today; if not, as the events cite it, for good.
pub(crate) struct Judge<'e, 'a> {
    eval: &'e Eval<'a>,
    id: SpaceId,
    c: &'e Checked<'a>,
    set: &'e Bits,
    now: bool,
    owner: Option<Hash>,
    /// Moves of the Space and ends of its list that stand.
    basis: Vec<usize>,
    private: Vec<usize>,
    counts: RefCell<Vec<Option<bool>>>,
    held: RefCell<HashMap<(usize, Hash), bool>>,
    vouched: RefCell<HashMap<Hash, Rc<Bits>>>,
    from_above: OnceCell<HashMap<Hash, Vec<usize>>>,
    after: RefCell<HashMap<AfterMove, bool>>,
    /// By move or end of the list: what its signer knew, then or later.
    knew: RefCell<HashMap<usize, Rc<Bits>>>,
    /// By Space above and who changed it: what they list or build on here.
    let_stand: RefCell<HashMap<(SpaceId, PeerKey), Rc<Bits>>>,
    /// By Space above and number of a list there: what it lists here.
    listed: RefCell<HashMap<(SpaceId, usize), Rc<Bits>>>,
    /// By person and device: what the removal of that lists.
    on_removal: RefCell<HashMap<(PeerKey, PeerKey), Rc<Bits>>>,
    /// By remover, the grants they acted by; `true`: also those above.
    acting: RefCell<HashMap<(usize, bool), Rc<ById>>>,
    /// By Space above, who acted, and how (`Judge::ends_rights`).
    ends_rights: RefCell<EndsOf>,
    /// By remover and `Node::ways`, and whether the grant is the owner's.
    ending: RefCell<HashMap<(usize, Hash, bool), bool>>,
}

impl<'e, 'a> Judge<'e, 'a> {
    pub fn new(
        eval: &'e Eval<'a>,
        id: SpaceId,
        c: &'e Checked<'a>,
        set: &'e Bits,
        now: bool,
    ) -> Result<Judge<'e, 'a>> {
        let private = set.iter().filter(|i| makes_private(c.log.events[*i]));
        let mut j = Judge {
            eval,
            id,
            c,
            set,
            now,
            owner: owning(id, c.raw.create),
            basis: Vec::new(),
            private: private.collect(),
            counts: RefCell::new(vec![None; c.log.len()]),
            held: RefCell::default(),
            vouched: RefCell::default(),
            from_above: OnceCell::new(),
            after: RefCell::default(),
            knew: RefCell::default(),
            let_stand: RefCell::default(),
            listed: RefCell::default(),
            on_removal: RefCell::default(),
            ends_rights: RefCell::default(),
            acting: RefCell::default(),
            ending: RefCell::default(),
        };
        // In the order of the log, each judged by those before it.
        for i in set.iter().filter(|i| c.fact(*i).basis.is_some()) {
            if j.counts(i)? {
                j.basis.push(i);
            }
        }
        Ok(j)
    }

    /// The policy, who holds what, and what is void.
    pub fn view(&self) -> Result<View> {
        let mut void = Void::none(&self.c.log);
        for i in self.set.iter() {
            if !self.counts(i)? {
                void.all.set(i);
                if makes_private(self.c.log.events[i]) && self.had_right(i)? {
                    void.shut.set(i);
                }
            }
        }
        let mut holds = self.holds()?;
        // A removal whose signer turned out not to be above someone would
        // lock them out if what they do next had to build on it.
        for (k, theirs) in &holds {
            for d in self.c.ends.get(k).into_iter().flatten().copied() {
                let ended = &self.c.fact(d).ended;
                if self.set.has(d) && theirs.iter().any(|h| ended.contains(&h.node.id)) {
                    void.all.set(d);
                }
            }
        }
        let (mut state, shut) = fold(self.c.raw.create, &self.c.log, self.set, &void);
        if !shut.is_empty() {
            let since = |h: &Hold| match h.at {
                Place::Here(Some(i)) => shut.iter().any(|m| self.c.log.anc[i].has(*m)),
                _ => false,
            };
            holds.values_mut().for_each(|hs| hs.retain(since));
            holds.retain(|_, hs| !hs.is_empty());
        }
        if !self.now {
            state.rights_only(); // many views of the past are kept
        }
        let left = holds.is_empty() && state.explicit && shut.is_empty() && self.owner.is_none();
        let holds = if left { self.last_admin()? } else { holds };
        let members = Rc::make_mut(&mut state.members);
        members.retain(|k, (role, _)| *role != Role::Admin || holds.contains_key(k));
        for k in holds.keys() {
            members
                .entry(*k)
                .or_insert_with(|| (Role::Admin, BTreeMap::new()))
                .0 = Role::Admin;
        }
        Ok(View {
            settled: void.all.is_empty() && !left,
            state,
            holds: Rc::new(holds),
            void: Rc::new(void),
        })
    }

    /// Whether the signer of the void event `i` really had the right once,
    /// and signed it themselves or by a device they still have.
    fn had_right(&self, i: usize) -> Result<bool> {
        for h in &self.c.fact(i).by {
            if self.granted(h)? {
                return Ok(!self.gone(i));
            }
        }
        Ok(false)
    }

    /// All grants on the list, with their holders.
    fn all(&self) -> Vec<(PeerKey, Hold)> {
        let first_admins = self.c.first_admins.iter();
        let first_admins = first_admins.flat_map(|(k, hs)| hs.iter().map(|h| (*k, h.clone())));
        let grants = self.set.iter().filter_map(|i| {
            let (k, node) = self.c.fact(i).gives.clone()?;
            let at = Place::Here(Some(i));
            Some((k, Hold { node, at }))
        });
        first_admins.chain(grants).collect()
    }

    fn holds(&self) -> Result<Holds> {
        let mut out = Holds::new();
        for (k, h) in self.all() {
            if self.granted(&h)? && !self.ended(&k, &h, true)? {
                out.entry(k).or_default().push(h);
            }
        }
        Ok(out)
    }

    /// The moves of the Space and ends of its list in effect, each with the
    /// parent after it.
    pub fn changes(&self) -> Vec<(Hash, Option<SpaceId>)> {
        let of = |r: &usize| Some((self.c.log.ids[*r], self.c.fact(*r).basis?));
        self.basis.iter().filter_map(of).collect()
    }

    /// The events whose lists of what stands count: those in effect, and
    /// removals that are void only as their target is still an admin.
    pub fn speaking(&self) -> Result<Vec<usize>> {
        let mut out = Vec::new();
        for i in self.set.iter() {
            if self.counts(i)? {
                out.push(i);
            }
        }
        Ok(out)
    }

    /// The grants that no one above ended, whether or not their holder left.
    pub fn standing(&self) -> Result<BTreeSet<Hash>> {
        let mut out = BTreeSet::new();
        for (k, h) in self.all() {
            if self.granted(&h)? && !self.ended(&k, &h, false)? {
                out.insert(h.node.id);
            }
        }
        Ok(out)
    }

    /// If the last admins left without knowing of each other: of the latest
    /// to leave, the one with the fewest grants above them stays. Where a
    /// key owns the Space there is always an admin, and none left.
    fn last_admin(&self) -> Result<Holds> {
        let mut left = Vec::new();
        for (k, h) in self.all() {
            if self.granted(&h)? && !self.ended(&k, &h, false)? {
                let ends = self.c.ends.get(&k).into_iter().flatten().copied();
                let own = ends.filter(|d| self.set.has(*d) && self.c.log.events[*d].signer == k);
                left.extend(own.map(|d| (d, h.node.depth, k, h.clone())));
            }
        }
        let last = self
            .c
            .log
            .maximal(&left.iter().map(|l| l.0).collect::<Vec<_>>());
        let last = left.into_iter().filter(|l| last.contains(&l.0));
        let stays = last.min_by_key(|(_, depth, k, h)| (*depth, *k, h.node.id));
        Ok(stays.map(|(_, _, k, h)| (k, vec![h])).into_iter().collect())
    }

    /// Whether the event that made grant `h` counts.
    fn granted(&self, h: &Hold) -> Result<bool> {
        match h.at {
            Place::Here(Some(i)) => self.counts(i),
            _ => Ok(true),
        }
    }

    /// Whether some event ended `key`'s grant `h`; `leaving`: also their own.
    fn ended(&self, key: &PeerKey, h: &Hold, leaving: bool) -> Result<bool> {
        let Some(ends) = self.c.ends.get(key) else {
            return Ok(false);
        };
        let from = match h.at {
            Place::Here(Some(i)) => i,
            _ => 0,
        };
        // Most often the next one did.
        let (before, next) = ends.split_at(ends.partition_point(|d| *d < from));
        for d in next.iter().chain(before).copied() {
            let known = matches!(h.at, Place::Here(Some(i)) if self.c.log.anc[i].has(d));
            if !self.set.has(d) || known {
                continue;
            }
            let ends = match self.c.log.events[d].signer == *key {
                true => leaving && self.counts(d)?,
                false => self.ends(d, &h.node)?,
            };
            if ends {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether the signer of event `d` held a grant above `node`.
    fn ends(&self, d: usize, node: &Node) -> Result<bool> {
        if self.c.free(d) {
            return Ok(true); // an invitation vouches for it
        }
        let key = (d, node.ways, self.owner == Some(node.id));
        if let Some(known) = self.ending.borrow().get(&key) {
            return Ok(*known);
        }
        let ok = self.above(node, self.owner, &mut |n| self.uses(d, false, n))?
            || self.above(node, self.owner, &mut |n| self.uses(d, true, n))?;
        self.ending.borrow_mut().insert(key, ok);
        Ok(ok)
    }

    /// Whether the grants `has` accepts are above `node`, or one is that of
    /// `owner`, whose personal Space it is.
    fn above(
        &self,
        node: &Node,
        owner: Option<Hash>,
        has: &mut dyn FnMut(&Hash) -> Result<bool>,
    ) -> Result<bool> {
        match owner.filter(|n| *n != node.id) {
            Some(n) if has(&n)? => Ok(true),
            _ => node.under(has),
        }
    }

    /// Whether the signer of event `d` held grant `n`; `wide`: also one they
    /// did not act by.
    fn uses(&self, d: usize, wide: bool, n: &Hash) -> Result<bool> {
        match self.acting(d, wide).get(n) {
            Some(h) => self.through(d, h),
            None => Ok(false),
        }
    }

    fn acting(&self, d: usize, wide: bool) -> Rc<ById> {
        if let Some(known) = self.acting.borrow().get(&(d, wide)) {
            return known.clone();
        }
        let mut out = HashMap::new();
        if wide {
            let above = self.eval.wide(self.id, self.c, d);
            out.extend(above.holds.iter().map(|h| (h.node.id, h.clone())));
        }
        let by = &self.c.fact(d).by;
        out.extend(by.iter().map(|h| (h.node.id, h.clone())));
        let out = Rc::new(out);
        self.acting.borrow_mut().insert((d, wide), out.clone());
        out
    }

    /// Whether event `i` has effect. This asks only about events that made
    /// grants above those it used, or that came before it.
    fn counts(&self, i: usize) -> Result<bool> {
        if let Some(known) = self.counts.borrow()[i] {
            return Ok(known);
        }
        let mut ok = self.c.free(i);
        for h in &self.c.fact(i).by {
            ok = ok || self.through(i, h)?;
        }
        if !ok && self.c.fact(i).basis.is_none() && self.below_a_void_list(i)? {
            for h in &self.eval.wide(self.id, self.c, i).holds {
                ok = ok || self.through(i, h)?;
            }
        }
        self.counts.borrow_mut()[i] = Some(ok);
        Ok(ok)
    }

    /// Whether a void event before `i` gave the Space its own list: then its
    /// signer may owe their rights to the parent instead.
    fn below_a_void_list(&self, i: usize) -> Result<bool> {
        for m in self.private.iter().filter(|m| self.c.log.anc[i].has(**m)) {
            if !self.counts(*m)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether event `i` has effect by its signer's grant `h`.
    fn through(&self, i: usize, h: &Hold) -> Result<bool> {
        let key = (i, h.node.id);
        if let Some(known) = self.held.borrow().get(&key) {
            return Ok(*known);
        }
        let ok =
            self.device_ok(i, h)? && self.basis_ok(i)? && self.way_ok(i, h)? && self.held(i, h)?;
        self.held.borrow_mut().insert(key, ok);
        Ok(ok)
    }

    /// Whether the signer still had grant `h` when they signed event `i`, as
    /// far as anyone above can tell.
    fn held(&self, i: usize, h: &Hold) -> Result<bool> {
        let ok = match h.at {
            Place::Always => true,
            Place::There(s) => match self.stands(s, &h.node) {
                Err(Error::Unavailable(_)) if self.c.trusted.has(i) => true,
                ok => ok? || self.listed_there(i, s, &h.node)?,
            },
            Place::Here(_) => {
                if !self.granted(h)? {
                    return Ok(false);
                }
                let signer = &self.c.log.events[i].signer;
                let ends = self.c.ends.get(signer).into_iter().flatten().copied();
                let mut ended = false;
                for d in ends.filter(|d| self.set.has(*d) && self.c.log.concurrent(*d, i)) {
                    let other = self.c.log.events[d].signer != *signer;
                    ended = ended || other && self.ends(d, &h.node)?;
                }
                !ended
            }
        };
        Ok(ok || self.vouched(i, &h.node)?)
    }

    /// Whether a grant in Space `s` still stands, apart from its holder's
    /// leaving.
    fn stands(&self, s: SpaceId, node: &Node) -> Result<bool> {
        if !self.now || node.is_root() {
            return Ok(true);
        }
        match self.eval.now(s) {
            Ok(e) => Ok(e.standing.contains(&node.id)),
            Err(e) if is_circle(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Whether someone above `node` in Space `s` listed event `i` there.
    fn listed_there(&self, i: usize, s: SpaceId, node: &Node) -> Result<bool> {
        let e = match self.eval.now(s) {
            Err(e) if is_circle(&e) => return Ok(false),
            e => e?,
        };
        let mut listed = self.listed.borrow_mut();
        let mut lists = Vec::new();
        for (n, l) in e.lists.iter().enumerate() {
            if l.space == self.id {
                let all = listed.entry((s, n));
                let all = all.or_insert_with(|| Rc::new(self.c.log.closure(&l.seen)));
                lists.extend(all.has(i).then_some(l));
            }
        }
        drop(listed);
        let owner = self.eval.owning(s)?;
        self.above(node, owner, &mut |n| {
            Ok(lists.iter().any(|l| l.by.contains(n)))
        })
    }

    /// Whether someone above `node` builds on event `i` or lists it here.
    fn vouched(&self, i: usize, node: &Node) -> Result<bool> {
        self.above(node, self.owner, &mut |n| Ok(self.vouches(n)?.has(i)))
    }

    /// The events that whoever holds grant `n` builds on or lists.
    fn vouches(&self, n: &Hash) -> Result<Rc<Bits>> {
        if let Some(known) = self.vouched.borrow().get(n) {
            return Ok(known.clone());
        }
        let mut used = self.c.used.borrow().get(n).cloned().unwrap_or_default();
        used.extend(self.used_above().get(n).into_iter().flatten());
        used.retain(|w| self.set.has(*w));
        used.sort();
        let mut out = self.c.log.none();
        // The latest first: what they build on needs no look of its own.
        for w in used.into_iter().rev() {
            if !out.has(w) || self.c.log.events[w].seen.contains_key(&self.id) {
                self.add_vouched(w, n, &mut out)?;
            }
        }
        let out = Rc::new(out);
        self.vouched.borrow_mut().insert(*n, out.clone());
        Ok(out)
    }

    /// By grant in a Space above: the events of those who hold it.
    fn used_above(&self) -> &HashMap<Hash, Vec<usize>> {
        self.from_above.get_or_init(|| {
            let mut out: HashMap<Hash, Vec<usize>> = HashMap::new();
            for w in self.set.iter() {
                for h in &self.eval.wide(self.id, self.c, w).holds {
                    out.entry(h.node.id).or_default().push(w);
                }
            }
            out
        })
    }

    /// Adds what event `w` builds on or lists, if it has effect by grant `n`.
    fn add_vouched(&self, w: usize, n: &Hash, out: &mut Bits) -> Result<()> {
        let fact = self.c.fact(w);
        let wide = self.eval.wide(self.id, self.c, w);
        for h in fact
            .by
            .iter()
            .chain(&wide.holds)
            .filter(|h| h.node.id == *n)
        {
            if self.through(w, h)? {
                out.union(&self.known(w));
                break;
            }
        }
        Ok(())
    }

    /// What event `w` builds on or lists of this Space.
    fn known(&self, w: usize) -> Bits {
        let seen = self.c.log.events[w].seen.get(&self.id);
        let mut out = self.c.log.closure(seen.into_iter().flatten());
        out.union(&self.c.log.anc[w]);
        out
    }

    fn gone(&self, i: usize) -> bool {
        let ev = self.c.log.events[i];
        self.now && self.eval.device_gone(&ev.signer, ev.device.as_ref())
    }

    /// Whether the removal of the device that signed event `i` lists it.
    fn listed_on_removal(&self, i: usize) -> bool {
        let ev = self.c.log.events[i];
        let Some(d) = ev.device else {
            return false;
        };
        let of = (ev.signer, d);
        let mut known = self.on_removal.borrow_mut();
        let listed = known
            .entry(of)
            .or_insert_with(|| Rc::new(self.eval.listed_on_removal(self.id, self.c, &of)));
        listed.has(i)
    }

    /// Whether event `i` by a removed device is known to be older than that:
    /// the removal lists it, the person built on it without that device, or
    /// someone above vouches for it.
    fn device_ok(&self, i: usize, h: &Hold) -> Result<bool> {
        if !self.gone(i) || self.listed_on_removal(i) {
            return Ok(true);
        }
        let signer = self.c.log.events[i].signer;
        let mut own = self.set.iter().filter(|w| {
            self.c.log.events[*w].signer == signer && self.c.log.anc[*w].has(i) && !self.gone(*w)
        });
        Ok(own.next().is_some() || self.vouched(i, &h.node)?)
    }

    /// Whether the signer of event `i` has rights after each concurrent move
    /// of the Space or end of its list that did not know the event. Whoever
    /// did that is not in their own way.
    fn basis_ok(&self, i: usize) -> Result<bool> {
        let ev = self.c.log.events[i];
        let fact = self.c.fact(i);
        if self.eval.owns(self.id, &ev.signer)? {
            return Ok(true);
        }
        let listed = fact.by.iter().any(|h| matches!(h.at, Place::Here(_)));
        for r in self.basis.iter().copied() {
            let by = self.c.log.events[r];
            // A new parent does not touch the Space's own list.
            let apart = listed && matches!(by.op, RuleOp::SetParent(_));
            if apart || by.signer == ev.signer || !self.c.log.concurrent(r, i) {
                continue;
            }
            if self.knew(r).has(i) {
                continue;
            }
            let all = matches!(ev.op, RuleOp::AdminRecover { .. });
            let kind = [all, fact.basis.is_some(), fact.gives.is_some()];
            let key = (r, ev.signer, kind);
            let known = self.after.borrow().get(&key).copied();
            let ok = match known {
                Some(ok) => ok,
                None => {
                    let ok = self.has_rights_after(r, &fact, &ev.signer, all);
                    let ok = match ok {
                        Err(Error::Unavailable(_)) if self.c.trusted.has(i) => true,
                        ok => ok?,
                    };
                    self.after.borrow_mut().insert(key, ok);
                    ok
                }
            };
            if !ok {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// What the signer of event `r` knew when they signed it, or an event
    /// after it.
    fn knew(&self, r: usize) -> Rc<Bits> {
        if let Some(known) = self.knew.borrow().get(&r) {
            return known.clone();
        }
        let log = &self.c.log;
        let mut out = self.known(r);
        let own = |w: &usize| log.events[*w].signer == log.events[r].signer && log.anc[*w].has(r);
        for w in self.set.iter().filter(own) {
            out.union(&self.known(w));
        }
        let out = Rc::new(out);
        self.knew.borrow_mut().insert(r, out.clone());
        out
    }

    fn has_rights_after(&self, r: usize, x: &Fact, key: &PeerKey, all: bool) -> Result<bool> {
        let Some(parent) = self.c.fact(r).basis else {
            return Ok(true);
        };
        let cited = When::Cited(&self.c.log.events[r].context);
        let denied_is_no = |r: Result<bool>| match r {
            Err(Error::Denied(_)) => Ok(false), // it does not cite that Space
            r => r,
        };
        if x.basis.is_some() {
            return Ok(true); // only the owner does that
        }
        let then = self.eval.above(self.id, parent, key, cited, all);
        let then = then.and_then(|(holds, _)| self.any_stands(&holds));
        if denied_is_no(then)? {
            return Ok(true);
        }
        // Or by the present policy: the move may not have known of it. But
        // whoever is made an admin has to be one by what is cited too, or
        // they are shown as one and all they do is refused.
        match self.now && x.gives.is_none() {
            true => self.eval.admin_above(self.id, parent, key, When::Now, all),
            false => Ok(false),
        }
    }

    /// Whether the signer of event `i` has rights after each change of the
    /// way up to the Space of their grant `h` that the event does not cite:
    /// a move of a Space on it, or the end of the list `h` is on. Whoever did
    /// that lets stand what they list, or build on here.
    fn way_ok(&self, i: usize, h: &Hold) -> Result<bool> {
        let Place::There(s) = h.at else {
            return Ok(true);
        };
        if !self.now {
            return Ok(true);
        }
        let ev = self.c.log.events[i];
        let fact = self.c.fact(i);
        let of_root = h.node.is_root();
        // Whether they acted by a right that a private Space may cut off.
        let all = matches!(ev.op, RuleOp::AdminRecover { .. })
            || !fact.by.iter().any(|b| b.node.id == h.node.id);
        for m in self.eval.way(self.id, fact.parent, &ev.context, s)? {
            let e = match self.eval.now(m) {
                Err(e) if is_circle(&e) => match of_root {
                    true => continue,
                    false => return Ok(false),
                },
                Err(Error::Unavailable(_)) if self.c.trusted.has(i) => continue,
                e => e?,
            };
            let ends = self.ends_rights(m, &e, m == s, &ev.signer, all)?;
            if ends.is_empty() {
                continue;
            }
            let c = self.eval.checked(m)?;
            let known = c.log.closure(ev.context.get(&m).into_iter().flatten());
            for (r, ends) in ends.iter() {
                let by = &c.log.events[*r].signer;
                if !known.has(*r) && !self.let_stand(&e, by).has(i) {
                    ends.clone()?;
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// The changes of Space `m`, which is `e` now, after which `key` has no
    /// rights there, or an error where that is not known: ends of its list,
    /// or with `there` false moves. Asked once, not for each event.
    fn ends_rights(
        &self,
        m: SpaceId,
        e: &EvaluatedSpace,
        there: bool,
        key: &PeerKey,
        all: bool,
    ) -> Result<Rc<Ends>> {
        let of = (m, *key, [there, all]);
        if let Some(known) = self.ends_rights.borrow().get(&of) {
            return Ok(known.clone());
        }
        let mut out = Ends::new();
        if !e.basis.is_empty() {
            let c = self.eval.checked(m)?;
            for (r, parent) in &e.basis {
                let Some(i) = c.log.index.get(r).copied() else {
                    continue;
                };
                let by = c.log.events[i];
                let drops = matches!(by.op, RuleOp::SetAccessMode { .. });
                if drops != there || by.signer == *key {
                    continue;
                }
                match self.keeps_rights(m, e, by, *parent, key, all) {
                    Ok(true) => {}
                    Ok(false) => out.push((i, Ok(()))),
                    Err(e) => out.push((i, Err(e))),
                }
            }
        }
        let out = Rc::new(out);
        self.ends_rights.borrow_mut().insert(of, out.clone());
        Ok(out)
    }

    /// What `who`, who changed the Space of `e`, knows here.
    fn let_stand(&self, e: &EvaluatedSpace, who: &PeerKey) -> Rc<Bits> {
        if let Some(known) = self.let_stand.borrow().get(&(e.id, *who)) {
            return known.clone();
        }
        let log = &self.c.log;
        let lists = e.lists.iter();
        let lists = lists.filter(|l| l.signer == *who && l.space == self.id);
        let mut out = log.closure(lists.flat_map(|l| &l.seen));
        for w in self.set.iter().filter(|w| log.events[*w].signer == *who) {
            out.union(&log.anc[w]);
        }
        let out = Rc::new(out);
        self.let_stand
            .borrow_mut()
            .insert((e.id, *who), out.clone());
        out
    }

    /// Whether `key` has rights in Space `m`, which is `e` now, after its
    /// change `r` put it under `parent`: as `r` cites them, or by now.
    #[allow(clippy::too_many_arguments)]
    fn keeps_rights(
        &self,
        m: SpaceId,
        e: &EvaluatedSpace,
        r: &AccessEvent,
        parent: Option<SpaceId>,
        key: &PeerKey,
        all: bool,
    ) -> Result<bool> {
        if self.eval.owns(m, key)? {
            return Ok(true);
        }
        let no = |r: Result<bool>| match r {
            Err(Error::Denied(_)) => Ok(false), // it does not cite that Space
            r => r,
        };
        let cited = When::Cited(&r.context);
        let then = self.eval.above(m, parent, key, cited, all);
        let then = then.and_then(|(holds, _)| self.any_stands(&holds));
        Ok(no(then)? || no(self.eval.admin_of(m, e, key, all))?)
    }

    /// Whether one of `holds`, in Spaces above, still stands.
    fn any_stands(&self, holds: &[Hold]) -> Result<bool> {
        for h in holds {
            let ok = match h.at {
                Place::There(s) => self.stands(s, &h.node)?,
                _ => true,
            };
            if ok {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The grants that the signer of event `i`, which counts, acted by.
    pub fn acted_by(&self, i: usize) -> Result<Vec<Hash>> {
        let mut out = Vec::new();
        let wide = self.eval.wide(self.id, self.c, i);
        for h in self.c.fact(i).by.iter().chain(&wide.holds) {
            if self.through(i, h)? {
                out.push(h.node.id);
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }
}
