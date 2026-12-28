//! Who may do what: checking every access event against the state before it,
//! inheritance, access levels and snapshot authority.
//!
//! An event is **valid** if its signer was an admin at the event's parents,
//! with any other Space consulted as of the heads the event cites. That
//! never changes, so removing an admin undoes nothing they did before. Which
//! valid events have no effect is for `grants` to say.
//!
//! Signatures do not tell which of two conflicting changes came first, so
//! rights never depend on it:
//! - an admin ends only the rights of those they added, directly or through
//!   others. A group's owner added its first admins, and whoever
//!   recovers a Space or makes it private is on its list by the rights they
//!   have above it;
//! - every Space belongs to a person, by itself or through a group, for good
//!   (`Eval::owner`). A group and a personal Space always have their owner as
//!   an admin;
//! - only the owner moves a Space or drops its own list, and only within what
//!   belongs to them.
//!
//! Who leaves can still sign what they could have
//! before: that takes a removal by someone above them to stop.
//!
//! A Space whose parents lead in a circle, or never end, falls to its owner.

use crate::devices::Devices;
use crate::error::{Error, Result, denied, invalid};
use crate::format::{AccessEvent, CreateEvent};
use crate::grants::{
    Checked, Fact, Hold, Judge, MAX_GRANTS, MAX_HOLDS, Node, Place, Status, View, Wide, demoted,
    owning, promoted, root,
};
use crate::log::Bits;
use crate::rings::rings;
use crate::state::{Members, State};
use crate::types::{
    Access, AccessView, Actor, AuditEntry, GuestGrant, Heads, IdentityId, Level, MemberEntry,
    NameBinding, Role, RuleOp, SigningMode, SnapshotRecord, SpaceId, SpaceInfo, Subject,
    SyncPolicy,
};
use kide::auth::PeerKey;
use kide::hash::Hash;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

const CIRCLE: &str = "Spaces inherit from one another in a circle";

/// The longest chain of parents, owning groups and `MembersOf` followed.
pub const MAX_RESOLUTION_DEPTH: usize = 16;

/// The most events of one access log.
pub const MAX_EVENTS: usize = 4096;

/// The most void events kept of one log, and their bytes, besides those that
/// something in force needs: a removed admin and the keys they add may not
/// fill it.
pub const MAX_VOID: usize = 512;
pub const MAX_VOID_BYTES: usize = 16 << 20;

/// How often a Space of a ring is evaluated at most (`Eval::settle`). Any is
/// right as soon as those it depends on are, unless they contradict one
/// another in a circle. This does not depend on the length of a log, or who
/// fills one could keep a removal from being seen.
const ROUNDS: usize = 64;

/// What an invitation vouches for (`KideSpaces::trust_access`).
#[derive(Clone, Debug, Default)]
pub(crate) struct Trust {
    pub heads: BTreeSet<Hash>,
    /// Who may write, where the parent that says so is not here.
    pub writers: BTreeSet<PeerKey>,
}

/// What is stored of a Space, for evaluation.
pub(crate) struct Raw<'a> {
    pub create: &'a CreateEvent,
    pub events: &'a BTreeMap<Hash, AccessEvent>,
    pub trust: &'a Trust,
}

pub(crate) trait World {
    fn raw(&self, id: &SpaceId) -> Option<Raw<'_>>;
    fn devices(&self) -> &Devices;
}

/// The current policy of a Space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedSpace {
    pub id: SpaceId,
    pub owner: IdentityId,
    pub is_group: bool,
    pub parent: Option<SpaceId>,
    pub explicit_access: bool,
    pub members: Members,
    pub guests: BTreeMap<Subject, (Level, BTreeSet<String>)>,
    pub everyone_level: Level,
    pub everyone_caps: BTreeSet<String>,
    pub public_read: bool,
    pub signing_mode: SigningMode,
    pub sync_policy: SyncPolicy,
    pub name: Option<NameBinding>,
    pub app_meta: BTreeMap<String, String>,
    /// Held snapshots an admin approved.
    pub approved: BTreeSet<Hash>,
    /// Where the owner says it goes on (`RuleOp::MovedTo`).
    pub moved_to: BTreeSet<SpaceId>,
    pub audit: Vec<AuditEntry>,
    pub valid_events: BTreeSet<Hash>,
    /// Valid events without effect: their signer had been removed.
    pub void_events: BTreeSet<Hash>,
    pub rejected_events: BTreeMap<Hash, String>,
    pub heads: BTreeSet<Hash>,
    /// What removals in this log let stand, by Space.
    pub seen: Vec<(SpaceId, Hash)>,
    /// The same, with who says so.
    pub(crate) lists: Vec<Listing>,
    /// The grants that no one above ended (`grants::Judge::standing`).
    pub(crate) standing: BTreeSet<Hash>,
    /// Its moves and ends of its list in effect (`grants::Judge::changes`).
    pub(crate) basis: Vec<(Hash, Option<SpaceId>)>,
}

/// What an event in effect lists of another Space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Listing {
    pub space: SpaceId,
    pub seen: Vec<Hash>,
    pub signer: PeerKey,
    /// The grants its signer acted by.
    pub by: Vec<Hash>,
}

impl EvaluatedSpace {
    pub fn to_info(&self) -> SpaceInfo {
        SpaceInfo {
            id: self.id,
            owner: self.owner,
            parent: self.parent,
            name: self.name.clone(),
            signing_mode: self.signing_mode,
            explicit_access: self.explicit_access,
            public_read: self.public_read,
            everyone_level: self.everyone_level,
            app_meta: self.app_meta.clone(),
            moved_to: self.moved_to.clone(),
        }
    }

    pub fn to_access_view(&self) -> AccessView {
        let member =
            |(key, (role, meta)): (&PeerKey, &(Role, BTreeMap<String, String>))| MemberEntry {
                key: *key,
                role: *role,
                meta: meta.clone(),
            };
        let guest = |(subject, (level, caps)): (&Subject, &(Level, BTreeSet<String>))| GuestGrant {
            subject: *subject,
            level: *level,
            app_caps: caps.clone(),
        };
        AccessView {
            space: self.id,
            explicit_access: self.explicit_access,
            members: self.members.iter().map(member).collect(),
            guests: self.guests.iter().map(guest).collect(),
            everyone_level: self.everyone_level,
            everyone_caps: self.everyone_caps.clone(),
            public_read: self.public_read,
            audit: self.audit.clone(),
            heads: self.heads.clone(),
        }
    }
}

/// The parts of a policy that decide who has access.
struct Policy<'a> {
    own_list: bool,
    members: &'a Members,
    guests: &'a BTreeMap<Subject, (Level, BTreeSet<String>)>,
    parent: Option<SpaceId>,
}

impl<'a> From<&'a State> for Policy<'a> {
    fn from(s: &'a State) -> Self {
        Policy {
            own_list: s.explicit,
            members: &s.members,
            guests: &s.guests,
            parent: s.parent,
        }
    }
}

impl<'a> From<&'a EvaluatedSpace> for Policy<'a> {
    fn from(s: &'a EvaluatedSpace) -> Self {
        Policy {
            own_list: s.explicit_access,
            members: &s.members,
            guests: &s.guests,
            parent: s.parent,
        }
    }
}

/// As of when other Spaces are consulted.
#[derive(Clone, Copy)]
pub(crate) enum When<'a> {
    Cited(&'a Heads),
    Now,
}

/// Another Space's policy, past or current.
enum Other {
    Past(Rc<View>),
    Now(Arc<EvaluatedSpace>),
}

impl Other {
    fn policy(&self) -> Policy<'_> {
        match self {
            Other::Past(p) => (&p.state).into(),
            Other::Now(s) => (&**s).into(),
        }
    }
}

/// Current policies.
type Policies = HashMap<SpaceId, Arc<EvaluatedSpace>>;
pub(crate) type Cache = Mutex<Policies>;

/// What a Space of a ring came to so far; `None`: not evaluated yet.
type Came = Option<Result<Arc<EvaluatedSpace>>>;

/// The Space whose current policy is being evaluated.
struct Work {
    id: SpaceId,
    /// The Spaces of its ring that it asked for.
    asked: RefCell<BTreeSet<SpaceId>>,
}

type Pasts = HashMap<(SpaceId, Vec<Hash>), Result<Rc<View>>>;

/// One evaluation over a fixed `World`. Current policies go to `cache`.
pub(crate) struct Eval<'a> {
    world: &'a dyn World,
    cache: &'a Cache,
    logs: RefCell<HashMap<SpaceId, Rc<Checked<'a>>>>,
    past: RefCell<Pasts>,
    work: RefCell<Option<Work>>,
    /// The Spaces that depend on that one as it does on them, and it.
    ring: RefCell<HashMap<SpaceId, Came>>,
    /// Spaces that cannot be evaluated.
    failed: RefCell<HashMap<SpaceId, Error>>,
}

pub(crate) fn is_circle(e: &Error) -> bool {
    matches!(e, Error::Invalid(m) if m == CIRCLE)
}

fn unavailable<T>(what: impl Into<String>) -> Result<T> {
    Err(Error::Unavailable(what.into()))
}

fn always(space: SpaceId, key: &PeerKey) -> Hold {
    Hold {
        node: root(space, key),
        at: Place::Always,
    }
}

/// The Spaces whose members are guests of `e`, with their level.
fn guest_sets(e: &EvaluatedSpace) -> impl Iterator<Item = (SpaceId, Level)> + '_ {
    e.guests.iter().filter_map(|(s, (level, _))| match s {
        Subject::MembersOf(s) => Some((*s, *level)),
        Subject::Identity(IdentityId::Group(g)) => Some((SpaceId(*g), *level)),
        Subject::Identity(IdentityId::Key(_)) => None,
    })
}

fn same(a: &Came, b: &Came) -> bool {
    match (a, b) {
        (Some(Ok(a)), Some(Ok(b))) => Arc::ptr_eq(a, b) || a == b,
        _ => a == b,
    }
}

/// The group that owns a Space.
fn group_of(create: &CreateEvent) -> Option<SpaceId> {
    match create.owner {
        IdentityId::Group(g) => Some(SpaceId(g)),
        IdentityId::Key(_) => None,
    }
}

/// The Spaces whose present policy that of `raw` may depend on: all it was
/// ever under. What it only cites, or has as guests, does not matter.
fn over(raw: &Raw) -> BTreeSet<SpaceId> {
    let moves = raw.events.values().filter_map(|ev| match ev.op {
        RuleOp::SetParent(p) => p,
        _ => None,
    });
    let first = raw.create.parent.into_iter().chain(group_of(raw.create));
    first.chain(moves).collect()
}

/// The key that owns a group or a personal Space, always an admin of it.
pub(crate) fn key_owner(create: &CreateEvent) -> Option<PeerKey> {
    match create.owner {
        IdentityId::Key(k) => Some(k),
        IdentityId::Group(_) => None,
    }
}

impl<'a> Eval<'a> {
    pub fn new(world: &'a dyn World, cache: &'a Cache) -> Eval<'a> {
        Eval {
            world,
            cache,
            logs: RefCell::default(),
            past: RefCell::default(),
            work: RefCell::default(),
            ring: RefCell::default(),
            failed: RefCell::default(),
        }
    }

    fn raw(&self, id: &SpaceId) -> Result<Raw<'a>> {
        match self.world.raw(id) {
            Some(r) => Ok(r),
            None => unavailable(format!("Space {} is not here", id.to_hex())),
        }
    }

    pub(crate) fn checked(&self, id: SpaceId) -> Result<Rc<Checked<'a>>> {
        if let Some(c) = self.logs.borrow().get(&id) {
            return Ok(c.clone());
        }
        let c = Rc::new(Checked::new(id, self.raw(&id)?));
        self.logs.borrow_mut().insert(id, c.clone());
        Ok(c)
    }

    /// Gives every event of `set`, which is causally closed, its verdict.
    /// What an event cites of other Spaces gets its own first, so that no
    /// verdict leads on to another, however many logs cite one another.
    fn check(&self, id: SpaceId, set: &Bits) -> Result<()> {
        let c = self.checked(id)?;
        let open = |c: &Checked, i: usize| c.status.borrow()[i].is_none();
        let mut todo: Vec<(SpaceId, usize)> = set
            .iter()
            .filter(|i| open(&c, *i))
            .map(|i| (id, i))
            .collect();
        todo.reverse();
        while let Some((s, i)) = todo.last().copied() {
            let c = self.checked(s)?;
            if !open(&c, i) {
                todo.pop();
                continue;
            }
            let waiting = todo.len();
            let parents = c.log.parents[i].iter().filter(|p| open(&c, **p));
            todo.extend(parents.map(|p| (s, *p)));
            for (o, heads) in &c.log.events[i].context {
                if self.world.raw(o).is_none() {
                    continue;
                }
                let c = self.checked(*o)?;
                let cited = heads.iter().filter_map(|h| c.log.index.get(h));
                todo.extend(cited.filter(|k| open(&c, **k)).map(|k| (*o, *k)));
            }
            if todo.len() == waiting {
                let v = self.verdict(s, &c, i);
                let valid = matches!(v, Status::Valid);
                c.status.borrow_mut()[i] = Some(v);
                if valid {
                    // Not left for later, for the same reason.
                    self.wide(s, &c, i);
                    if c.fact(i).basis.is_some() {
                        for (o, heads) in &c.log.events[i].context {
                            let _ = self.at(*o, heads);
                        }
                    }
                }
                todo.pop();
            }
        }
        Ok(())
    }

    /// The verdict on event `i`, whose ancestors have theirs.
    fn verdict(&self, id: SpaceId, c: &Checked<'a>, i: usize) -> Status {
        for p in &c.log.parents[i] {
            match &c.status.borrow()[*p] {
                Some(Status::Valid) => {}
                Some(s) => return s.clone(),
                None => return Status::Pending("a parent has no verdict".into()),
            }
        }
        let ev = c.log.events[i];
        let before = match c.before(i) {
            Some(v) => Ok(v),
            None => self.view(id, c, &c.log.anc[i]).map(Rc::new),
        };
        if let (Ok(v), [p]) = (&before, &c.log.parents[i][..])
            && c.log.children[*p] > 1
        {
            c.after.borrow_mut()[*p].get_or_insert_with(|| v.clone());
        }
        let before = match before {
            Ok(v) => v,
            Err(_) if c.trusted.has(i) => Rc::new(c.founding()),
            Err(e) => return Status::Pending(e.to_string()),
        };
        let fact = match self.authorize(id, c, i, &before) {
            Ok(f) => f,
            Err(Error::Unavailable(_)) if c.trusted.has(i) => Fact {
                gives: promoted(ev).map(|k| (k, Rc::new(Node::below(c.log.ids[i], &[])))),
                parent: before.state.parent,
                ..Fact::default()
            },
            Err(Error::Unavailable(m)) => return Status::Pending(m),
            Err(e) => return Status::Rejected(e.to_string()),
        };
        c.learn(i, fact);
        c.put(i, before);
        Status::Valid
    }

    /// What the valid events `set`, which is causally closed, add up to for
    /// good: other Spaces as cited, whatever became of them since.
    fn view(&self, id: SpaceId, c: &Checked<'a>, set: &Bits) -> Result<View> {
        Judge::new(self, id, c, set, false)?.view()
    }

    /// Checks that event `i` knows what the events it follows relied on of
    /// the Spaces `relies`: someone removed there cannot build on what came
    /// after.
    fn not_behind(&self, c: &Checked, i: usize, relies: &[SpaceId]) -> Result<()> {
        if c.log.parents[i].is_empty() {
            return Ok(());
        }
        for s in relies {
            let Some(new) = c.log.events[i].context.get(s) else {
                continue;
            };
            let log = &self.checked(*s)?.log;
            let before = c.relied_before(i, s, log);
            if let Some(h) = &before.missing {
                return unavailable(format!("access event {} is not here", h.to_hex()));
            }
            if !before.known.minus(&log.closure(new)).is_empty() {
                return denied("goes back behind what an earlier event cites");
            }
        }
        Ok(())
    }

    /// Whether `event` of Space `id` was allowed when it was made:
    /// `Unavailable` if that cannot be known yet.
    pub fn allowed(&self, id: SpaceId, event: &Hash) -> Result<()> {
        let c = self.checked(id)?;
        let Some(i) = c.log.index.get(event) else {
            return match c.log.foreign.contains(event) {
                true => invalid("an event of another Space"),
                false => unavailable("the event lacks an ancestor"),
            };
        };
        self.check(id, &c.log.closure([event]))?;
        match &c.status.borrow()[*i] {
            Some(Status::Valid) => Ok(()),
            Some(Status::Rejected(m)) => denied(m.clone()),
            Some(Status::Pending(m)) => unavailable(m.clone()),
            None => unavailable("the event has no verdict"),
        }
    }

    /// Checks that what `event` of Space `id` cites is here, in the Spaces
    /// that are. Without that, what it says could change once the rest comes,
    /// after others built on it, so it has to wait. A peer that lacks a whole
    /// Space cannot tell, and may accept what others refuse for good.
    pub fn cites_known(&self, id: SpaceId, event: &Hash) -> Result<()> {
        let raw = self.raw(&id)?;
        for (s, heads) in raw.events.get(event).into_iter().flat_map(|e| &e.context) {
            if self.world.raw(s).is_none() {
                continue;
            }
            for x in heads {
                if let Err(Error::Unavailable(m)) = self.allowed(*s, x) {
                    return unavailable(format!("cites {}: {m}", x.to_hex()));
                }
            }
        }
        Ok(())
    }

    /// Whether the signer of `ev` could create a Space for its owner there.
    /// `Unavailable` if the owning group or the parent is not here.
    pub fn check_creator(&self, ev: &CreateEvent) -> Result<()> {
        let place = self.check_place(ev);
        match &place {
            Ok(()) | Err(Error::Unavailable(_)) => self.check_signer(ev).and(place),
            Err(_) => place,
        }
    }

    /// Whether `ev` puts the Space where it may be: under one of the same
    /// person, and only the owner puts it outside the group it is for.
    fn check_place(&self, ev: &CreateEvent) -> Result<()> {
        let Some(p) = ev.parent else {
            return Ok(());
        };
        let owner = match ev.owner {
            IdentityId::Key(k) => k,
            IdentityId::Group(g) => self.owner(SpaceId(g))?,
        };
        if self.owner(p)? != owner {
            return denied("the parent belongs to someone else");
        }
        let of = group_of(ev);
        let inside = Some(p) == of || group_of(self.raw(&p)?.create) == of;
        match ev.signer == owner || inside {
            true => Ok(()),
            false => denied("only the owner puts a Space outside its group"),
        }
    }

    /// Whether the signer of `ev` is its owner, or was an admin of that group.
    pub fn check_signer(&self, ev: &CreateEvent) -> Result<()> {
        let ok = match ev.owner {
            IdentityId::Key(k) => ev.signer == k,
            IdentityId::Group(g) => {
                let when = When::Cited(&ev.context);
                let group = self.other(SpaceId(g), when)?;
                self.role(SpaceId(g), &group.policy(), &ev.signer, when)? == Some(Role::Admin)
            }
        };
        match ok {
            true => Ok(()),
            false => denied("the owner did not create this Space"),
        }
    }

    /// Whether event `i` was allowed on top of `before`, by which grants of
    /// its signer, and what it gives.
    fn authorize(&self, id: SpaceId, c: &Checked, i: usize, before: &View) -> Result<Fact> {
        let ev = c.log.events[i];
        let state = &before.state;
        if let Some(d) = &ev.device {
            match self.world.devices().listed(&ev.signer, d) {
                None => return unavailable("the signing device is on no list here"),
                Some(scope) if scope.level() < Level::Admin => {
                    return denied("this device may not change access");
                }
                Some(_) => {}
            }
        }
        let when = When::Cited(&ev.context);
        let listed = before.holds.get(&ev.signer).map_or(&[][..], |h| h);
        let recovers = matches!(ev.op, RuleOp::AdminRecover { .. });
        let moves = matches!(
            ev.op,
            RuleOp::SetParent(_) | RuleOp::MovedTo(_) | RuleOp::SetAccessMode { explicit: false }
        );
        let (by, relies) = if moves {
            let Some(right) = self.owners_right(id, &ev.signer)? else {
                return denied("only its owner moves or opens a Space");
            };
            (vec![right], ev.context.keys().copied().collect())
        } else if self.owns(id, &ev.signer)? {
            (vec![always(id, &ev.signer)], Vec::new())
        } else if state.explicit && !recovers {
            (listed.to_vec(), Vec::new())
        } else {
            self.above(id, state.parent, &ev.signer, when, recovers)?
        };
        if by.is_empty() {
            return denied(match recovers {
                true => "admin_recover needs an admin of an ancestor Space",
                false => "the signer was not an admin",
            });
        }
        let mut fact = Fact {
            parent: state.parent,
            ..Fact::default()
        };
        match &ev.op {
            RuleOp::SetParent(Some(p)) if *p == id => {
                return denied("a Space cannot be its own parent");
            }
            RuleOp::MovedTo(to) if *to == id => {
                return denied("a Space cannot move to itself");
            }
            RuleOp::SetParent(Some(p)) => self.same_tree(id, *p)?,
            RuleOp::SetEveryone { level, .. }
                if *level > Level::View && state.signing == SigningMode::Signed =>
            {
                return denied("Everyone can only view a signed Space");
            }
            _ => {}
        }
        fact.basis = match ev.op {
            RuleOp::SetParent(p) => (p != state.parent).then_some(p),
            // A group keeps its list.
            RuleOp::SetAccessMode { explicit: false } => {
                (state.explicit && !c.raw.create.is_group).then_some(state.parent)
            }
            _ => None,
        };
        self.not_behind(c, i, &relies)?;
        fact.by = by;
        fact.relies = relies;
        if let Some(key) = demoted(&ev.op) {
            fact.ended = self.may_end(id, c, i, before, &fact, key)?;
        }
        if let Some(key) = promoted(ev) {
            let node = Node::below(c.log.ids[i], &fact.by);
            let theirs = before.holds.get(&key).map_or(&[][..], |h| h);
            // One that falls whenever one they hold does adds nothing.
            let same = |h: &Hold| h.node.is_root() || h.node.ways == node.ways;
            let own = |b: &Hold| theirs.iter().any(|h| h.node.id == b.node.id);
            let full =
                theirs.len() >= MAX_HOLDS && theirs.iter().any(|h| h.node.depth <= node.depth);
            if theirs.iter().any(same) || fact.by.iter().all(own) || full {
                return Ok(fact);
            }
            if node.depth > MAX_GRANTS {
                return denied("too many admins added one by another");
            }
            fact.gives = Some((key, Rc::new(node)));
        }
        Ok(fact)
    }

    /// Checks that event `i`, by the grants in `fact`, may end the rights of
    /// `key`, if they are an admin, and returns the grants it ends.
    fn may_end(
        &self,
        id: SpaceId,
        c: &Checked,
        i: usize,
        before: &View,
        fact: &Fact,
        key: &PeerKey,
    ) -> Result<Vec<Hash>> {
        if self.owns(id, key)? {
            return denied("the owner of a Space is always its admin");
        }
        let Some(theirs) = before.holds.get(key) else {
            return Ok(Vec::new());
        };
        let owned = key_owner(c.raw.create).is_some();
        if before.state.explicit && before.holds.len() == 1 && !owned {
            return denied("cannot remove or demote the last admin");
        }
        let ev = c.log.events[i];
        if *key == ev.signer {
            return Ok(Vec::new());
        }
        let ended = theirs.iter().map(|h| h.node.id).collect();
        if self.owns(id, &ev.signer)? {
            return Ok(ended);
        }
        let ends = |by: &[Hold]| {
            let mut has = |n: &Hash| Ok(by.iter().any(|b| b.node.id == *n));
            theirs
                .iter()
                .all(|h| matches!(h.node.under(&mut has), Ok(true)))
        };
        if ends(&fact.by) {
            return Ok(ended);
        }
        let wide = self.wide_from(id, c, i, before.state.parent);
        let mut by = wide.holds.clone();
        by.extend(fact.by.iter().cloned());
        match ends(&by) {
            true => Ok(ended),
            false if wide.missing => unavailable("the signer's rights above are not known here"),
            false => {
                denied("only an admin who added them, directly or through others, can do this")
            }
        }
    }

    /// The grants that `key` holds in the Spaces above `id`, from `parent`
    /// on, and the Spaces asked. Without `all` only in those `id` inherits
    /// from.
    pub(crate) fn above(
        &self,
        id: SpaceId,
        parent: Option<SpaceId>,
        key: &PeerKey,
        when: When,
        all: bool,
    ) -> Result<(Vec<Hold>, Vec<SpaceId>)> {
        let (mut out, mut asked) = (Vec::new(), Vec::new());
        self.gather(id, parent, key, when, all, &mut out, &mut |s| {
            asked.push(s);
            Ok(())
        })?;
        Ok((out, asked))
    }

    /// As `above`, into `out`, which keeps what came before an error. `ask`
    /// may refuse a Space.
    #[allow(clippy::too_many_arguments)]
    fn gather(
        &self,
        id: SpaceId,
        parent: Option<SpaceId>,
        key: &PeerKey,
        when: When,
        all: bool,
        out: &mut Vec<Hold>,
        ask: &mut dyn FnMut(SpaceId) -> Result<()>,
    ) -> Result<()> {
        self.climb(id, parent, when, &mut |s, at| {
            ask(s)?;
            let Other::Past(v) = at else {
                return Ok(Some(()));
            };
            let at = Place::There(s);
            let owns = self.owns(s, key)?;
            if owns {
                let node = root(s, key);
                out.push(Hold { node, at });
            }
            if v.state.explicit {
                let holds = v.holds.get(key).into_iter().flatten();
                let node = |h: &Hold| h.node.clone();
                out.extend(holds.map(|h| Hold { node: node(h), at }));
            }
            Ok((!all && (owns || v.state.explicit)).then_some(()))
        })?;
        Ok(())
    }

    /// The Spaces from `parent` of `id` up to `to`, as cited.
    pub(crate) fn way(
        &self,
        id: SpaceId,
        parent: Option<SpaceId>,
        cited: &Heads,
        to: SpaceId,
    ) -> Result<Vec<SpaceId>> {
        let mut out = Vec::new();
        self.climb(id, parent, When::Cited(cited), &mut |s, _| {
            out.push(s);
            Ok((s == to).then_some(()))
        })?;
        Ok(out)
    }

    /// Whether `key` is an admin of `id`, which is `e` now; with `all`, also
    /// of any Space above.
    pub(crate) fn admin_of(
        &self,
        id: SpaceId,
        e: &EvaluatedSpace,
        key: &PeerKey,
        all: bool,
    ) -> Result<bool> {
        Ok(
            self.role(id, &e.into(), key, When::Now)? == Some(Role::Admin)
                || all && self.ancestor_admin(id, e.parent, key, When::Now)?,
        )
    }

    /// Whether `key` is an admin above `id`: of what it inherits from, or
    /// with `all` of any Space.
    pub(crate) fn admin_above(
        &self,
        id: SpaceId,
        parent: Option<SpaceId>,
        key: &PeerKey,
        when: When,
        all: bool,
    ) -> Result<bool> {
        match all {
            true => self.ancestor_admin(id, parent, key, when),
            false => Ok(self.inherited(id, parent, key, when)? == Some(Role::Admin)),
        }
    }

    /// The grants above `id` that the signer of its event `i` had, as the
    /// event cites them. A false citation only costs its signer rights.
    pub(crate) fn wide(&self, id: SpaceId, c: &Checked, i: usize) -> Rc<Wide> {
        self.wide_from(id, c, i, c.fact(i).parent)
    }

    fn wide_from(&self, id: SpaceId, c: &Checked, i: usize, parent: Option<SpaceId>) -> Rc<Wide> {
        if let Some(known) = c.wide.borrow().get(&i) {
            return known.clone();
        }
        let ev = c.log.events[i];
        let when = When::Cited(&ev.context);
        let mut holds = Vec::new();
        let mut ask = |s| self.not_behind(c, i, &[s]);
        let found = self.gather(id, parent, &ev.signer, when, true, &mut holds, &mut ask);
        let wide = Rc::new(Wide {
            holds,
            missing: !matches!(found, Ok(()) | Err(Error::Denied(_) | Error::Invalid(_))),
        });
        c.wide.borrow_mut().insert(i, wide.clone());
        wide
    }

    /// The person who owns `id`, or the group it belongs to. That never
    /// changes. `Unavailable` if the group is not here.
    pub(crate) fn owner(&self, id: SpaceId) -> Result<PeerKey> {
        let mut at = id;
        for _ in 0..=MAX_RESOLUTION_DEPTH {
            match self.raw(&at)?.create.owner {
                IdentityId::Key(k) => return Ok(k),
                IdentityId::Group(g) => at = SpaceId(g),
            }
        }
        invalid("a Space owned by no one")
    }

    /// The right by which `key` may move `id` or drop its own list, if they
    /// own it.
    fn owners_right(&self, id: SpaceId, key: &PeerKey) -> Result<Option<Hold>> {
        if self.owner(id)? != *key {
            return Ok(None);
        }
        let at = group_of(self.raw(&id)?.create);
        Ok(Some(Hold {
            node: root(at.unwrap_or(id), key),
            at: Place::Always,
        }))
    }

    /// Checks that `parent` belongs to the owner of `id`: a tree of Spaces
    /// has one owner.
    fn same_tree(&self, id: SpaceId, parent: SpaceId) -> Result<()> {
        match self.owner(parent)? == self.owner(id)? {
            true => Ok(()),
            false => denied("the parent belongs to someone else"),
        }
    }

    /// `id`'s policy as of `when`.
    fn other(&self, id: SpaceId, when: When) -> Result<Other> {
        let When::Cited(heads) = when else {
            return Ok(Other::Now(self.now(id)?));
        };
        self.raw(&id)?;
        match heads.get(&id) {
            Some(h) => Ok(Other::Past(self.at(id, h)?)),
            None => denied(format!("cites no state of Space {}", id.to_hex())),
        }
    }

    /// The policy of `id` at `heads`.
    fn at(&self, id: SpaceId, heads: &[Hash]) -> Result<Rc<View>> {
        let key = (id, heads.to_vec());
        if let Some(known) = self.past.borrow().get(&key) {
            return known.clone();
        }
        let v = self.view_at(id, heads);
        self.past.borrow_mut().insert(key, v.clone());
        v
    }

    fn view_at(&self, id: SpaceId, heads: &[Hash]) -> Result<Rc<View>> {
        let c = self.checked(id)?;
        if let Some(h) = heads.iter().find(|h| !c.log.index.contains_key(h)) {
            return unavailable(format!("access event {} is not here", h.to_hex()));
        }
        let set = c.log.closure(heads);
        self.check(id, &set)?;
        for i in set.iter() {
            match &c.status.borrow()[i] {
                Some(Status::Valid) => {}
                Some(Status::Rejected(m)) => return denied(format!("cites a refused event: {m}")),
                _ => return unavailable("cites an event that cannot be checked yet"),
            }
        }
        self.view(id, &c, &set).map(Rc::new)
    }

    /// `key`'s role under policy `p` of Space `id`.
    fn role(&self, id: SpaceId, p: &Policy, key: &PeerKey, when: When) -> Result<Option<Role>> {
        if self.owns(id, key)? {
            return Ok(Some(Role::Admin));
        }
        if p.own_list {
            return Ok(p.members.get(key).map(|(r, _)| *r));
        }
        self.inherited(id, p.parent, key, when)
    }

    /// Whether `id` is a personal Space or a group of `key`.
    pub(crate) fn owns(&self, id: SpaceId, key: &PeerKey) -> Result<bool> {
        Ok(key_owner(self.raw(&id)?.create) == Some(*key))
    }

    /// `grants::owning` of Space `id`.
    pub(crate) fn owning(&self, id: SpaceId) -> Result<Option<Hash>> {
        Ok(owning(id, self.raw(&id)?.create))
    }

    /// Shows `see` the Spaces above `id`, from `parent` on, until it returns
    /// something. Where no parent is set the owning group follows; also in
    /// the end where the parents lead in a circle or never end.
    fn climb<T>(
        &self,
        id: SpaceId,
        parent: Option<SpaceId>,
        when: When,
        see: &mut dyn FnMut(SpaceId, &Other) -> Result<Option<T>>,
    ) -> Result<Option<T>> {
        let group = group_of(self.raw(&id)?.create);
        let mut path = vec![id];
        let mut next = parent.or(group);
        while let Some(s) = next {
            let other = match path.contains(&s) || path.len() > MAX_RESOLUTION_DEPTH {
                true => None,
                false => match self.other(s, when) {
                    Err(e) if is_circle(&e) => None,
                    other => Some(other?),
                },
            };
            let Some(other) = other else {
                let group = match group.filter(|g| !path.contains(g)) {
                    Some(g) => self.other(g, when).map(|o| (g, o)),
                    None => return Ok(None),
                };
                return match group {
                    Ok((g, other)) => see(g, &other),
                    Err(e) if is_circle(&e) => Ok(None),
                    Err(e) => Err(e),
                };
            };
            if let Some(out) = see(s, &other)? {
                return Ok(Some(out));
            }
            path.push(s);
            next = other.policy().parent.or(group_of(self.raw(&s)?.create));
        }
        Ok(None)
    }

    /// `key`'s role in what a Space without its own list inherits from.
    fn inherited(
        &self,
        id: SpaceId,
        parent: Option<SpaceId>,
        key: &PeerKey,
        when: When,
    ) -> Result<Option<Role>> {
        if self.owns(id, key)? {
            return Ok(Some(Role::Admin));
        }
        let role = self.climb(id, parent, when, &mut |s, at| {
            if self.owns(s, key)? {
                return Ok(Some(Some(Role::Admin)));
            }
            let policy = at.policy();
            let role = policy.members.get(key).map(|(r, _)| *r);
            Ok(policy.own_list.then_some(role))
        })?;
        Ok(role.flatten())
    }

    /// Whether `key` is an admin of any Space above `id`.
    fn ancestor_admin(
        &self,
        id: SpaceId,
        parent: Option<SpaceId>,
        key: &PeerKey,
        when: When,
    ) -> Result<bool> {
        let found = self.climb(id, parent, when, &mut |s, at| {
            let policy = at.policy();
            let on_list =
                policy.own_list && matches!(policy.members.get(key), Some((Role::Admin, _)));
            Ok((on_list || self.owns(s, key)?).then_some(()))
        })?;
        Ok(found.is_some())
    }

    pub(crate) fn device_gone(&self, person: &PeerKey, device: Option<&PeerKey>) -> bool {
        device.is_some_and(|d| {
            let known = self.world.devices().of(person, d);
            known.is_none_or(|d| d.removed)
        })
    }

    /// What the removals in force in the Spaces `from` let stand in `id`.
    fn seen(&self, id: SpaceId, from: &[SpaceId]) -> Result<Vec<Hash>> {
        let mut out = Vec::new();
        for s in from.iter().filter(|s| **s != id) {
            if self.world.raw(s).is_none() {
                continue; // an ancestor that no one here can read
            }
            match self.now(*s) {
                Ok(e) => out.extend(e.seen.iter().filter(|(s, _)| *s == id).map(|(_, h)| *h)),
                Err(e) if is_circle(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// The events of Space `id` that the removal of `person`'s device `d`
    /// lets stand.
    pub(crate) fn listed_on_removal(
        &self,
        id: SpaceId,
        c: &Checked,
        (person, d): &(PeerKey, PeerKey),
    ) -> Bits {
        c.log.closure(&self.world.devices().seen(person, d, &id))
    }

    /// The current policy of `id`. `Unavailable` while an event cannot be
    /// checked, or lacks an ancestor.
    pub fn now(&self, id: SpaceId) -> Result<Arc<EvaluatedSpace>> {
        if let Some(w) = &*self.work.borrow() {
            if let Some(came) = self.ring.borrow().get(&id) {
                w.asked.borrow_mut().insert(id);
                return match came {
                    Some(r) if w.id != id => r.clone(),
                    _ => invalid(CIRCLE),
                };
            }
        } else if self.known(&id).is_none() {
            let next = |s: &SpaceId| self.world.raw(s).map(|r| over(&r)).unwrap_or_default();
            for ring in rings(id, next) {
                if ring.iter().any(|s| self.known(s).is_none()) {
                    self.settle(&ring);
                }
            }
        }
        self.known(&id).unwrap_or_else(|| {
            unavailable(format!("Space {} was not evaluated first", id.to_hex()))
        })
    }

    fn known(&self, id: &SpaceId) -> Option<Result<Arc<EvaluatedSpace>>> {
        if let Some(e) = self.lock().get(id) {
            return Some(Ok(e.clone()));
        }
        self.failed.borrow().get(id).map(|e| Err(e.clone()))
    }

    /// Evaluates the Spaces of `ring`, which depend on one another; all else
    /// they depend on is known. Each is evaluated by what the others came to
    /// the time before, at first as circles, and again as long as what it
    /// asked for changes. So one evaluation never waits for another, and all
    /// peers come to the same, wherever they begin.
    fn settle(&self, ring: &[SpaceId]) {
        *self.ring.borrow_mut() = ring.iter().map(|s| (*s, None)).collect();
        let mut asked: HashMap<SpaceId, BTreeSet<SpaceId>> = HashMap::new();
        let mut times: HashMap<SpaceId, usize> = HashMap::new();
        let mut todo = ring.to_vec();
        // An earlier state. Once that is back, all goes on as it did since.
        let (mut round, mut then) = (0usize, self.ring.borrow().clone());
        while !todo.is_empty() {
            let mut came = Vec::new();
            for id in &todo {
                *self.work.borrow_mut() = Some(Work {
                    id: *id,
                    asked: RefCell::default(),
                });
                let r = Some(self.evaluate(*id).map(Arc::new));
                *times.entry(*id).or_default() += 1;
                if let Some(w) = self.work.borrow_mut().take() {
                    asked.insert(*id, w.asked.into_inner());
                }
                if self.ring.borrow()[id] != r {
                    came.push((*id, r));
                }
            }
            let changed: BTreeSet<SpaceId> = came.iter().map(|(s, _)| *s).collect();
            self.ring.borrow_mut().extend(came);
            if self.ring.borrow().iter().all(|(s, r)| same(r, &then[s])) {
                break;
            }
            round += 1;
            if round.is_power_of_two() {
                then = self.ring.borrow().clone();
            }
            let again = |s: &&SpaceId| {
                let others = asked[*s].iter().filter(|o| *o != *s);
                times[*s] < ROUNDS && others.into_iter().any(|o| changed.contains(o))
            };
            todo = ring.iter().filter(again).copied().collect();
        }
        for (id, r) in self.ring.take() {
            match r {
                Some(Ok(e)) => {
                    self.lock().insert(id, e);
                }
                Some(Err(e)) => {
                    self.failed.borrow_mut().insert(id, e);
                }
                None => {}
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Policies> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn evaluate(&self, id: SpaceId) -> Result<EvaluatedSpace> {
        let c = self.checked(id)?;
        // An invited peer may lack the parent or the group. If the group is
        // here, what the creation cites there has to come first.
        let create = c.raw.create;
        match self.check_place(create) {
            Ok(()) | Err(Error::Unavailable(_)) => {}
            Err(e) => return Err(e),
        }
        if group_of(create).is_none_or(|g| self.world.raw(&g).is_some()) {
            self.check_signer(create)?;
        }
        let mut all = c.log.none();
        (0..c.log.len()).for_each(|i| {
            all.set(i);
        });
        self.check(id, &all)?;
        if let Some(x) = c.log.incomplete.iter().next() {
            return unavailable(format!("access event {} lacks an ancestor", x.to_hex()));
        }
        let mut valid = c.log.none();
        let mut rejected: BTreeMap<Hash, String> = BTreeMap::new();
        for f in &c.log.foreign {
            rejected.insert(*f, "an event of another Space".into());
        }
        for i in all.iter() {
            let x = c.log.ids[i];
            match &c.status.borrow()[i] {
                Some(Status::Valid) => {
                    valid.set(i);
                }
                Some(Status::Rejected(m)) => {
                    rejected.insert(x, m.clone());
                }
                Some(Status::Pending(m)) => {
                    return unavailable(format!("access event {}: {m}", x.to_hex()));
                }
                None => return unavailable(format!("access event {} is unchecked", x.to_hex())),
            }
        }
        let judge = Judge::new(self, id, &c, &valid, true)?;
        let View { state: s, void, .. } = judge.view()?;
        let live: Vec<usize> = valid.minus(&void.all).iter().collect();
        let mut audit: Vec<AuditEntry> = live
            .iter()
            .filter_map(|i| match &c.log.events[*i].op {
                RuleOp::AdminRecover { reason } => Some(AuditEntry {
                    event: c.log.ids[*i],
                    at: c.log.events[*i].at,
                    signer: c.log.events[*i].signer,
                    kind: "admin_recover".into(),
                    detail: reason.clone(),
                }),
                _ => None,
            })
            .collect();
        audit.sort_by_key(|a| (a.at, a.event));
        let ids = |v: Vec<usize>| v.into_iter().map(|i| c.log.ids[i]).collect();
        let mut lists = Vec::new();
        for i in &judge.speaking()? {
            let seen = &c.log.events[*i].seen;
            let by = match seen.is_empty() {
                true => Vec::new(),
                false => judge.acted_by(*i)?,
            };
            lists.extend(seen.iter().map(|(s, hs)| Listing {
                space: *s,
                seen: hs.clone(),
                signer: c.log.events[*i].signer,
                by: by.clone(),
            }));
        }
        let seen = lists
            .iter()
            .flat_map(|l| l.seen.iter().map(|h| (l.space, *h)))
            .collect();
        // Only an admitted peer vouches for being in scope, so in a signed
        // Space, where edits travel by signature, Everyone never writes.
        let most = match s.signing {
            SigningMode::Signed => Level::View,
            SigningMode::Anonymous => Level::Edit,
        };
        Ok(EvaluatedSpace {
            id,
            owner: c.raw.create.owner,
            is_group: c.raw.create.is_group,
            parent: s.parent,
            explicit_access: s.explicit,
            members: Rc::unwrap_or_clone(s.members),
            guests: s.guests,
            everyone_level: s.everyone.0.min(most),
            everyone_caps: s.everyone.1,
            public_read: s.public_read,
            signing_mode: s.signing,
            sync_policy: s.sync,
            name: s.name,
            app_meta: s.app_meta,
            approved: s.approved,
            moved_to: s.moved_to,
            audit,
            heads: ids(c.log.maximal(&live)),
            void_events: ids(void.all.iter().collect()),
            valid_events: ids(valid.iter().collect()),
            rejected_events: rejected,
            seen,
            lists,
            standing: judge.standing()?,
            basis: judge.changes(),
        })
    }

    /// `first`, the parent of `id`, and the Spaces it inherits from; with
    /// `all`, every ancestor, whether or not a Space has its own list. Also
    /// whether they lead in a circle.
    fn chain(&self, id: SpaceId, first: Option<SpaceId>, all: bool) -> (Vec<SpaceId>, bool) {
        let mut out: Vec<SpaceId> = Vec::new();
        let mut at = first;
        while let Some(x) = at {
            if x == id || out.contains(&x) || out.len() > MAX_RESOLUTION_DEPTH {
                return (out, true);
            }
            out.push(x);
            at = match (self.world.raw(&x), self.now(x)) {
                (Some(_), Ok(e)) if e.explicit_access && !all => None,
                (Some(raw), Ok(e)) => e.parent.or(group_of(raw.create)),
                _ => None,
            };
        }
        (out, false)
    }

    /// The other Spaces that decide who has access to `id`. `all`: also
    /// ancestors it does not inherit from. `guests`: also those whose
    /// members are its guests.
    pub fn authorities(&self, id: SpaceId, all: bool, guests: bool) -> Result<Vec<SpaceId>> {
        let e = self.now(id)?;
        let mut out = Vec::new();
        if !e.explicit_access || all {
            let group = group_of(self.raw(&id)?.create);
            let (chain, circle) = self.chain(id, e.parent.or(group), all);
            out = chain;
            out.extend(group.filter(|_| circle));
        }
        for (set, _) in guest_sets(&e).filter(|_| guests) {
            out.extend(self.chain(id, Some(set), false).0);
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// Whether making `parent` the parent of `id` closes a circle.
    pub fn closes_circle(&self, id: SpaceId, parent: SpaceId) -> bool {
        self.chain(id, Some(parent), true).1
    }

    /// The present heads of those of `from` that can be evaluated, to cite.
    fn cite(&self, from: Vec<SpaceId>) -> Heads {
        let heads = |s: SpaceId| Some((s, self.now(s).ok()?.heads.iter().copied().collect()));
        from.into_iter().filter_map(heads).collect()
    }

    /// As `cite`, for an event of `id`: also the Spaces above it as its log
    /// alone has them, by which the event is judged, and what earlier events
    /// cite, which may be void: what follows them must know it.
    fn cite_on(&self, id: SpaceId, mut from: Vec<SpaceId>, all: bool) -> Result<Heads> {
        let c = self.checked(id)?;
        let e = self.now(id)?;
        let heads: Vec<Hash> = e.heads.iter().copied().collect();
        let at = &self.at(id, &heads)?.state;
        if all || !at.explicit {
            let parent = at.parent.or(group_of(c.raw.create));
            from.extend(self.chain(id, parent, all).0);
        }
        let mut out = self.cite(from);
        let mut known = Vec::new();
        for s in out.keys().chain([&id]) {
            let (c, e) = (self.checked(*s)?, self.now(*s)?);
            // Also void events, where events in effect build on them.
            let on = c.log.closure(&e.heads);
            known.extend(on.iter().map(|i| &c.log.events[i].context));
        }
        for (s, heads) in &mut out {
            let log = &self.checked(*s)?.log;
            let old = known.iter().filter_map(|cx| cx.get(s)).flatten();
            let all: BTreeSet<usize> = old
                .chain(heads.iter())
                .filter_map(|h| log.index.get(h).copied())
                .collect();
            let all: Vec<usize> = all.into_iter().collect();
            let mut top: Vec<Hash> = log.maximal(&all).iter().map(|i| log.ids[*i]).collect();
            top.sort();
            *heads = top;
        }
        Ok(out)
    }

    /// What an event or snapshot in `id` cites of other Spaces.
    pub fn context(&self, id: SpaceId, all: bool, guests: bool) -> Result<Heads> {
        self.cite_on(id, self.authorities(id, all, guests)?, all)
    }

    /// What moving `id` under `parent` cites: also who has rights there.
    pub fn move_context(&self, id: SpaceId, parent: SpaceId) -> Result<Heads> {
        let mut from = self.authorities(id, true, false)?;
        from.extend(self.chain(id, Some(parent), true).0);
        self.cite_on(id, from, true)
    }

    /// What the creation of a Space of `owner` cites.
    pub fn creation_context(&self, owner: &IdentityId) -> Heads {
        match owner {
            IdentityId::Key(_) => Heads::new(),
            IdentityId::Group(g) => self.cite(vec![SpaceId(*g)]),
        }
    }

    /// `key`'s own access under a policy, leaving out Everyone and Public.
    /// An error if they have none that is known and something was missing.
    fn granted(&self, id: SpaceId, p: &Policy, key: &PeerKey, when: When) -> Result<Access> {
        let trust = self.raw(&id)?.trust;
        let mut missing = None;
        let role = match self.role(id, p, key, when) {
            Ok(r) => r,
            // The parent is not here, but the invitation named its writers.
            Err(Error::Unavailable(_)) if trust.writers.contains(key) => Some(Role::Editor),
            Err(e) => {
                missing = Some(e);
                None
            }
        };
        if let Some(role) = role {
            return Ok(Access {
                level: role.level(),
                role: Some(role),
                ..Access::default()
            });
        }
        let mut best = Access::default();
        for (subject, (level, caps)) in p.guests {
            let is = match subject {
                Subject::Identity(IdentityId::Key(k)) => Ok(k == key),
                Subject::Identity(IdentityId::Group(g)) => self.belongs(SpaceId(*g), key, when),
                Subject::MembersOf(s) => self.belongs(*s, key, when),
            };
            match is {
                Ok(true) if *level > best.level => {
                    best = Access {
                        level: *level,
                        is_guest: true,
                        app_caps: caps.clone(),
                        ..Access::default()
                    };
                }
                Ok(true) if *level == best.level => best.app_caps.extend(caps.iter().cloned()),
                Ok(_) => {}
                Err(e) => missing = Some(e),
            }
        }
        match missing {
            Some(e) if best.level == Level::None => Err(e),
            _ => Ok(best),
        }
    }

    fn belongs(&self, set: SpaceId, key: &PeerKey, when: When) -> Result<bool> {
        let other = self.other(set, when)?;
        Ok(self.role(set, &other.policy(), key, when)?.is_some())
    }

    /// `actor`'s access to `id` now. A device has its person's, within its
    /// scope; a removed one has none.
    pub fn access(&self, actor: &Actor, id: SpaceId) -> Result<Access> {
        let e = self.now(id)?;
        let public = Access {
            level: Level::View,
            via_public: true,
            ..Access::default()
        };
        let (key, in_scope) = match actor {
            Actor::Public if e.public_read => return Ok(public),
            Actor::Public => return Ok(Access::default()),
            Actor::Peer {
                key,
                in_everyone_scope,
            } => (key, *in_everyone_scope),
        };
        let owner = self.world.devices().owner(key);
        let (person, most) = match owner {
            Some((p, d)) if !d.removed => (p, d.scope.level()),
            Some(_) => (key, Level::None),
            None => (key, Level::Admin),
        };
        let own = self.granted(id, &(&*e).into(), person, When::Now);
        let mut a = own.clone().unwrap_or_default();
        if in_scope && e.everyone_level > Level::None {
            if e.everyone_level > a.level {
                a = Access {
                    level: e.everyone_level,
                    via_everyone: true,
                    app_caps: e.everyone_caps.clone(),
                    ..Access::default()
                };
            } else if a.role.is_some() || e.everyone_level == a.level {
                a.app_caps.extend(e.everyone_caps.iter().cloned());
            }
        }
        a = a.narrow_to(most, None);
        if e.public_read && a.level == Level::None {
            return Ok(public);
        }
        if a.level == Level::None && most > Level::None {
            own?;
        }
        if a.level == Level::None && e.explicit_access && most > Level::None {
            a.oversee_only = self.ancestor_admin(id, e.parent, person, When::Now) == Ok(true);
        }
        Ok(a)
    }

    /// Whether `rec`'s author could write when they signed it. Lasting, like
    /// an event's validity.
    pub fn check_snapshot(
        &self,
        rec: &SnapshotRecord,
        known: &BTreeMap<Hash, SnapshotRecord>,
    ) -> Result<()> {
        let id = rec.space;
        if let Some(d) = &rec.device {
            match self.world.devices().listed(&rec.author, d) {
                None => return unavailable("the signing device is on no list here"),
                Some(scope) if scope.level() < Level::Edit => {
                    return denied("this device may not write");
                }
                Some(_) => {}
            }
        }
        let s = self.at(id, &rec.access_heads)?;
        let a = self.granted(
            id,
            &(&s.state).into(),
            &rec.author,
            When::Cited(&rec.context),
        )?;
        if !a.can_write() {
            return denied("the snapshot's author could not write");
        }
        // It may leave out what its parents knew: that may have been void, and
        // have come into force again since. If it shows that the author had
        // lost access, the snapshot is held like any other of theirs.
        for p in &rec.parents {
            if !known.contains_key(p) {
                return unavailable(format!("snapshot {} is not here", p.to_hex()));
            }
        }
        Ok(())
    }

    /// The access heads a snapshot on top of `parents` cites: all that is in
    /// effect now, and all its parents knew that is not void.
    pub fn snapshot_heads(&self, id: SpaceId, parents: &[&SnapshotRecord]) -> Result<Vec<Hash>> {
        let c = self.checked(id)?;
        let e = self.now(id)?;
        let known = parents.iter().flat_map(|p| &p.access_heads);
        let all = c.log.closure(e.heads.iter().chain(known));
        let all: Vec<usize> = all
            .iter()
            .filter(|i| !e.void_events.contains(&c.log.ids[*i]))
            .collect();
        let top = c.log.maximal(&all).into_iter();
        Ok(top.map(|i| c.log.ids[i]).collect())
    }

    /// Whether `rec`'s author may write now, apart from their device. No if
    /// that cannot be known: it holds up only their own snapshots.
    fn writes(&self, id: SpaceId, e: &EvaluatedSpace, author: &PeerKey) -> bool {
        let a = self.granted(id, &e.into(), author, When::Now);
        a.is_ok_and(|a| a.can_write())
    }

    /// Whether `rec` is held unless something shows that it is old enough.
    pub fn suspect(&self, rec: &SnapshotRecord) -> Result<bool> {
        let e = self.now(rec.space)?;
        Ok(!self.writes(rec.space, &e, &rec.author)
            || self.device_gone(&rec.author, rec.device.as_ref()))
    }

    /// Which of the checked snapshots `all` are held for an admin: their
    /// author or device has lost write access, no removal lists them, no one
    /// who may write built on them, and no admin approved them.
    pub fn held(
        &self,
        id: SpaceId,
        all: &BTreeMap<Hash, SnapshotRecord>,
    ) -> Result<BTreeSet<Hash>> {
        let e = self.now(id)?;
        let mut writers: HashMap<&PeerKey, bool> = HashMap::new();
        let mut open: BTreeSet<Hash> = BTreeSet::new();
        // What shows that a snapshot is old enough, and all it builds on.
        let mut stands: Vec<Hash> = Vec::new();
        let mut listed: HashMap<(&PeerKey, &PeerKey), BTreeSet<Hash>> = HashMap::new();
        for (x, rec) in all {
            let writes = *writers
                .entry(&rec.author)
                .or_insert_with(|| self.writes(id, &e, &rec.author));
            // The removal of a device speaks for what that device signed.
            let removed = rec.device.as_ref();
            let removed = removed.filter(|d| self.device_gone(&rec.author, Some(d)));
            let old = removed.is_none_or(|d| {
                let seen = || self.world.devices().seen(&rec.author, d, &id);
                let listed = listed.entry((&rec.author, d));
                listed
                    .or_insert_with(|| with_parents(all, seen()))
                    .contains(x)
            });
            if writes && old {
                stands.push(*x);
            } else {
                open.insert(*x);
            }
        }
        if open.is_empty() {
            return Ok(open);
        }
        stands.extend(e.seen.iter().filter(|(s, _)| *s == id).map(|(_, h)| *h));
        stands.extend(self.seen(id, &self.authorities(id, false, false)?)?);
        let below = with_parents(all, stands);
        open.retain(|x| !below.contains(x) && !e.approved.contains(x));
        // A set of guests speaks for those who could write through it.
        for (set, level) in guest_sets(&e) {
            if level < Level::Edit || open.is_empty() {
                continue;
            }
            let seen = self.seen(id, &self.chain(id, Some(set), false).0)?;
            let below = with_parents(all, seen);
            open.retain(|x| !below.contains(x) || !self.wrote_through(id, &all[x], set));
        }
        Ok(open)
    }

    /// Whether `rec`'s author could write as a guest from `set`, and not by
    /// a role of their own.
    fn wrote_through(&self, id: SpaceId, rec: &SnapshotRecord, set: SpaceId) -> bool {
        let when = When::Cited(&rec.context);
        let through = || -> Result<bool> {
            let s = self.at(id, &rec.access_heads)?;
            let p: Policy = (&s.state).into();
            Ok(self.role(id, &p, &rec.author, when)?.is_none()
                && self.belongs(set, &rec.author, when)?)
        };
        through().unwrap_or(false)
    }
}

/// Those of `from` in `all`, with all they build on.
fn with_parents(all: &BTreeMap<Hash, SnapshotRecord>, mut from: Vec<Hash>) -> BTreeSet<Hash> {
    let mut out = BTreeSet::new();
    while let Some(x) = from.pop() {
        if let Some(rec) = all.get(&x)
            && out.insert(x)
        {
            from.extend(&rec.parents);
        }
    }
    out
}

/// Whether `name` is `state`'s at unix time `now`; an old name keeps working
/// for its grace period.
pub fn matches_name(state: &EvaluatedSpace, name: &str, now: u64) -> bool {
    let Some(b) = &state.name else {
        return false;
    };
    b.name == name
        || b.previous.as_deref() == Some(name) && b.grace_until.is_none_or(|until| now <= until)
}
