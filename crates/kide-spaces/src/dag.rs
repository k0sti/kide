//! Who may do what: checking every access event against the state before it,
//! settling removals against what the removed key signed at the same time,
//! inheritance, access levels and snapshot authority.
//!
//! An event is **valid** if its signer was an admin at the event's parents,
//! with any other Space consulted as of the heads the event cites. That
//! never changes, so removing an admin undoes nothing they did before.
//!
//! A valid event is **void**, without effect, if its signer lost their
//! authority and nothing shows the event is older than that:
//! - in one log, an event concurrent with what took its signer's authority:
//!   their removal, the end of the own member list, or a move to another
//!   parent. Of admins who do this to each other the senior one stays;
//! - an event whose authority came from another Space, or whose device was
//!   removed, unless an event with authority lists it (`seen`) or builds on
//!   it. A person's removal of their device lists only what that device
//!   signed, and only while the person has authority.
//!
//! What depends on void events only falls with them.
//!
//! No one takes the rights of a more senior admin: signatures do not tell
//! which of two conflicting changes came first, so the senior one could
//! always come back. The founder is the most senior, then who became an
//! admin earlier; admins of an ancestor Space come before those only on the
//! Space's own list. The key that owns a personal Space is always its admin.
//!
//! A Space whose parents lead in a circle, or never end, falls to its owner.

use crate::devices::Devices;
use crate::error::{Error, Result, denied, invalid};
use crate::format::{AccessEvent, CreateEvent};
use crate::log::{Bits, Log};
use crate::state::{Members, State, Void, fold, makes_private};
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

/// The most void events kept of one log, and their bytes: a removed admin
/// and the keys they add may not fill it.
pub const MAX_VOID: usize = 512;
pub const MAX_VOID_BYTES: usize = 16 << 20;

/// How deep checking events of one Space may lead into other Spaces' logs.
const MAX_NESTING: usize = 64;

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
    pub audit: Vec<AuditEntry>,
    pub valid_events: BTreeSet<Hash>,
    /// Valid events without effect: their signer had been removed.
    pub void_events: BTreeSet<Hash>,
    pub rejected_events: BTreeMap<Hash, String>,
    pub heads: BTreeSet<Hash>,
    /// What removals in this log let stand, by Space.
    pub seen: Vec<(SpaceId, Hash)>,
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
enum When<'a> {
    Cited(&'a Heads),
    Now,
}

/// Another Space's policy, past or current.
enum Other {
    Past(Rc<Past>),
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

#[derive(Clone, Debug)]
enum Status {
    Valid,
    Rejected(String),
    /// Something it depends on is not here.
    Pending(String),
}

/// Where an event's authority came from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    /// The Space's own member list.
    List,
    /// The key that owns it.
    Owner,
    /// Another Space: the parent as of the event, and whether any ancestor
    /// counted (`AdminRecover`).
    Other {
        parent: Option<SpaceId>,
        recover: bool,
    },
}

/// What an event takes away.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Takes {
    Nothing,
    /// One admin's rights.
    Admin(PeerKey),
    /// Where rights come from: the own member list ends, or the parent
    /// changes.
    Basis,
}

/// States after events, dropped once every event that cites one has used it.
type States = Vec<Option<Rc<State>>>;

/// One log and the lasting verdicts on its events. The verdicts are never
/// borrowed while another Space is consulted: that may lead back here.
struct Checked<'a> {
    log: Log<'a>,
    raw: Raw<'a>,
    trusted: Bits,
    status: RefCell<Vec<Option<Status>>>,
    source: RefCell<Vec<Source>>,
    takes: RefCell<Vec<Takes>>,
    after: RefCell<States>,
}

/// Current policies, and whether each is the same wherever evaluation began.
type Policies = HashMap<SpaceId, (Arc<EvaluatedSpace>, bool)>;
pub(crate) type Cache = Mutex<Policies>;

/// A policy at cited heads.
struct Past {
    state: State,
    void: Void,
}

type Pasts = HashMap<(SpaceId, Vec<Hash>), Rc<Past>>;

/// How `settle` judges.
#[derive(Clone, Copy)]
struct Mode<'m> {
    /// See `cascade`.
    lenient: bool,
    /// Judging the whole log by who has authority now, instead of a part of
    /// it by what its events cite, which gives the same for good.
    now: Option<Now<'m>>,
}

#[derive(Clone, Copy)]
struct Now<'m> {
    /// Events shown to be older than their signer's loss.
    stands: &'m Bits,
    /// Where each event's authority came from, given what is void.
    source: &'m RefCell<Vec<Source>>,
}

const PAST: Mode = Mode {
    lenient: false,
    now: None,
};

/// One evaluation over a fixed `World`. Current policies go to `cache`.
pub(crate) struct Eval<'a> {
    world: &'a dyn World,
    cache: &'a Cache,
    logs: RefCell<HashMap<SpaceId, Rc<Checked<'a>>>>,
    past: RefCell<Pasts>,
    /// Policies met on the way round a circle, for this evaluation only:
    /// they depend on where it began.
    provisional: RefCell<HashMap<SpaceId, Arc<EvaluatedSpace>>>,
    /// Spaces whose current policy is being evaluated.
    busy: RefCell<Vec<SpaceId>>,
    nesting: RefCell<usize>,
    /// A cycle was met, so a result may depend on where evaluation began.
    cycle: RefCell<bool>,
}

fn is_circle(e: &Error) -> bool {
    matches!(e, Error::Invalid(m) if m == CIRCLE)
}

fn unavailable<T>(what: impl Into<String>) -> Result<T> {
    Err(Error::Unavailable(what.into()))
}

/// Seniority: how many grants lead back to the founder, then how early.
type Rank = (usize, usize);
type Ranks = HashMap<PeerKey, Rank>;

const NO_RANK: Rank = (1 << 20, usize::MAX);

/// The ranks by the events `set`, without void ones: those would make their
/// signers senior. `entry` ranks who made themselves an admin by right of
/// another Space.
fn ranks(create: &CreateEvent, log: &Log, set: &Bits, entry: &dyn Fn(usize) -> Rank) -> Ranks {
    let mut out = Ranks::new();
    let founder = |k: &PeerKey| if *k == create.signer { 0 } else { 1 };
    for (i, k) in create.admins.iter().enumerate() {
        out.insert(*k, (founder(k), i));
    }
    for i in set.iter() {
        let ev = log.events[i];
        let by = out.get(&ev.signer).unwrap_or(&NO_RANK).0;
        let (key, rank) = match &ev.op {
            RuleOp::MemberAdd { key, role, .. } | RuleOp::RoleSet { key, role }
                if *role == Role::Admin =>
            {
                (*key, by + 1)
            }
            RuleOp::AdminRecover { .. } | RuleOp::SetAccessMode { explicit: true } => {
                out.entry(ev.signer).or_insert_with(|| entry(i));
                continue;
            }
            _ => continue,
        };
        out.entry(key).or_insert((rank, i));
    }
    out
}

/// The Spaces whose members are guests of `e`, with their level.
fn guest_sets(e: &EvaluatedSpace) -> impl Iterator<Item = (SpaceId, Level)> + '_ {
    e.guests.iter().filter_map(|(s, (level, _))| match s {
        Subject::MembersOf(s) => Some((*s, *level)),
        Subject::Identity(IdentityId::Group(g)) => Some((SpaceId(*g), *level)),
        Subject::Identity(IdentityId::Key(_)) => None,
    })
}

/// The group that owns a Space.
fn group_of(create: &CreateEvent) -> Option<SpaceId> {
    match create.owner {
        Some(IdentityId::Group(g)) => Some(SpaceId(g)),
        _ => None,
    }
}

/// The key that owns a personal Space, always an admin of it.
fn key_owner(create: &CreateEvent) -> Option<PeerKey> {
    match create.owner {
        Some(IdentityId::Key(k)) => Some(k),
        _ => None,
    }
}

fn takes(before: &State, op: &RuleOp) -> Takes {
    let key = match op {
        RuleOp::MemberRemove { key } => key,
        RuleOp::RoleSet { key, role } | RuleOp::MemberAdd { key, role, .. }
            if *role != Role::Admin =>
        {
            key
        }
        RuleOp::SetAccessMode { explicit: false } if before.explicit => return Takes::Basis,
        RuleOp::SetParent(p) if *p != before.parent => return Takes::Basis,
        _ => return Takes::Nothing,
    };
    match before.is_admin(key) {
        true => Takes::Admin(*key),
        false => Takes::Nothing,
    }
}

impl<'a> Checked<'a> {
    fn new(id: SpaceId, raw: Raw<'a>) -> Checked<'a> {
        let log = Log::build(id, raw.events);
        let n = log.len();
        Checked {
            trusted: log.closure(&raw.trust.heads),
            log,
            raw,
            status: RefCell::new(vec![None; n]),
            source: RefCell::new(vec![Source::List; n]),
            takes: RefCell::new(vec![Takes::Nothing; n]),
            after: RefCell::new(vec![None; n]),
        }
    }

    fn takes(&self, i: usize) -> Takes {
        self.takes.borrow()[i]
    }

    /// The admin event `i` removed or demoted.
    fn demotes(&self, i: usize) -> Option<PeerKey> {
        match self.takes(i) {
            Takes::Admin(k) => Some(k),
            _ => None,
        }
    }

    /// Whose authority to change access event `i` used, and what of.
    fn source(&self, i: usize) -> Source {
        self.source.borrow()[i]
    }

    /// What the removals among `events` let stand, by Space.
    fn seen(&self, events: impl Iterator<Item = usize>) -> Vec<(SpaceId, Hash)> {
        let lists = events.flat_map(|i| self.log.events[i].seen.iter());
        lists
            .flat_map(|(s, hs)| hs.iter().map(|h| (*s, *h)))
            .collect()
    }

    /// The policy of `set` without `void`. If concurrent removals left no
    /// admin, the most senior one they removed stays.
    fn fold(&self, set: &Bits, void: &Void) -> State {
        let mut s = fold(self.raw.create, &self.log, set, void);
        if s.explicit && s.admins() == 0 && key_owner(self.raw.create).is_none() {
            let last: Vec<usize> = set
                .iter()
                .filter(|i| !void.all.has(*i) && self.demotes(*i).is_some())
                .collect();
            let live = set.minus(&void.all);
            let ranks = ranks(self.raw.create, &self.log, &live, &|i| (NO_RANK.0, i));
            let keys = self.log.maximal(&last).into_iter();
            let keys = keys.filter_map(|i| self.demotes(i));
            if let Some(k) = keys.min_by_key(|k| (*ranks.get(k).unwrap_or(&NO_RANK), *k)) {
                Rc::make_mut(&mut s.members).insert(k, (Role::Admin, BTreeMap::new()));
            }
        }
        s
    }

    /// The state before event `i`, given the states after its parents.
    fn before(&self, i: usize, after: &mut States, void: &Void) -> Rc<State> {
        let known = match self.log.parents[i][..] {
            [] => Some(Rc::new(State::founding(self.raw.create))),
            // The only event to need it takes it, which saves a copy.
            [p] if self.log.children[p] == 1 => after[p].take(),
            [p] => after[p].clone(),
            _ => None,
        };
        known.unwrap_or_else(|| Rc::new(self.fold(&self.log.anc[i], void)))
    }

    /// The state after event `i`, if an event that cites it will need it.
    fn put(&self, i: usize, before: Rc<State>) -> Option<Rc<State>> {
        if self.log.children[i] == 0 {
            return None;
        }
        let mut s = Rc::unwrap_or_clone(before);
        s.apply(self.raw.create, self.log.ids[i], self.log.events[i]);
        Some(Rc::new(s))
    }
}

impl<'a> Eval<'a> {
    pub fn new(world: &'a dyn World, cache: &'a Cache) -> Eval<'a> {
        Eval {
            world,
            cache,
            logs: RefCell::default(),
            past: RefCell::default(),
            provisional: RefCell::default(),
            busy: RefCell::default(),
            nesting: RefCell::default(),
            cycle: RefCell::default(),
        }
    }

    fn raw(&self, id: &SpaceId) -> Result<Raw<'a>> {
        match self.world.raw(id) {
            Some(r) => Ok(r),
            None => unavailable(format!("Space {} is not here", id.to_hex())),
        }
    }

    fn checked(&self, id: SpaceId) -> Result<Rc<Checked<'a>>> {
        if let Some(c) = self.logs.borrow().get(&id) {
            return Ok(c.clone());
        }
        let c = Rc::new(Checked::new(id, self.raw(&id)?));
        self.logs.borrow_mut().insert(id, c.clone());
        Ok(c)
    }

    /// Gives every event of `set`, which is causally closed, its verdict.
    fn check(&self, id: SpaceId, set: &Bits) -> Result<()> {
        let c = self.checked(id)?;
        if *self.nesting.borrow() >= MAX_NESTING {
            return invalid("access events lead through too many Spaces");
        }
        *self.nesting.borrow_mut() += 1;
        for i in set.iter() {
            if c.status.borrow()[i].is_none() {
                let s = self.verdict(id, &c, i);
                c.status.borrow_mut()[i] = Some(s);
            }
        }
        *self.nesting.borrow_mut() -= 1;
        Ok(())
    }

    /// The verdict on event `i`, whose ancestors have theirs.
    fn verdict(&self, id: SpaceId, c: &Checked, i: usize) -> Status {
        for p in &c.log.parents[i] {
            match &c.status.borrow()[*p] {
                Some(Status::Valid) => {}
                Some(s) => return s.clone(),
                None => return Status::Pending("a parent has no verdict".into()),
            }
        }
        let ev = c.log.events[i];
        // Settled like `at`: or a void event would still take rights away
        // from who comes after it.
        let void = match c.log.parents[i].len() {
            0 | 1 => Ok(Void::none(&c.log)),
            _ => self.settle(id, c, &c.log.anc[i], Void::none(&c.log), PAST),
        };
        let void = match void {
            Ok(v) => v,
            Err(_) if c.trusted.has(i) => Void::none(&c.log),
            Err(e) => return Status::Pending(e.to_string()),
        };
        let before = c.before(i, &mut c.after.borrow_mut(), &void);
        let source = self.authorize(id, &before, ev).and_then(|s| {
            if let Source::Other { .. } = s {
                self.not_behind(c, i)?;
            }
            if !c.trusted.has(i) {
                self.outranks(id, c, i, &before)?;
            }
            Ok(s)
        });
        let source = match source {
            Ok(s) => s,
            Err(Error::Unavailable(_)) if c.trusted.has(i) => Source::List,
            Err(Error::Unavailable(m)) => return Status::Pending(m),
            Err(e) => return Status::Rejected(e.to_string()),
        };
        c.source.borrow_mut()[i] = source;
        c.takes.borrow_mut()[i] = takes(&before, &ev.op);
        c.after.borrow_mut()[i] = c.put(i, before);
        Status::Valid
    }

    /// Checks that event `i`, on top of `before`, takes no rights from an
    /// admin more senior than its signer.
    fn outranks(&self, id: SpaceId, c: &Checked, i: usize, before: &State) -> Result<()> {
        let ev = c.log.events[i];
        let key = match &ev.op {
            RuleOp::MemberRemove { key }
            | RuleOp::RoleSet { key, .. }
            | RuleOp::MemberAdd { key, .. } => Some(key),
            _ => None,
        };
        let takes = takes(before, &ev.op);
        if let Some(key) = key
            && self.owns(id, key)?
            && !matches!(
                ev.op,
                RuleOp::MemberAdd {
                    role: Role::Admin,
                    ..
                } | RuleOp::RoleSet {
                    role: Role::Admin,
                    ..
                }
            )
        {
            return denied("the owner of a Space is always its admin");
        }
        let when = When::Cited(&ev.context);
        let after = || {
            let mut s = before.clone();
            s.apply(c.raw.create, c.log.ids[i], ev);
            s
        };
        let hit: Vec<PeerKey> = match takes {
            Takes::Nothing => return Ok(()),
            Takes::Admin(k) => vec![k],
            Takes::Basis => {
                let list = match before.explicit {
                    true if matches!(ev.op, RuleOp::SetParent(_)) => return Ok(()),
                    true => before.members.clone(),
                    false => match self.basis(id, c, i, before.parent) {
                        Some((_, past)) => past.state.members.clone(),
                        None => return Ok(()),
                    },
                };
                let after = after();
                let admins = list.iter().filter(|(_, (r, _))| *r == Role::Admin);
                let mut out = Vec::new();
                for (k, _) in admins {
                    let kept = match self.role(id, &(&after).into(), k, when) {
                        Err(Error::Denied(_)) => None, // the new parent is not cited
                        r => r?,
                    };
                    if kept != Some(Role::Admin) {
                        out.push(*k);
                    }
                }
                out
            }
        };
        if hit.iter().all(|k| *k == ev.signer) || self.owns(id, &ev.signer)? {
            return Ok(());
        }
        let ranks = match before.explicit {
            true => {
                let void = self.settle(id, c, &c.log.anc[i], Void::none(&c.log), PAST)?;
                let live = c.log.anc[i].minus(&void.all);
                let entry = |j: usize| {
                    let up = self.upstream(id, c, j, c.source(j));
                    up.unwrap_or((NO_RANK.0, j))
                };
                ranks(c.raw.create, &c.log, &live, &entry)
            }
            false => match self.basis(id, c, i, before.parent) {
                Some((ranks, _)) => ranks,
                None => return Ok(()),
            },
        };
        let rank = |k: &PeerKey| -> Result<(bool, Rank)> {
            let above = match before.explicit {
                false => false,
                true => {
                    match self.ancestor_admin(before.parent.or(group_of(c.raw.create)), k, when) {
                        Err(Error::Denied(_)) => false, // cited by no one
                        r => r?,
                    }
                }
            };
            Ok((!above, *ranks.get(k).unwrap_or(&NO_RANK)))
        };
        let by = rank(&ev.signer)?;
        for k in hit.iter().filter(|k| **k != ev.signer) {
            if rank(k)? < by {
                return denied("only a more senior admin can do this");
            }
        }
        Ok(())
    }

    /// Checks that event `i` knows what the events it follows cited of other
    /// Spaces: someone removed there cannot build on what came after.
    fn not_behind(&self, c: &Checked, i: usize) -> Result<()> {
        let cited = &c.log.events[i].context;
        let earlier = c.log.parents[i].iter().map(|p| &c.log.events[*p].context);
        for (s, old) in earlier.flatten() {
            let Some(new) = cited.get(s) else { continue };
            let log = &self.checked(*s)?.log;
            let known = log.closure(new);
            for h in old {
                match log.index.get(h) {
                    Some(k) if known.has(*k) => {}
                    Some(_) => return denied("goes back behind what an earlier event cites"),
                    None => return unavailable(format!("access event {} is not here", h.to_hex())),
                }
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

    /// Whether the signer of `ev` could create a Space for its owner.
    /// `Unavailable` if the owning group is not here.
    pub fn check_creator(&self, ev: &CreateEvent) -> Result<()> {
        let ok = match ev.owner {
            None => true, // a group's founders sign for themselves
            Some(IdentityId::Key(k)) => ev.signer == k,
            Some(IdentityId::Group(g)) => {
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

    /// Whether `ev` was allowed on top of `before`, and by whose word.
    fn authorize(&self, id: SpaceId, before: &State, ev: &AccessEvent) -> Result<Source> {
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
        if let RuleOp::AdminRecover { .. } = ev.op {
            return match self.ancestor_admin(before.parent, &ev.signer, when)? {
                true => Ok(Source::Other {
                    parent: before.parent,
                    recover: true,
                }),
                false => denied("admin_recover needs an admin of an ancestor Space"),
            };
        }
        if self.role(id, &before.into(), &ev.signer, when)? != Some(Role::Admin) {
            return denied("the signer was not an admin");
        }
        let demotes = matches!(takes(before, &ev.op), Takes::Admin(_));
        let owner = key_owner(self.raw(&id)?.create);
        if before.explicit && demotes && before.admins() == 1 && owner.is_none() {
            return denied("cannot remove or demote the last admin");
        }
        match &ev.op {
            RuleOp::SetParent(Some(p)) if *p == id => {
                return denied("a Space cannot be its own parent");
            }
            RuleOp::SetEveryone { level, .. }
                if *level > Level::View && before.signing == SigningMode::Signed =>
            {
                return denied("Everyone can only view a signed Space");
            }
            _ => {}
        }
        Ok(match before.explicit {
            _ if self.owns(id, &ev.signer)? => Source::Owner,
            true => Source::List,
            false => Source::Other {
                parent: before.parent,
                recover: false,
            },
        })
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
    fn at(&self, id: SpaceId, heads: &[Hash]) -> Result<Rc<Past>> {
        let key = (id, heads.to_vec());
        if let Some(s) = self.past.borrow().get(&key) {
            return Ok(s.clone());
        }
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
        let void = self.settle(id, &c, &set, Void::none(&c.log), PAST)?;
        let s = Rc::new(Past {
            state: c.fold(&set, &void),
            void,
        });
        self.past.borrow_mut().insert(key, s.clone());
        Ok(s)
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

    /// Whether `id` is a personal Space of `key`.
    fn owns(&self, id: SpaceId, key: &PeerKey) -> Result<bool> {
        Ok(key_owner(self.raw(&id)?.create) == Some(*key))
    }

    /// `key`'s role in what a Space without its own list inherits from.
    fn inherited(
        &self,
        id: SpaceId,
        mut parent: Option<SpaceId>,
        key: &PeerKey,
        when: When,
    ) -> Result<Option<Role>> {
        if self.owns(id, key)? {
            return Ok(Some(Role::Admin));
        }
        let mut path = vec![id];
        let mut at = id;
        loop {
            let from = match (parent, self.raw(&at)?.create.owner) {
                (Some(p), _) => p,
                (None, Some(IdentityId::Key(k))) => return Ok((k == *key).then_some(Role::Admin)),
                (None, Some(IdentityId::Group(g))) => SpaceId(g),
                (None, None) => return Ok(None),
            };
            if path.contains(&from) || path.len() > MAX_RESOLUTION_DEPTH {
                return self.owner_role(id, key, when);
            }
            let other = match self.other(from, when) {
                Err(e) if is_circle(&e) => return self.owner_role(id, key, when),
                other => other?,
            };
            let policy = other.policy();
            if self.owns(from, key)? {
                return Ok(Some(Role::Admin));
            }
            if policy.own_list {
                return Ok(policy.members.get(key).map(|(r, _)| *r));
            }
            path.push(from);
            (at, parent) = (from, policy.parent);
        }
    }

    /// `key`'s role in the owner of `id`.
    fn owner_role(&self, id: SpaceId, key: &PeerKey, when: When) -> Result<Option<Role>> {
        match self.raw(&id)?.create.owner {
            Some(IdentityId::Key(k)) => Ok((k == *key).then_some(Role::Admin)),
            Some(IdentityId::Group(g)) => {
                let group = self.other(SpaceId(g), when)?;
                Ok(group.policy().members.get(key).map(|(r, _)| *r))
            }
            None => Ok(None),
        }
    }

    fn ancestor_admin(
        &self,
        mut parent: Option<SpaceId>,
        key: &PeerKey,
        when: When,
    ) -> Result<bool> {
        let mut path = Vec::new();
        while let Some(p) = parent
            && !path.contains(&p)
            && path.len() <= MAX_RESOLUTION_DEPTH
        {
            let other = match self.other(p, when) {
                Err(e) if is_circle(&e) => return Ok(false),
                other => other?,
            };
            let policy = other.policy();
            if self.role(p, &policy, key, when)? == Some(Role::Admin) {
                return Ok(true);
            }
            path.push(p);
            parent = policy.parent;
        }
        Ok(false)
    }

    /// Whether `key` could still change access under policy `p` of `id`, the
    /// way `source` says.
    fn keeps(
        &self,
        id: SpaceId,
        p: &Policy,
        key: &PeerKey,
        source: Source,
        when: When,
    ) -> Result<bool> {
        match source {
            Source::Other { recover: true, .. } => self.ancestor_admin(p.parent, key, when),
            _ => Ok(self.role(id, p, key, when)? == Some(Role::Admin)),
        }
    }

    /// The rank event `i` has by right of the key or Space its signer's
    /// authority came from: its place in this log is the signer's choice.
    fn upstream(&self, id: SpaceId, c: &Checked, i: usize, source: Source) -> Option<Rank> {
        let parent = match source {
            Source::List => return None,
            Source::Owner => return Some((0, 0)),
            Source::Other { parent, .. } => parent,
        };
        let (ranks, _) = self.basis(id, c, i, parent)?;
        ranks.get(&c.log.events[i].signer).copied()
    }

    /// The first member list above `id`, from `parent` on, as event `i`
    /// cites it, with the ranks there.
    fn basis(
        &self,
        id: SpaceId,
        c: &Checked,
        i: usize,
        parent: Option<SpaceId>,
    ) -> Option<(Ranks, Rc<Past>)> {
        let ev = c.log.events[i];
        let mut path = vec![id];
        let mut next = parent.or(group_of(c.raw.create));
        while let Some(s) = next
            && !path.contains(&s)
            && let Some(heads) = ev.context.get(&s)
            && let (Ok(from), Ok(past)) = (self.checked(s), self.at(s, heads))
        {
            if past.state.explicit {
                let live = from.log.closure(heads).minus(&past.void.all);
                let entry = |i| (NO_RANK.0, i);
                return Some((ranks(from.raw.create, &from.log, &live, &entry), past));
            }
            path.push(s);
            next = past.state.parent.or(group_of(from.raw.create));
        }
        None
    }

    /// The void events of the valid `set`, starting from `void`: what takes
    /// authority away, in order of the signers' seniority, each voiding what
    /// those it hits signed at the same time, other than such events that
    /// already stand.
    fn settle(&self, id: SpaceId, c: &Checked, set: &Bits, void: Void, mode: Mode) -> Result<Void> {
        let mut void = self.cascade(id, c, set, void, mode)?;
        let taking = set.iter().filter(|i| c.takes(*i) != Takes::Nothing);
        let mut taking: Vec<usize> = taking.collect();
        let mut standing = c.log.none();
        let mut sorted = false;
        while !taking.is_empty() {
            if !sorted {
                let source = |i: usize| match mode.now {
                    Some(now) => now.source.borrow()[i],
                    None => c.source(i),
                };
                let up = |i: usize| self.upstream(id, c, i, source(i));
                let entry = |i: usize| up(i).unwrap_or((NO_RANK.0, i));
                let live = set.minus(&void.all);
                taking.retain(|i| live.has(*i));
                let own = ranks(c.raw.create, &c.log, &live, &entry);
                let own = |i: &usize| own.get(&c.log.events[*i].signer).copied();
                taking.sort_by_cached_key(|i| {
                    let rank = up(*i).or_else(|| own(i)).unwrap_or(NO_RANK);
                    std::cmp::Reverse((rank, *i))
                });
                sorted = true;
            }
            let Some(r) = taking.pop() else { break };
            standing.set(r);
            let mut more = false;
            for i in self.hit(id, c, set, &void, &standing, r, mode)? {
                if !standing.has(i) && void.all.set(i) {
                    void.shut.set(i);
                    more = true;
                }
            }
            if more {
                void = self.cascade(id, c, set, void, mode)?;
                sorted = false; // what is void ranks no one
            }
        }
        Ok(void)
    }

    /// The events concurrent with `r` whose signers lost their authority by
    /// it.
    #[allow(clippy::too_many_arguments)]
    fn hit(
        &self,
        id: SpaceId,
        c: &Checked,
        set: &Bits,
        void: &Void,
        standing: &Bits,
        r: usize,
        mode: Mode,
    ) -> Result<Vec<usize>> {
        let by = &c.log.events[r].signer;
        let others = set.iter().filter(|i| c.log.concurrent(r, *i));
        if let Some(key) = c.demotes(r) {
            return Ok(others.filter(|i| c.log.events[*i].signer == key).collect());
        }
        let others: Vec<usize> = others.collect();
        let mut states = vec![c.fold(&c.log.closure([&c.log.ids[r]]), void)];
        let when = match mode.now {
            None => When::Cited(&c.log.events[r].context),
            Some(_) => {
                // Also by the present policy, without what is in question.
                let mut rest = void.clone();
                others.iter().filter(|i| !standing.has(**i)).for_each(|i| {
                    rest.all.set(*i);
                });
                states.push(c.fold(set, &rest));
                When::Now
            }
        };
        let moves = matches!(c.log.events[r].op, RuleOp::SetParent(_));
        let mut known: HashMap<(PeerKey, bool), bool> = HashMap::new();
        let mut out = Vec::new();
        for i in others {
            let source = match mode.now {
                Some(now) => now.source.borrow()[i],
                None => c.source(i),
            };
            let signer = &c.log.events[i].signer;
            let skip = match mode.now {
                Some(now) => now.stands.has(i),
                None => signer == by,
            };
            // A new parent does not touch the Space's own list.
            if skip || void.all.has(i) || moves && source == Source::List {
                continue;
            }
            let recover = matches!(source, Source::Other { recover: true, .. });
            let kept = match known.get(&(*signer, recover)) {
                Some(k) => *k,
                None => {
                    let mut kept = false;
                    for s in &states {
                        kept = kept
                            || match self.keeps(id, &s.into(), signer, source, when) {
                                Err(Error::Unavailable(_)) if c.trusted.has(i) => true,
                                // It does not cite that Space.
                                Err(Error::Denied(_)) => false,
                                kept => kept?,
                            };
                    }
                    known.insert((*signer, recover), kept);
                    kept
                }
            };
            if !kept {
                out.push(i);
            }
        }
        Ok(out)
    }

    /// Adds to `void` every event of `set` that was allowed only because of
    /// void ones. `lenient`: an event counts if its signer has authority
    /// now, even where a void event had given the Space its own list.
    fn cascade(
        &self,
        id: SpaceId,
        c: &Checked,
        set: &Bits,
        mut void: Void,
        mode: Mode,
    ) -> Result<Void> {
        if void.all.is_empty() {
            return Ok(void);
        }
        let mut after: States = vec![None; c.log.len()];
        for i in set.iter() {
            let before = c.before(i, &mut after, &void);
            let ev = c.log.events[i];
            if !void.all.has(i) {
                let ok = match self.authorize(id, &before, ev) {
                    Ok(source) => {
                        if let Some(now) = mode.now {
                            now.source.borrow_mut()[i] = source;
                        }
                        true
                    }
                    Err(Error::Unavailable(_)) => c.trusted.has(i),
                    Err(_) if mode.lenient => {
                        let now = self.inherited(id, before.parent, &ev.signer, When::Now);
                        now == Ok(Some(Role::Admin))
                    }
                    Err(_) => false,
                };
                if !ok {
                    void.all.set(i);
                }
            }
            after[i] = match void.all.has(i) {
                false => c.put(i, before),
                true if void.shut.has(i) && makes_private(ev) && !before.explicit => {
                    let mut s = Rc::unwrap_or_clone(before);
                    s.explicit = true;
                    Some(Rc::new(s))
                }
                true => Some(before),
            };
        }
        Ok(void)
    }

    /// Valid events whose signer lost, since, an authority this log does not
    /// decide: in another Space, or only by their device's removal.
    fn suspects(
        &self,
        id: SpaceId,
        c: &Checked,
        set: &Bits,
        source: &[Source],
    ) -> Result<(Bits, Bits)> {
        let (mut lost, mut gone) = (c.log.none(), c.log.none());
        for i in set.iter() {
            let ev = c.log.events[i];
            let still = match source[i] {
                Source::List | Source::Owner => Ok(true),
                Source::Other { parent, recover } => match recover {
                    true => self.ancestor_admin(parent, &ev.signer, When::Now),
                    false => self
                        .inherited(id, parent, &ev.signer, When::Now)
                        .map(|r| r == Some(Role::Admin)),
                },
            };
            let still = match still {
                Err(Error::Unavailable(_)) if c.trusted.has(i) => true,
                still => still?,
            };
            if !still {
                lost.set(i);
            } else if self.device_gone(&ev.signer, ev.device.as_ref()) {
                gone.set(i);
            }
        }
        Ok((lost, gone))
    }

    fn device_gone(&self, person: &PeerKey, device: Option<&PeerKey>) -> bool {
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

    /// The void events of the whole log `set`.
    fn void(&self, id: SpaceId, c: &Checked, set: &Bits) -> Result<Void> {
        let (mut lost, mut gone) = self.suspects(id, c, set, &c.source.borrow())?;
        loop {
            let mut stands = self.listed_on_removal(id, c, &gone);
            let source = RefCell::new(Vec::new());
            let settle = |stands: &Bits, lenient: bool| {
                source.replace(c.source.borrow().clone());
                let mut open = Void {
                    all: lost.clone(),
                    shut: lost.clone(),
                };
                open.all.union(&gone);
                let now = Some(Now {
                    stands,
                    source: &source,
                });
                self.settle(id, c, set, open.minus(stands), Mode { lenient, now })
            };
            // Events with authority show the age of what they list or build
            // on; that may free more such events.
            loop {
                let unclean = settle(&stands, true)?;
                if unclean.all.is_empty() {
                    return Ok(unclean);
                }
                let live = set.minus(&unclean.all);
                let parent = c.fold(set, &unclean).parent.or(group_of(c.raw.create));
                let mut seen = self.seen(id, &self.chain(id, parent, true).0)?;
                let own = c.seen(live.iter());
                seen.extend(own.iter().filter(|(s, _)| *s == id).map(|(_, h)| *h));
                let mut more = c.log.closure(&seen);
                live.iter().for_each(|i| more.union(&c.log.anc[i]));
                more.union(&stands);
                if more == stands {
                    break;
                }
                stands = more;
            }
            let void = settle(&stands, false)?;
            // Without the void events some may owe their authority to
            // another Space than they claimed.
            let live = set.minus(&void.all).minus(&stands);
            let (l, g) = self.suspects(id, c, &live, &source.borrow())?;
            let before = (lost.clone(), gone.clone());
            lost.union(&l);
            gone.union(&g);
            if before == (lost.clone(), gone.clone()) {
                return Ok(void);
            }
        }
    }

    /// Of the events of removed devices, those that a removal of the device
    /// lists.
    fn listed_on_removal(&self, id: SpaceId, c: &Checked, gone: &Bits) -> Bits {
        let mut out = c.log.none();
        for i in gone.iter() {
            let ev = c.log.events[i];
            let device = ev.device.iter();
            let seen = device.flat_map(|d| self.world.devices().seen(&ev.signer, d, &id));
            if c.log.closure(&seen.collect::<Vec<_>>()).has(i) {
                out.set(i);
            }
        }
        out
    }

    /// The current policy of `id`. `Unavailable` while an event cannot be
    /// checked, or lacks an ancestor.
    pub fn now(&self, id: SpaceId) -> Result<Arc<EvaluatedSpace>> {
        let top = self.busy.borrow().is_empty();
        if let Some((e, anywhere)) = self.lock().get(&id)
            && (*anywhere || top)
        {
            return Ok(e.clone());
        }
        if self.busy.borrow().contains(&id) {
            *self.cycle.borrow_mut() = true;
            return invalid(CIRCLE);
        }
        if let Some(e) = self.provisional.borrow().get(&id) {
            return Ok(e.clone());
        }
        self.busy.borrow_mut().push(id);
        let r = self.evaluate(id).map(Arc::new);
        self.busy.borrow_mut().pop();
        let circle = *self.cycle.borrow();
        if top {
            *self.cycle.borrow_mut() = false;
            self.provisional.borrow_mut().clear();
        }
        let r = r?;
        match top || !circle {
            true => {
                self.lock().insert(id, (r.clone(), !circle));
            }
            false => {
                self.provisional.borrow_mut().insert(id, r.clone());
            }
        }
        Ok(r)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Policies> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn evaluate(&self, id: SpaceId) -> Result<EvaluatedSpace> {
        let c = self.checked(id)?;
        match self.check_creator(c.raw.create) {
            Ok(()) | Err(Error::Unavailable(_)) => {}
            Err(e) => return Err(e),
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
        let void = self.void(id, &c, &valid)?;
        let s = c.fold(&valid, &void);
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
        let seen = c.seen(live.iter().copied());
        let is_group = c.raw.create.is_group;
        // Only an admitted peer vouches for being in scope, so in a signed
        // Space, where edits travel by signature, Everyone never writes.
        let most = match s.signing {
            SigningMode::Signed => Level::View,
            SigningMode::Anonymous => Level::Edit,
        };
        Ok(EvaluatedSpace {
            id,
            owner: match c.raw.create.owner {
                Some(o) if !is_group => o,
                _ => IdentityId::Group(id.0),
            },
            is_group,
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
            audit,
            heads: ids(c.log.maximal(&live)),
            void_events: ids(void.all.iter().collect()),
            valid_events: ids(valid.iter().collect()),
            rejected_events: rejected,
            seen,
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

    /// What an event or snapshot in `id` cites of other Spaces.
    pub fn context(&self, id: SpaceId, all: bool, guests: bool) -> Result<Heads> {
        Ok(self.cite(self.authorities(id, all, guests)?))
    }

    /// What moving `id` under `parent` cites: also who has rights there.
    pub fn move_context(&self, id: SpaceId, parent: SpaceId) -> Result<Heads> {
        let mut from = self.authorities(id, true, false)?;
        from.extend(self.chain(id, Some(parent), true).0);
        Ok(self.cite(from))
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
            a.oversee_only = self.ancestor_admin(e.parent, person, When::Now) == Ok(true);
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
        // It knows every access event its parents knew. Void ones it leaves
        // out: a removed admin would decide what everyone must cite.
        let c = self.checked(id)?;
        let mut behind = c.log.none();
        for p in &rec.parents {
            let Some(p) = known.get(p) else {
                return unavailable(format!("snapshot {} is not here", p.to_hex()));
            };
            behind.union(&c.log.closure(&p.access_heads));
        }
        let behind = behind.minus(&c.log.closure(&rec.access_heads));
        if !behind.is_empty() {
            let void = &self.now(id)?.void_events;
            if behind.iter().any(|i| !void.contains(&c.log.ids[i])) {
                return denied("a snapshot cannot go back behind its parents' access state");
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
