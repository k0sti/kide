//! The policy an access log adds up to. `apply` puts one event on top of a
//! state that holds all its ancestors; `fold` settles concurrent events:
//! removal beats addition and less access beats more.

use crate::format::{AccessEvent, CreateEvent};
use crate::log::{Bits, Log};
use crate::sync::narrower_sync_mode;
use crate::types::{
    Level, NameBinding, Role, RuleOp, SigningMode, SpaceId, Subject, SyncMode, SyncPolicy,
};
use kide::auth::PeerKey;
use kide::hash::Hash;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

pub(crate) type Members = BTreeMap<PeerKey, (Role, BTreeMap<String, String>)>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct State {
    /// The Space has its own member list; always so for a group.
    pub explicit: bool,
    pub members: Rc<Members>,
    pub guests: BTreeMap<Subject, (Level, BTreeSet<String>)>,
    pub everyone: (Level, BTreeSet<String>),
    pub public_read: bool,
    pub signing: SigningMode,
    pub parent: Option<SpaceId>,
    pub sync: SyncPolicy,
    pub name: Option<NameBinding>,
    pub app_meta: BTreeMap<String, String>,
    /// Held snapshots an admin approved.
    pub approved: BTreeSet<Hash>,
}

impl State {
    pub fn founding(create: &CreateEvent) -> State {
        let admin = |k: &PeerKey| (*k, (Role::Admin, BTreeMap::new()));
        State {
            explicit: create.is_group,
            members: Rc::new(create.admins.iter().map(admin).collect()),
            guests: BTreeMap::new(),
            everyone: (Level::None, BTreeSet::new()),
            public_read: false,
            signing: SigningMode::Signed,
            parent: create.parent,
            sync: SyncPolicy::default(),
            name: None,
            app_meta: BTreeMap::new(),
            approved: BTreeSet::new(),
        }
    }

    pub fn is_admin(&self, key: &PeerKey) -> bool {
        self.members
            .get(key)
            .is_some_and(|(r, _)| *r == Role::Admin)
    }

    pub fn admins(&self) -> usize {
        let admin = |(r, _): &&(Role, BTreeMap<String, String>)| *r == Role::Admin;
        self.members.values().filter(admin).count()
    }

    /// `ev` on top of a state that holds all its ancestors and nothing else.
    pub fn apply(&mut self, create: &CreateEvent, id: Hash, ev: &AccessEvent) {
        let plain = |r: Role| (r, BTreeMap::new());
        match &ev.op {
            RuleOp::SetAccessMode { explicit } => {
                self.explicit = *explicit || create.is_group;
                if *explicit {
                    Rc::make_mut(&mut self.members).insert(ev.signer, plain(Role::Admin));
                }
            }
            RuleOp::AdminRecover { .. } => {
                Rc::make_mut(&mut self.members).insert(ev.signer, plain(Role::Admin));
            }
            RuleOp::MemberAdd { key, role, meta } => {
                Rc::make_mut(&mut self.members).insert(*key, (*role, meta.clone()));
            }
            RuleOp::RoleSet { key, role } => {
                Rc::make_mut(&mut self.members).insert(*key, plain(*role));
            }
            RuleOp::MemberRemove { key } => {
                Rc::make_mut(&mut self.members).remove(key);
            }
            RuleOp::GuestSet {
                subject,
                level,
                app_caps,
            } => {
                self.guests.insert(*subject, (*level, app_caps.clone()));
            }
            RuleOp::GuestRemove { subject } => {
                self.guests.remove(subject);
            }
            RuleOp::SetEveryone { level, app_caps } => self.everyone = (*level, app_caps.clone()),
            RuleOp::SetPublic { read_only } => self.public_read = *read_only,
            RuleOp::SetSigningMode(m) => self.signing = *m,
            RuleOp::SetParent(p) => self.parent = *p,
            RuleOp::SetSyncPolicy(p) => self.sync = p.clone(),
            RuleOp::NameClaim { .. } => self.name = binding(id, ev),
            RuleOp::SetAppMeta { key, value } => match value {
                Some(v) => {
                    self.app_meta.insert(key.clone(), v.clone());
                }
                None => {
                    self.app_meta.remove(key);
                }
            },
            RuleOp::SnapshotApprove { snapshot } => {
                self.approved.insert(*snapshot);
            }
        }
    }
}

fn binding(id: Hash, ev: &AccessEvent) -> Option<NameBinding> {
    let RuleOp::NameClaim {
        name,
        previous,
        grace_until,
    } = &ev.op
    else {
        return None;
    };
    Some(NameBinding {
        name: name.clone(),
        previous: previous.clone(),
        grace_until: *grace_until,
        at: ev.at,
        event: id,
    })
}

/// What an event decides; concurrent events on one register compete.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Register<'a> {
    Mode,
    Member(PeerKey),
    Guest(Subject),
    Everyone,
    Public,
    Signing,
    Parent,
    Sync,
    Name,
    Meta(&'a str),
    Approve,
}

/// The registers of `ev`: its own, and the signer's membership where the
/// event makes its signer an admin.
fn registers(ev: &AccessEvent) -> (Register<'_>, Option<Register<'_>>) {
    let r = match &ev.op {
        RuleOp::SetAccessMode { explicit } => {
            let grant = explicit.then_some(Register::Member(ev.signer));
            return (Register::Mode, grant);
        }
        RuleOp::AdminRecover { .. } => Register::Member(ev.signer),
        RuleOp::MemberAdd { key, .. }
        | RuleOp::RoleSet { key, .. }
        | RuleOp::MemberRemove { key } => Register::Member(*key),
        RuleOp::GuestSet { subject, .. } | RuleOp::GuestRemove { subject } => {
            Register::Guest(*subject)
        }
        RuleOp::SetEveryone { .. } => Register::Everyone,
        RuleOp::SetPublic { .. } => Register::Public,
        RuleOp::SetSigningMode(_) => Register::Signing,
        RuleOp::SetParent(_) => Register::Parent,
        RuleOp::SetSyncPolicy(_) => Register::Sync,
        RuleOp::NameClaim { .. } => Register::Name,
        RuleOp::SetAppMeta { key, .. } => Register::Meta(key),
        RuleOp::SnapshotApprove { .. } => Register::Approve,
    };
    (r, None)
}

/// Valid events without effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Void {
    pub all: Bits,
    /// Those whose switch to an own member list still keeps the Space
    /// private: a person signed it who had the right once. Not one by a
    /// removed device or on the strength of void events: those can be made
    /// anew after every repair, to lock everyone out.
    pub shut: Bits,
}

impl Void {
    pub fn none(log: &Log) -> Void {
        Void {
            all: log.none(),
            shut: log.none(),
        }
    }

    pub fn minus(&self, stands: &Bits) -> Void {
        Void {
            all: self.all.minus(stands),
            shut: self.shut.minus(stands),
        }
    }
}

/// The state of the causally closed `set`, leaving out the events in `void`.
/// A void switch to an own member list (`Void::shut`) still keeps the Space
/// private, until an admin sets the mode again. A list left with no admin is
/// not repaired here (`dag` does that).
pub(crate) fn fold(create: &CreateEvent, log: &Log, set: &Bits, void: &Void) -> State {
    let mut s = State::founding(create);
    let mut by: HashMap<Register, Vec<usize>> = HashMap::new();
    for i in set.iter().filter(|i| !void.all.has(*i)) {
        let (a, b) = registers(log.events[i]);
        by.entry(a).or_default().push(i);
        if let Some(b) = b {
            by.entry(b).or_default().push(i);
        }
    }
    for (r, all) in &by {
        let top = log.maximal(all);
        settle(&mut s, create, log, r, &top);
        if matches!(r, Register::Approve) {
            for i in all {
                s.apply(create, log.ids[*i], log.events[*i]);
            }
        }
    }
    let modes = by.get(&Register::Mode).map_or(&[][..], |v| v);
    s.explicit |= set
        .iter()
        .filter(|i| void.shut.has(*i))
        .any(|i| makes_private(log.events[i]) && modes.iter().all(|m| log.anc[i].has(*m)));
    s
}

pub(crate) fn makes_private(ev: &AccessEvent) -> bool {
    matches!(ev.op, RuleOp::SetAccessMode { explicit: true })
}

fn less(a: &BTreeSet<String>, b: &BTreeSet<String>) -> BTreeSet<String> {
    a.intersection(b).cloned().collect()
}

/// Settles one register from its latest events `top`.
fn settle(s: &mut State, create: &CreateEvent, log: &Log, r: &Register, top: &[usize]) {
    let ops = || top.iter().map(|i| &log.events[*i].op);
    let newest = || {
        let i = top
            .iter()
            .max_by_key(|i| (log.events[**i].at, log.ids[**i]));
        i.map(|i| (log.ids[*i], log.events[*i]))
    };
    match r {
        Register::Mode => {
            let own = ops().any(|o| matches!(o, RuleOp::SetAccessMode { explicit: true }));
            s.explicit = own || create.is_group;
        }
        Register::Member(key) => {
            let members = Rc::make_mut(&mut s.members);
            members.remove(key);
            if ops().any(|o| matches!(o, RuleOp::MemberRemove { .. })) {
                return;
            }
            let mut role = Role::Admin;
            let mut meta: BTreeMap<String, String> = BTreeMap::new();
            for o in ops() {
                match o {
                    RuleOp::MemberAdd {
                        role: r, meta: m, ..
                    } => {
                        role = role.min(*r);
                        for (k, v) in m {
                            meta.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                    RuleOp::RoleSet { role: r, .. } => role = role.min(*r),
                    _ => {}
                }
            }
            members.insert(*key, (role, meta));
        }
        Register::Guest(subject) => {
            let mut grant: Option<(Level, BTreeSet<String>)> = None;
            for o in ops() {
                let RuleOp::GuestSet {
                    level, app_caps, ..
                } = o
                else {
                    return; // a removal
                };
                grant = Some(match grant {
                    None => (*level, app_caps.clone()),
                    Some((l, c)) => (l.min(*level), less(&c, app_caps)),
                });
            }
            s.guests.extend(grant.map(|g| (*subject, g)));
        }
        Register::Everyone => {
            let mut grant: Option<(Level, BTreeSet<String>)> = None;
            for o in ops() {
                if let RuleOp::SetEveryone { level, app_caps } = o {
                    grant = Some(match grant {
                        None => (*level, app_caps.clone()),
                        Some((l, c)) => (l.min(*level), less(&c, app_caps)),
                    });
                }
            }
            s.everyone = grant.unwrap_or_default();
        }
        Register::Public => {
            s.public_read = ops().all(|o| matches!(o, RuleOp::SetPublic { read_only: true }));
        }
        Register::Signing => {
            let signed = |o: &RuleOp| matches!(o, RuleOp::SetSigningMode(SigningMode::Signed));
            s.signing = match ops().any(signed) {
                true => SigningMode::Signed,
                false => SigningMode::Anonymous,
            };
        }
        Register::Parent => {
            if let Some((_, ev)) = newest()
                && let RuleOp::SetParent(p) = ev.op
            {
                s.parent = p;
            }
        }
        Register::Sync => {
            let mut sorted = top.to_vec();
            sorted.sort_by_key(|i| (log.events[*i].at, log.ids[*i]));
            let mut out = SyncPolicy {
                mode: SyncMode::All,
                members_only: false,
                rules: Vec::new(),
            };
            for i in sorted {
                if let RuleOp::SetSyncPolicy(p) = &log.events[i].op {
                    out.mode = narrower_sync_mode(out.mode, p.mode);
                    out.members_only |= p.members_only;
                    out.rules.extend(p.rules.iter().cloned());
                }
            }
            s.sync = out;
        }
        Register::Name => s.name = newest().and_then(|(id, ev)| binding(id, ev)),
        Register::Meta(key) => {
            let first = top.iter().min_by_key(|i| log.ids[**i]);
            let removed = ops().any(|o| matches!(o, RuleOp::SetAppMeta { value: None, .. }));
            if let Some(i) = first
                && !removed
                && let RuleOp::SetAppMeta { value: Some(v), .. } = &log.events[*i].op
            {
                s.app_meta.insert(key.to_string(), v.clone());
            }
        }
        Register::Approve => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KeySigner, Signer};
    use crate::types::{IdentityId, SyncRule};
    use kide::hash::h;

    /// On a log without concurrency, one event at a time gives what settling
    /// the whole log gives.
    #[test]
    fn applying_equals_folding() {
        let keys: Vec<KeySigner> = (1..4u8)
            .map(|n| KeySigner::from_bytes(&h(&[n]).0).unwrap())
            .collect();
        let a = keys[0].public_key();
        let (create, _, id) = CreateEvent::sign_space(
            IdentityId::Key(a),
            None,
            Default::default(),
            [0; 16],
            1,
            &keys[0],
        )
        .unwrap();
        let mut x = 5u32;
        let mut next = |n: u32| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 16) % n
        };
        let mut all = BTreeMap::new();
        let mut head = Vec::new();
        let mut state = State::founding(&create);
        for at in 0..150u64 {
            let by = &keys[next(3) as usize];
            let key = keys[next(3) as usize].public_key();
            let role = [Role::Viewer, Role::Editor, Role::Admin][next(3) as usize];
            let level = [Level::View, Level::Edit][next(2) as usize];
            let caps = BTreeSet::from([format!("c{}", next(3))]);
            let subject = Subject::Identity(IdentityId::Key(key));
            let flag = next(2) == 0;
            let op = match next(16) {
                0 => RuleOp::SetAccessMode { explicit: flag },
                1 | 2 => RuleOp::MemberAdd {
                    key,
                    role,
                    meta: BTreeMap::from([("m".into(), format!("{at}"))]),
                },
                3 => RuleOp::MemberRemove { key },
                4 => RuleOp::RoleSet { key, role },
                5 => RuleOp::GuestSet {
                    subject,
                    level,
                    app_caps: caps,
                },
                6 => RuleOp::GuestRemove { subject },
                7 => RuleOp::SetEveryone {
                    level,
                    app_caps: caps,
                },
                8 => RuleOp::SetPublic { read_only: flag },
                9 => RuleOp::SetSigningMode(match flag {
                    true => SigningMode::Signed,
                    false => SigningMode::Anonymous,
                }),
                10 => RuleOp::SetParent(flag.then_some(SpaceId(h(&[at as u8])))),
                11 => RuleOp::SetSyncPolicy(SyncPolicy {
                    mode: SyncMode::Small { max_bytes: at },
                    members_only: flag,
                    rules: vec![SyncRule {
                        include: flag,
                        pattern: format!("p{at}"),
                    }],
                }),
                12 => RuleOp::NameClaim {
                    name: format!("n{at}"),
                    previous: None,
                    grace_until: None,
                },
                13 => RuleOp::AdminRecover { reason: "r".into() },
                14 => RuleOp::SetAppMeta {
                    key: "k".into(),
                    value: flag.then(|| format!("{at}")),
                },
                _ => RuleOp::SnapshotApprove {
                    snapshot: h(&[at as u8]),
                },
            };
            let (ev, _, x) = AccessEvent::sign(id, head, at, op, by).unwrap();
            state.apply(&create, x, &ev);
            all.insert(x, ev);
            head = vec![x];
            let log = Log::build(id, &all);
            let whole = fold(&create, &log, &log.closure(&head), &Void::none(&log));
            assert_eq!(state, whole, "after {at}");
        }
    }
}
