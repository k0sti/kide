//! Device lists: which keys act for a person. A list is one line of records
//! signed by the person's own key, copied into every Space the person can
//! open (`.kide-space/devices/<person>/<hash>.event`), so peers check it
//! offline. A removed key never comes back; its device makes a new one.

use crate::crypto::{Signer, device_of, domain_digest, verify_sig};
use crate::error::{Result, corrupt, denied, invalid};
use crate::format::{
    decode_heads, encode_heads, expect_kv, next_value, parse_signed_lines, parse_u64,
};
use crate::npub::{decode_npub, encode_npub};
use crate::types::{Heads, Level};
use kide::auth::PeerKey;
use kide::hash::{Hash, from_hex, h, to_hex};
use std::collections::{BTreeMap, BTreeSet};

/// The most records of one person.
pub const MAX_RECORDS: usize = 1024;

/// The largest record of a device list.
pub const MAX_RECORD_BYTES: usize = 256 << 10;

/// The most a device may do with its person's rights.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeviceScope {
    Read,
    #[default]
    Write,
    /// May also change access.
    Admin,
}

impl DeviceScope {
    pub fn level(self) -> Level {
        match self {
            DeviceScope::Read => Level::View,
            DeviceScope::Write => Level::Edit,
            DeviceScope::Admin => Level::Admin,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            DeviceScope::Read => "read",
            DeviceScope::Write => "write",
            DeviceScope::Admin => "admin",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceOp {
    Add {
        /// The key the device's FIPS daemon holds, if it has one.
        fips: Option<PeerKey>,
        scope: DeviceScope,
        /// The device's signature that it belongs to the person.
        accept: [u8; 64],
    },
    Remove {
        /// What the device had signed that still counts.
        seen: Heads,
    },
}

/// One signed record of a person's device list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    pub person: PeerKey,
    pub device: PeerKey,
    pub op: DeviceOp,
    /// From 1, one more than the record `prev`.
    pub seq: u64,
    pub prev: Option<Hash>,
    pub at: u64,
    pub sig: [u8; 64],
}

fn accept_digest(
    person: &PeerKey,
    device: &PeerKey,
    fips: Option<&PeerKey>,
    scope: DeviceScope,
) -> Result<Hash> {
    let fips = fips.map_or("none".into(), encode_npub);
    let (person, device) = (encode_npub(person), encode_npub(device));
    let text = format!("{person}\n{device}\n{fips}\n{}\n", scope.as_str());
    domain_digest("device_accept", text.as_bytes())
}

/// A device's agreement to act for `person`, for `DeviceOp::Add`.
pub fn accept(
    person: &PeerKey,
    fips: Option<PeerKey>,
    scope: DeviceScope,
    device: &dyn Signer,
) -> Result<[u8; 64]> {
    let digest = accept_digest(person, &device.public_key(), fips.as_ref(), scope)?;
    device.sign(&digest)
}

impl DeviceRecord {
    pub fn sign(
        device: PeerKey,
        op: DeviceOp,
        last: Option<(u64, Hash)>,
        at: u64,
        person: &dyn Signer,
    ) -> Result<(DeviceRecord, Vec<u8>, Hash)> {
        if device_of(person).is_some() {
            return denied("only the person's own key changes their device list");
        }
        let mut r = DeviceRecord {
            person: person.public_key(),
            device,
            op,
            seq: last.map_or(1, |(n, _)| n + 1),
            prev: last.map(|(_, id)| id),
            at,
            sig: [0; 64],
        };
        r.check()?;
        r.sig = person.sign(&domain_digest("device", r.body().as_bytes())?)?;
        let bytes = r.encode();
        let id = h(&bytes);
        Ok((r, bytes, id))
    }

    fn check(&self) -> Result<()> {
        if self.device == self.person {
            return invalid("a person's own key is not a device");
        }
        if (self.seq == 1) != self.prev.is_none() || self.seq == 0 {
            return invalid("a device list starts at 1, without a previous record");
        }
        if let DeviceOp::Add {
            fips,
            scope,
            accept,
        } = &self.op
        {
            let digest = accept_digest(&self.person, &self.device, fips.as_ref(), *scope)?;
            if !verify_sig(&self.device, &digest, accept) {
                return invalid("the device did not agree to belong to this person");
            }
        }
        Ok(())
    }

    fn body(&self) -> String {
        let mut s = String::from("v = 3\n");
        let kind = match self.op {
            DeviceOp::Add { .. } => "device_add",
            DeviceOp::Remove { .. } => "device_remove",
        };
        s.push_str(&format!("kind = {kind}\n"));
        s.push_str(&format!("person = {}\n", encode_npub(&self.person)));
        s.push_str(&format!("device = {}\n", encode_npub(&self.device)));
        match &self.op {
            DeviceOp::Add {
                fips,
                scope,
                accept,
            } => {
                let fips = fips.as_ref().map_or("none".into(), encode_npub);
                s.push_str(&format!("fips = {fips}\nscope = {}\n", scope.as_str()));
                s.push_str(&format!("device_sig = {}\n", to_hex(accept)));
            }
            DeviceOp::Remove { seen } => encode_heads(&mut s, "seen", seen),
        }
        let prev = self.prev.map_or("none".into(), |p| p.to_hex());
        s.push_str(&format!(
            "seq = {}\nprev = {prev}\nat = {}\n",
            self.seq, self.at
        ));
        s
    }

    pub fn encode(&self) -> Vec<u8> {
        format!("{}sig = {}\n", self.body(), to_hex(&self.sig)).into_bytes()
    }

    pub fn decode_verified(bytes: &[u8]) -> Result<DeviceRecord> {
        if bytes.len() > MAX_RECORD_BYTES {
            return invalid("the device record is too large");
        }
        let (lines, body, sig) = parse_signed_lines(bytes)?;
        let mut i = 0;
        expect_kv(&lines, &mut i, "v", "3")?;
        let kind = next_value(&lines, &mut i, "kind")?;
        let person = decode_npub(next_value(&lines, &mut i, "person")?)?;
        let device = decode_npub(next_value(&lines, &mut i, "device")?)?;
        let op = match kind {
            "device_add" => {
                let fips = match next_value(&lines, &mut i, "fips")? {
                    "none" => None,
                    key => Some(decode_npub(key)?),
                };
                let scope = match next_value(&lines, &mut i, "scope")? {
                    "read" => DeviceScope::Read,
                    "write" => DeviceScope::Write,
                    "admin" => DeviceScope::Admin,
                    other => return invalid(format!("unknown device scope {other:?}")),
                };
                let Ok(accept) = from_hex(next_value(&lines, &mut i, "device_sig")?)?.try_into()
                else {
                    return invalid("a device signature has 64 bytes");
                };
                DeviceOp::Add {
                    fips,
                    scope,
                    accept,
                }
            }
            "device_remove" => DeviceOp::Remove {
                seen: decode_heads(&lines, &mut i, "seen")?,
            },
            other => return invalid(format!("unexpected device record {other:?}")),
        };
        let seq = parse_u64(next_value(&lines, &mut i, "seq")?, "seq")?;
        let prev = match next_value(&lines, &mut i, "prev")? {
            "none" => None,
            id => Some(Hash::from_hex(id)?),
        };
        let at = parse_u64(next_value(&lines, &mut i, "at")?, "at")?;
        let r = DeviceRecord {
            person,
            device,
            op,
            seq,
            prev,
            at,
            sig,
        };
        if i != lines.len() || r.encode() != bytes {
            return corrupt("non-canonical device record");
        }
        if !verify_sig(&person, &domain_digest("device", body.as_bytes())?, &sig) {
            return corrupt("invalid signature on device record");
        }
        r.check()?;
        Ok(r)
    }
}

/// What a person's list says of one device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub fips: Option<PeerKey>,
    pub scope: DeviceScope,
    pub removed: bool,
}

/// A person's list, as far as it is known.
#[derive(Clone, Debug, Default)]
pub struct DeviceList {
    records: BTreeMap<Hash, DeviceRecord>,
    /// Records from disk whose predecessor is not here yet. Of these only
    /// removals count.
    waiting: BTreeMap<Hash, DeviceRecord>,
    pub devices: BTreeMap<PeerKey, Device>,
    /// Two records claim one place: the key was misused, or restored from an
    /// old copy. No device added from there on counts; every removal does.
    pub forked: bool,
    last: Option<(u64, Hash)>,
}

impl DeviceList {
    fn rebuild(&mut self) {
        let mut places: BTreeMap<u64, Vec<(&Hash, &DeviceRecord)>> = BTreeMap::new();
        for (id, r) in &self.records {
            places.entry(r.seq).or_default().push((id, r));
        }
        (self.forked, self.last) = (false, None);
        self.devices.clear();
        let mut gone = BTreeSet::new();
        let mut added: BTreeMap<PeerKey, Device> = BTreeMap::new();
        for (seq, here) in &places {
            self.forked |= here.len() > 1;
            for (id, r) in here {
                match &r.op {
                    DeviceOp::Remove { .. } => {
                        gone.insert(r.device);
                    }
                    DeviceOp::Add { fips, scope, .. } if !self.forked => {
                        // The first addition stands: a key is added once.
                        added.entry(r.device).or_insert(Device {
                            fips: *fips,
                            scope: *scope,
                            removed: false,
                        });
                    }
                    DeviceOp::Add { .. } => {}
                }
                self.last = Some((*seq, **id));
            }
        }
        for r in self.waiting.values() {
            if let DeviceOp::Remove { .. } = r.op {
                gone.insert(r.device);
            }
        }
        for (key, d) in &mut added {
            d.removed = gone.contains(key);
        }
        self.devices = added;
    }
}

/// Every device list this peer holds.
#[derive(Clone, Debug, Default)]
pub struct Devices {
    lists: BTreeMap<PeerKey, DeviceList>,
}

impl Devices {
    /// Adds a record whose predecessor is known; whether it is new.
    pub fn insert(&mut self, id: Hash, r: DeviceRecord) -> Result<bool> {
        let list = self.lists.entry(r.person).or_default();
        if list.records.contains_key(&id) {
            return Ok(false);
        }
        if let Some(prev) = &r.prev {
            match list.records.get(prev) {
                None => {
                    return Err(crate::error::Error::Unavailable(format!(
                        "device record {} before {}",
                        prev.to_hex(),
                        id.to_hex()
                    )));
                }
                Some(p) if p.seq + 1 != r.seq => {
                    return invalid("a device record's number does not follow the previous one");
                }
                Some(_) => {}
            }
        }
        if list.records.len() >= MAX_RECORDS {
            return invalid("too many device records");
        }
        list.waiting.remove(&id);
        list.records.insert(id, r);
        let waiting = std::mem::take(&mut list.waiting).into_iter();
        let (next, waiting): (BTreeMap<_, _>, _) = waiting.partition(|(_, r)| r.prev == Some(id));
        list.waiting = waiting;
        list.rebuild();
        for (id, r) in next {
            // One that does not fit after all is dropped.
            let _ = self.insert(id, r);
        }
        Ok(true)
    }

    /// `insert` for a record from disk: one whose predecessor is not here
    /// waits for it.
    pub fn insert_or_wait(&mut self, id: Hash, r: DeviceRecord) -> Result<bool> {
        match self.insert(id, r.clone()) {
            Err(crate::error::Error::Unavailable(_)) => {
                let list = self.lists.entry(r.person).or_default();
                if list.waiting.len() >= MAX_RECORDS {
                    return invalid("too many device records");
                }
                list.waiting.insert(id, r);
                list.rebuild();
                Ok(true)
            }
            r => r,
        }
    }

    /// Drops the records `ids` of `person`, the last of their list.
    pub fn forget(&mut self, person: &PeerKey, ids: &BTreeSet<Hash>) {
        if let Some(list) = self.lists.get_mut(person) {
            list.records.retain(|id, _| !ids.contains(id));
            list.rebuild();
            if list.records.is_empty() && list.waiting.is_empty() {
                self.lists.remove(person);
            }
        }
    }

    pub fn list(&self, person: &PeerKey) -> Option<&DeviceList> {
        self.lists.get(person)
    }

    pub fn persons(&self) -> impl Iterator<Item = &PeerKey> {
        self.lists.keys()
    }

    /// Every record of `person`, encoded.
    pub fn export(&self, person: &PeerKey) -> BTreeMap<Hash, Vec<u8>> {
        let records = self.lists.get(person).map(|l| &l.records);
        let records = records.into_iter().flatten();
        records.map(|(id, r)| (*id, r.encode())).collect()
    }

    /// The record `person`'s next one follows.
    pub fn last(&self, person: &PeerKey) -> Option<(u64, Hash)> {
        self.lists.get(person)?.last
    }

    /// The scope `person` ever gave the device `key`. Unlike `of` it never
    /// shrinks, so what it signed stays checkable whatever comes later.
    pub fn listed(&self, person: &PeerKey, key: &PeerKey) -> Option<DeviceScope> {
        let records = self.lists.get(person)?.records.values();
        let scopes = records.filter_map(|r| match r.op {
            DeviceOp::Add { scope, .. } if r.device == *key => Some(scope),
            _ => None,
        });
        scopes.max()
    }

    /// The device `key` on `person`'s list. Who else claims the key does not
    /// matter to what it signed for this person.
    pub fn of(&self, person: &PeerKey, key: &PeerKey) -> Option<&Device> {
        self.lists.get(person)?.devices.get(key)
    }

    /// The person `key` acts for now, and its device; `None` if two people
    /// claim the key.
    pub fn owner(&self, key: &PeerKey) -> Option<(&PeerKey, &Device)> {
        let mut found = self
            .lists
            .iter()
            .filter_map(|(p, l)| Some((p, l.devices.get(key)?)));
        let one = found.next()?;
        found.next().is_none().then_some(one)
    }

    /// What the removals of `person`'s device `key` let stand in `space`.
    pub fn seen(
        &self,
        person: &PeerKey,
        key: &PeerKey,
        space: &crate::types::SpaceId,
    ) -> Vec<Hash> {
        let Some(list) = self.lists.get(person) else {
            return Vec::new();
        };
        let records = list.records.values().chain(list.waiting.values());
        records
            .filter(|r| r.device == *key)
            .filter_map(|r| match &r.op {
                DeviceOp::Remove { seen } => seen.get(space),
                DeviceOp::Add { .. } => None,
            })
            .flatten()
            .copied()
            .collect()
    }
}
