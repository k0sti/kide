//! A snapshot (§5.10): an immutable statement that a tree is meant, with
//! the snapshots it follows, a label and a message. Its id is the hash of
//! its bytes. A signature is over the id of the Nostr event (NIP-01) made
//! of the same fields, so any Nostr signer can sign one.

use super::MAX;
use crate::auth::PeerKey;
use crate::error::{Result, invalid};
use crate::hash::{Hash, h, to_hex};
use k256::schnorr::{Signature, VerifyingKey};

/// What every snapshot starts with. A tree chunk starts with one zero byte
/// and a manifest chunk with none, so the three are never confused.
const MAGIC: &[u8] = b"\0\0kide-snapshot";
/// The kind of a snapshot's Nostr event.
pub const EVENT_KIND: u32 = 4911;
/// The most parents of a snapshot.
pub const MAX_PARENTS: usize = 16;
/// The most credits of a snapshot.
pub const MAX_CREDITS: usize = 16;
/// The longest label or role.
const MAX_LABEL: usize = 64;

/// Who took part, and as what; a claim of the signer's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credit {
    pub key: PeerKey,
    pub role: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    pub key: PeerKey,
    pub sig: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// The root of its tree (`format::tree`).
    pub tree: Hash,
    /// The snapshots it follows, the line it continues first.
    pub parents: Vec<Hash>,
    /// Its label, if any: not unique, and no proof of anything by itself.
    pub name: Option<String>,
    /// Unix seconds, as its maker told; order comes from `parents`.
    pub time: u64,
    pub message: String,
    pub credits: Vec<Credit>,
    pub signed: Option<Signed>,
}

/// Whether `s` is a label: 1 to 64 letters, digits, `-`, `_`, `.` or `/`.
pub fn is_label(s: &str) -> bool {
    let ok = |c: u8| c.is_ascii_alphanumeric() || b"-_./".contains(&c);
    (1..=MAX_LABEL).contains(&s.len()) && s.bytes().all(ok)
}

impl Snapshot {
    /// Its bytes, at most `MAX`: one chunk of content (§5.10).
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut o = MAGIC.to_vec();
        o.extend(self.tree.0);
        o.push(self.parents.len() as u8);
        self.parents.iter().for_each(|p| o.extend(p.0));
        o.extend(self.time.to_le_bytes());
        put(&mut o, self.name.as_deref().unwrap_or(""));
        o.extend((self.message.len() as u16).to_le_bytes());
        o.extend(self.message.as_bytes());
        o.push(self.credits.len() as u8);
        for c in &self.credits {
            o.extend(c.key);
            put(&mut o, &c.role);
        }
        if let Some(s) = &self.signed {
            o.extend(s.key);
            o.extend(s.sig);
        }
        match o.len() > MAX {
            true => invalid(format!("a snapshot of {} bytes, over {MAX}", o.len())),
            false => Ok(o),
        }
    }

    pub fn id(&self) -> Result<Hash> {
        Ok(h(&self.encode()?))
    }

    /// Decodes and checks a snapshot, its signature too.
    pub fn decode(bytes: &[u8]) -> Result<Snapshot> {
        let Some(rest) = bytes.strip_prefix(MAGIC) else {
            return invalid("not a snapshot");
        };
        let mut r = Reader(rest);
        let tree = Hash(r.array()?);
        let parents = (0..r.byte()?)
            .map(|_| r.array().map(Hash))
            .collect::<Result<_>>()?;
        let time = u64::from_le_bytes(r.array()?);
        let name = r.label()?;
        let len = u16::from_le_bytes(r.array()?);
        let message = r.text(len as usize)?;
        let credits = (0..r.byte()?)
            .map(|_| {
                Ok(Credit {
                    key: r.array()?,
                    role: r.label()?,
                })
            })
            .collect::<Result<_>>()?;
        let signed = match r.0.is_empty() {
            true => None,
            false => Some(Signed {
                key: r.array()?,
                sig: r.array()?,
            }),
        };
        if !r.0.is_empty() || bytes.len() > MAX {
            return invalid("a snapshot with trailing bytes, or too long");
        }
        let s = Snapshot {
            tree,
            parents,
            name: Some(name).filter(|n| !n.is_empty()),
            time,
            message,
            credits,
            signed,
        };
        s.check()?;
        Ok(s)
    }

    /// The rules its fields keep; a signature must be valid.
    fn check(&self) -> Result<()> {
        let p = &self.parents;
        if p.len() > MAX_PARENTS || (1..p.len()).any(|i| p[..i].contains(&p[i])) {
            return invalid("a snapshot's parents: at most 16, each once");
        }
        if self.name.as_deref().is_some_and(|n| !is_label(n)) {
            return invalid("a label is 1 to 64 letters, digits, '-', '_', '.' or '/'");
        }
        // JSON writers disagree on how to escape the other control characters.
        let odd = |c: char| c.is_control() && c != '\n' && c != '\t';
        if self.message.len() > MAX || self.message.contains(odd) {
            return invalid("a message is at most 8 KiB, without control characters");
        }
        if self.credits.len() > MAX_CREDITS || !self.credits.iter().all(|c| is_label(&c.role)) {
            return invalid("a snapshot's credits: at most 16, each with a role");
        }
        match &self.signed {
            None if !self.credits.is_empty() => invalid("an unsigned snapshot credits nobody"),
            Some(s) if !verify(&s.key, &self.event_id(&s.key), &s.sig) => {
                invalid("a snapshot's signature is wrong")
            }
            _ => Ok(()),
        }
    }

    /// The tags of its event, as JSON.
    fn tags(&self) -> String {
        let mut t = vec![format!("[\"tree\",\"{}\"]", self.tree)];
        t.extend(self.parents.iter().map(|p| format!("[\"parent\",\"{p}\"]")));
        t.extend(self.name.iter().map(|n| format!("[\"name\",\"{n}\"]")));
        let credit = |c: &Credit| format!("[\"credit\",\"{}\",\"{}\"]", to_hex(&c.key), c.role);
        t.extend(self.credits.iter().map(credit));
        format!("[{}]", t.join(","))
    }

    /// The id of its Nostr event by `key`: what the signature is over.
    pub fn event_id(&self, key: &PeerKey) -> Hash {
        let (key, tags, content) = (to_hex(key), self.tags(), json_string(&self.message));
        let time = self.time;
        h(format!("[0,\"{key}\",{time},{EVENT_KIND},{tags},{content}]").as_bytes())
    }

    /// Its unsigned Nostr event by `key`, as a signer takes it.
    pub fn event(&self, key: &PeerKey) -> String {
        format!(
            "{{\"id\":\"{}\",\"pubkey\":\"{}\",\"created_at\":{},\"kind\":{EVENT_KIND},\"tags\":{},\"content\":{}}}",
            self.event_id(key),
            to_hex(key),
            self.time,
            self.tags(),
            json_string(&self.message)
        )
    }
}

/// The id a signer with `key` signs for `event`, the text `Snapshot::event`
/// makes: computed here, so that nothing but a snapshot is ever signed.
pub fn id_to_sign(event: &str, key: &PeerKey) -> Result<Hash> {
    let key = to_hex(key);
    let parts = || {
        let (id, rest) = event
            .trim_end()
            .strip_prefix("{\"id\":\"")?
            .split_once('"')?;
        let rest = rest.strip_prefix(&format!(",\"pubkey\":\"{key}\",\"created_at\":"))?;
        let (time, rest) = rest.split_once(&format!(",\"kind\":{EVENT_KIND},\"tags\":"))?;
        let (tags, content) = rest.strip_suffix('}')?.split_once(",\"content\":")?;
        let made = h(format!("[0,\"{key}\",{time},{EVENT_KIND},{tags},{content}]").as_bytes());
        (time.parse::<u64>().is_ok() && made.to_hex() == id).then_some(made)
    };
    match parts() {
        Some(id) => Ok(id),
        None => invalid("not the event of a snapshot by this key"),
    }
}

/// `s` as a JSON string, escaped as NIP-01 says.
pub fn json_string(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o += "\\\"",
            '\\' => o += "\\\\",
            '\n' => o += "\\n",
            '\r' => o += "\\r",
            '\t' => o += "\\t",
            c if c < ' ' => o += &format!("\\u{:04x}", c as u32),
            c => o.push(c),
        }
    }
    o + "\""
}

fn verify(key: &PeerKey, id: &Hash, sig: &[u8; 64]) -> bool {
    let (Ok(k), Ok(s)) = (VerifyingKey::from_slice(key), Signature::try_from(&sig[..])) else {
        return false;
    };
    k.verify_raw(&id.0, &s).is_ok()
}

/// A label with its length in one byte; `check` bounds it.
fn put(o: &mut Vec<u8>, s: &str) {
    o.push(s.len() as u8);
    o.extend(s.as_bytes());
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let Some((a, b)) = self.0.split_at_checked(n) else {
            return invalid("a snapshot ends too early");
        };
        self.0 = b;
        Ok(a)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut a = [0; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn text(&mut self, n: usize) -> Result<String> {
        match String::from_utf8(self.take(n)?.to_vec()) {
            Ok(s) => Ok(s),
            Err(_) => invalid("a snapshot's text is not UTF-8"),
        }
    }

    fn label(&mut self) -> Result<String> {
        let n = self.byte()?;
        self.text(n as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Secret;

    fn plain() -> Snapshot {
        Snapshot {
            tree: Hash([1; 32]),
            parents: vec![Hash([9; 32]), Hash([2; 32])],
            name: Some("main".into()),
            time: 1_767_052_800,
            message: "Say \"hi\"\n\tä\\".into(),
            credits: Vec::new(),
            signed: None,
        }
    }

    fn signed() -> Snapshot {
        let key = Secret::from_bytes(&[3; 32]).unwrap();
        let mut s = plain();
        s.credits.push(Credit {
            key: [5; 32],
            role: "co-author".into(),
        });
        let sig = key.sign_id(&s.event_id(&key.public())).unwrap();
        s.signed = Some(Signed {
            key: key.public(),
            sig,
        });
        s
    }

    #[test]
    fn snapshots_round_trip() {
        for s in [plain(), signed()] {
            let b = s.encode().unwrap();
            assert_eq!(Snapshot::decode(&b).unwrap(), s);
            assert_eq!(s.id().unwrap(), h(&b));
            assert!(Snapshot::decode(&b[..b.len() - 1]).is_err());
            assert!(Snapshot::decode(&[&b[..], &[0]].concat()).is_err());
        }
    }

    #[test]
    fn a_signature_covers_every_field() {
        let changes: [fn(&mut Snapshot); 6] = [
            |s| s.tree = Hash([8; 32]),
            |s| s.parents.reverse(),
            |s| s.name = Some("maim".into()),
            |s| s.time += 1,
            |s| s.message.push('.'),
            |s| s.credits[0].role = "author".into(),
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut s = signed();
            change(&mut s);
            assert!(s.encode().is_err(), "change {i}");
        }
    }

    #[test]
    fn broken_fields_are_refused() {
        let changes: [fn(&mut Snapshot); 6] = [
            |s| s.parents.push(Hash([9; 32])),
            |s| s.parents = (0..17).map(|i| Hash([i; 32])).collect(),
            |s| s.name = Some("a b".into()),
            |s| s.message.push('\0'),
            |s| s.message = "x".repeat(MAX),
            |s| {
                s.credits.push(Credit {
                    key: [5; 32],
                    role: "x".into(),
                })
            },
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut s = plain();
            change(&mut s);
            assert!(s.encode().is_err(), "change {i}");
        }
    }

    #[test]
    fn the_event_is_escaped_json() {
        let e = plain().event(&[0xab; 32]);
        assert!(
            e.contains(r#""content":"Say \"hi\"\n\tä\\""#) && e.contains(r#"["name","main"]"#),
            "{e}"
        );
    }

    #[test]
    fn a_signer_signs_only_snapshots_by_its_key() {
        let mut s = plain();
        s.message = "x\",\"content\":}".into();
        let (key, e) = ([0xab; 32], s.event(&[0xab; 32]));
        assert_eq!(id_to_sign(&e, &key).unwrap(), s.event_id(&key));
        assert!(id_to_sign(&e, &[1; 32]).is_err(), "another's key");
        let note = e.replace("\"kind\":4911", "\"kind\":1");
        assert!(id_to_sign(&note, &key).is_err(), "another kind");
        let changed = e.replace("main", "maim");
        assert!(id_to_sign(&changed, &key).is_err(), "another id");
    }
}
