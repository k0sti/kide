//! A follower's position in a feed (§5.9): opaque to it, never a time, a
//! path or an authority.

use super::log::Epoch;
use crate::error::{Result, invalid};
use crate::hash::{Hash, from_hex, to_hex};

/// The publication a follower holds: of which source and volume, in which
/// epoch, its sequence number and root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub source: String,
    pub volume: String,
    pub epoch: Epoch,
    pub seq: u64,
    pub root: Hash,
}

const VERSION: &str = "k1";
/// Longer than any cursor of reasonable names; a bound on decoding.
const MAX: usize = 2048;

impl Cursor {
    /// `k1.<source hex>.<volume hex>.<epoch hex>.<seq>.<root hex>`.
    pub fn encode(&self) -> String {
        let (s, v) = (
            to_hex(self.source.as_bytes()),
            to_hex(self.volume.as_bytes()),
        );
        let e = to_hex(&self.epoch);
        format!("{VERSION}.{s}.{v}.{e}.{}.{}", self.seq, self.root)
    }

    /// `Invalid` unless `text` is a cursor `encode` made.
    pub fn decode(text: &str) -> Result<Cursor> {
        if text.len() > MAX {
            return invalid("feed cursor too long");
        }
        let parts: Vec<&str> = text.splitn(7, '.').collect();
        let [VERSION, s, v, e, seq, root] = parts[..] else {
            return invalid("not a feed cursor");
        };
        let utf8 = |h: &str| String::from_utf8(from_hex(h)?).or_else(|_| invalid("cursor name"));
        let Ok(epoch) = from_hex(e)?.try_into() else {
            return invalid("cursor epoch");
        };
        let Ok(seq) = seq.parse() else {
            return invalid("cursor number");
        };
        Ok(Cursor {
            source: utf8(s)?,
            volume: utf8(v)?,
            epoch,
            seq,
            root: Hash::from_hex(root)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_round_trips_and_nothing_else_decodes() {
        let c = Cursor {
            source: "prod.example".into(),
            volume: "space/1".into(),
            epoch: [7; 16],
            seq: 42,
            root: Hash([9; 32]),
        };
        assert_eq!(Cursor::decode(&c.encode()).unwrap(), c);
        let text = c.encode();
        for bad in [
            text.replacen("k1", "k2", 1),
            text.replace(".42.", ".-1."),
            text.replace(".42.", ".42.1."),
            text[..text.len() - 2].to_string(),
            format!("{text}.x"),
            String::new(),
        ] {
            assert!(Cursor::decode(&bad).is_err(), "{bad}");
        }
    }
}
