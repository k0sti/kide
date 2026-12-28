//! Minimal NIP-19 `npub1…` encoding/decoding for 32-byte BIP-340 x-only keys.
//! Kept self-contained so `kide-spaces` builds for `wasm32-unknown-unknown`
//! (where `kide::folder` is disabled).

use crate::error::{Result, invalid};
use kide::auth::PeerKey;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const HRP: &str = "npub";
const LEN: usize = HRP.len() + 1 + 52 + 6;

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    values.fold(1, |chk, v| {
        let top = chk >> 25;
        let chk = ((chk & 0x1ff_ffff) << 5) ^ v as u32;
        (0..5)
            .filter(|i| (top >> i) & 1 == 1)
            .fold(chk, |c, i| c ^ GEN[i])
    })
}

fn hrp_expanded() -> impl Iterator<Item = u8> {
    let b = HRP.bytes();
    b.clone()
        .map(|c| c >> 5)
        .chain([0])
        .chain(b.map(|c| c & 31))
}

pub fn encode_npub(key: &PeerKey) -> String {
    let mut fives = Vec::with_capacity(58);
    let (mut acc, mut bits) = (0u32, 0);
    for &b in key {
        (acc, bits) = (((acc << 8) | b as u32) & 0xfff, bits + 8);
        while bits >= 5 {
            bits -= 5;
            fives.push(((acc >> bits) & 31) as u8);
        }
    }
    fives.push(((acc << (5 - bits)) & 31) as u8);
    let pm = polymod(hrp_expanded().chain(fives.iter().copied()).chain([0; 6])) ^ 1;
    fives.extend((0..6).map(|i| ((pm >> (5 * (5 - i))) & 31) as u8));
    let data: String = fives.iter().map(|&v| CHARSET[v as usize] as char).collect();
    format!("{HRP}1{data}")
}

pub fn decode_npub(s: &str) -> Result<PeerKey> {
    let bad = || invalid(format!("not an npub key: {s:?}"));
    let lower = s.to_ascii_lowercase();
    if s.len() != LEN || (s != lower && s != s.to_ascii_uppercase()) {
        return bad();
    }
    let Some(data) = lower.strip_prefix("npub1") else {
        return bad();
    };
    let Some(fives) = data
        .bytes()
        .map(|c| CHARSET.iter().position(|&x| x == c).map(|p| p as u8))
        .collect::<Option<Vec<u8>>>()
    else {
        return bad();
    };
    if polymod(hrp_expanded().chain(fives.iter().copied())) != 1 {
        return bad();
    }
    let (mut key, mut acc, mut bits, mut n) = ([0u8; 32], 0u32, 0, 0);
    for &v in &fives[..52] {
        (acc, bits) = (((acc << 5) | v as u32) & 0xfff, bits + 5);
        if bits >= 8 {
            bits -= 8;
            key[n] = (acc >> bits) as u8;
            n += 1;
        }
    }
    if acc & ((1 << bits) - 1) != 0 {
        return bad();
    }
    Ok(key)
}
