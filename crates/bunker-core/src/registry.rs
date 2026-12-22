//! A bunker's keys as a root in Solana's PQ key registry format
//! (`solana-program/pq-key-registry`, protocol v1), so the bunker's
//! commitment can be anchored on chain before Q-day.
//!
//! Solana's protocol commits a wallet's PQ public keys in a fixed height-5
//! Merkle tree whose root also binds the wallet address and the key set:
//!
//! ```text
//! leaf      = H(tag(leaf) ‖ scheme_id:u16 ‖ key_index:u16 ‖ H(pk))
//! node      = H(tag(node) ‖ left ‖ right)          (empty leaf = [0; 32])
//! root      = H(tag(root) ‖ wallet:[32] ‖ key_set ‖ tree_root)
//! key_set   = n:u8 ‖ n × (scheme_id:u16 ‖ count:u8)
//! ```
//!
//! Two protocol rules shape a bunker's key set:
//!
//! * Every key set starts with **ML-DSA-44** (`0x0101`). A bunker's slots are
//!   ML-DSA-65, FN-DSA-512 and SLH-DSA-SHA2-128s, so a fourth key, ML-DSA-44,
//!   must be supplied to build a valid root ([`bunker_root`]).
//! * The bunker's keys are **imported** keys in that protocol's terms: they
//!   are not derived from the wallet seed, and the key file is their only
//!   record ([`key_file_json`]).
//!
//! The FN-DSA slot is **not** committed. The protocol's `0x0201` (FN-DSA-R3-512)
//! means Falcon round-3, and a bunker's slot 1 key is in the `fn-dsa` 0.4.0
//! format. The two have the same length but reject each other's keys, so a leaf
//! under `0x0201` would name a key that no spend under that id could ever use.
//! [`root`] checks every `0x0201` key and refuses the draft format. Slot 1 can be
//! committed once the protocol has an id for its format, or for final FIPS 206
//! with a new key.
//!
//! Anchoring in the Clawd PQ key registry (Solana mainnet
//! `4Qsunqiug2kSojoMWPPtnfShe7U3M3KiWmnBWPBrDkig`) additionally needs a
//! Clawd scheme id for every scheme in the key set; ML-DSA-65 has none yet, and
//! Clawd's `0x0001` is the `fn-dsa` 0.4.0 format, not round-3
//! ([`clawd_registry_schemes`]).

use {
    alloc::{format, string::String, vec::Vec},
    bunker_pqc::{Scheme, SLOT_SCHEMES},
    sha2::{Digest, Sha256},
};

pub const ML_DSA_44: u16 = 0x0101;
pub const ML_DSA_65: u16 = 0x0102;
pub const FN_DSA_R3_512: u16 = 0x0201;
pub const SLH_DSA_SHA2_128S: u16 = 0x0301;
pub const ML_DSA_44_PK_LEN: usize = 1312;
pub const TREE_HEIGHT: usize = 5;
pub const NUM_LEAVES: usize = 1 << TREE_HEIGHT;

const LEAF_TAG: &[u8] = b"solana-pq-key-registry/v1/leaf";
const NODE_TAG: &[u8] = b"solana-pq-key-registry/v1/node";
const ROOT_TAG: &[u8] = b"solana-pq-key-registry/v1/root";

/// The Solana v1 scheme id for a bunker slot scheme, if the protocol has one for
/// its exact format. It has none for `fn-dsa` 0.4.0.
pub const fn solana_scheme_id(s: Scheme) -> Option<u16> {
    match s {
        Scheme::MlDsa65 => Some(ML_DSA_65),
        Scheme::FnDsa512 => None,
        Scheme::SlhDsaSha2_128s => Some(SLH_DSA_SHA2_128S),
    }
}

/// Whether `pk` is a Falcon-512 round-3 public key: header 0x09, then 512
/// big-endian 14-bit fields, each below q. A `fn-dsa` 0.4.0 key packs them
/// little-endian and passes by chance about once in 10^64.
pub fn is_falcon512_round3_key(pk: &[u8]) -> bool {
    pk.len() == 897
        && pk[0] == 0x09
        && pk[1..].chunks_exact(7).all(|c| {
            let v = c.iter().fold(0u64, |v, b| v << 8 | *b as u64);
            (0..4).all(|i| (v >> (14 * i)) & 0x3fff < 12289)
        })
}

/// The key set of a bunker root: ML-DSA-44 first, then every slot the protocol
/// can name.
pub fn bunker_key_set() -> Vec<(u16, u8)> {
    let mut v = alloc::vec![(ML_DSA_44, 1u8)];
    v.extend(SLOT_SCHEMES.iter().filter_map(|&s| solana_scheme_id(s)).map(|id| (id, 1u8)));
    v
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// The first entry of a key set must be ML-DSA-44.
    MissingMlDsa44,
    /// The JSON wallet text does not encode the wallet bound into the root.
    WalletAddressMismatch,
    /// Key set entries must be ascending, unique, non-zero, at most 32 keys.
    BadKeySet,
    /// Wrong number of public keys for the key set.
    KeyCount { expected: usize, got: usize },
    /// A public key has the wrong length for its scheme.
    KeyLength { index: usize, expected: usize, got: usize },
    /// A key filed as Falcon round-3 is not in that format.
    NotFalconRound3 { index: usize },
    /// The Clawd registry has no id for this Solana scheme id yet.
    NotInClawdRegistry(u16),
}

fn pk_len(id: u16) -> Option<usize> {
    Some(match id {
        ML_DSA_44 => ML_DSA_44_PK_LEN,
        ML_DSA_65 => 1952,
        0x0103 => 2592,
        FN_DSA_R3_512 => 897,
        0x0202 => 1793,
        SLH_DSA_SHA2_128S | 0x0302 => 32,
        0x0303 | 0x0304 => 48,
        0x0305 | 0x0306 => 64,
        _ => return None,
    })
}

fn check_key_set(entries: &[(u16, u8)]) -> Result<usize, RegistryError> {
    match entries.first() {
        Some(&(ML_DSA_44, _)) => {}
        _ => return Err(RegistryError::MissingMlDsa44),
    }
    let mut total = 0usize;
    for (i, &(id, n)) in entries.iter().enumerate() {
        if pk_len(id).is_none() || n == 0 || (i > 0 && entries[i - 1].0 >= id) {
            return Err(RegistryError::BadKeySet);
        }
        total += n as usize;
    }
    if total > NUM_LEAVES {
        return Err(RegistryError::BadKeySet);
    }
    Ok(total)
}

pub fn encode_key_set(entries: &[(u16, u8)]) -> Vec<u8> {
    let mut v = alloc::vec![entries.len() as u8];
    for &(id, n) in entries {
        v.extend_from_slice(&id.to_le_bytes());
        v.push(n);
    }
    v
}

fn tagged(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update([tag.len() as u8]);
    d.update(tag);
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
}

fn leaf(id: u16, index: u16, pk: &[u8]) -> [u8; 32] {
    let pk_hash: [u8; 32] = Sha256::digest(pk).into();
    tagged(LEAF_TAG, &[&id.to_le_bytes(), &index.to_le_bytes(), &pk_hash])
}

/// The registered root for `wallet` over `entries` and the public keys in
/// canonical order (by scheme id, then key index).
pub fn root(wallet: &[u8; 32], entries: &[(u16, u8)], public_keys: &[&[u8]]) -> Result<[u8; 32], RegistryError> {
    let total = check_key_set(entries)?;
    if public_keys.len() != total {
        return Err(RegistryError::KeyCount { expected: total, got: public_keys.len() });
    }
    let mut layer: Vec<[u8; 32]> = Vec::with_capacity(NUM_LEAVES);
    let mut i = 0;
    for &(id, n) in entries {
        for k in 0..n as u16 {
            let expected = pk_len(id).unwrap();
            if public_keys[i].len() != expected {
                return Err(RegistryError::KeyLength { index: i, expected, got: public_keys[i].len() });
            }
            if id == FN_DSA_R3_512 && !is_falcon512_round3_key(public_keys[i]) {
                return Err(RegistryError::NotFalconRound3 { index: i });
            }
            layer.push(leaf(id, k, public_keys[i]));
            i += 1;
        }
    }
    layer.resize(NUM_LEAVES, [0u8; 32]);
    while layer.len() > 1 {
        layer = layer.chunks(2).map(|p| tagged(NODE_TAG, &[&p[0], &p[1]])).collect();
    }
    Ok(tagged(ROOT_TAG, &[wallet, &encode_key_set(entries), &layer[0]]))
}

/// The root of a bunker: ML-DSA-44 key plus the slot keys the protocol can name,
/// bound to `wallet`. `slot_pks` is all three slots in [`SLOT_SCHEMES`] order; the
/// FN-DSA key is not committed (see the module docs).
pub fn bunker_root(wallet: &[u8; 32], ml_dsa_44_pk: &[u8], slot_pks: [&[u8]; 3]) -> Result<[u8; 32], RegistryError> {
    root(wallet, &bunker_key_set(), &committed_keys(ml_dsa_44_pk, slot_pks))
}

fn committed_keys<'a>(ml_dsa_44_pk: &'a [u8], slot_pks: [&'a [u8]; 3]) -> Vec<&'a [u8]> {
    let slots = SLOT_SCHEMES.iter().zip(slot_pks).filter(|(s, _)| solana_scheme_id(**s).is_some());
    core::iter::once(ml_dsa_44_pk).chain(slots.map(|(_, pk)| pk)).collect()
}

/// The Clawd registry scheme list for a key set (one id per scheme,
/// ascending), or the first Solana id the Clawd registry cannot name.
pub fn clawd_registry_schemes(entries: &[(u16, u8)]) -> Result<Vec<u16>, RegistryError> {
    let mut out = entries
        .iter()
        .map(|&(id, _)| match id {
            ML_DSA_44 => Ok(0x0020),
            SLH_DSA_SHA2_128S => Ok(0x0010),
            0x0302 => Ok(0x0011),
            other => Err(RegistryError::NotInClawdRegistry(other)),
        })
        .collect::<Result<Vec<_>, _>>()?;
    out.sort_unstable();
    Ok(out)
}

fn scheme_name(id: u16) -> &'static str {
    match id {
        ML_DSA_44 => "MlDsa44",
        ML_DSA_65 => "MlDsa65",
        0x0103 => "MlDsa87",
        FN_DSA_R3_512 => "FnDsaR3_512",
        0x0202 => "FnDsaR3_1024",
        SLH_DSA_SHA2_128S => "SlhDsaSha2_128s",
        0x0302 => "SlhDsaShake128s",
        0x0303 => "SlhDsaSha2_192s",
        0x0304 => "SlhDsaShake192s",
        0x0305 => "SlhDsaSha2_256s",
        0x0306 => "SlhDsaShake256s",
        _ => "Unknown",
    }
}

fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

// Check the address without adding a dependency or trusting unescaped input.
fn wallet_address_matches(wallet: &[u8; 32], address: &str) -> bool {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if !(32..=44).contains(&address.len())
        || address.bytes().take_while(|&b| b == b'1').count()
            != wallet.iter().take_while(|&&byte| byte == 0).count()
    {
        return false;
    }
    let mut decoded = [0u8; 32];
    for c in address.bytes() {
        let Some(digit) = ALPHABET.iter().position(|&b| b == c) else {
            return false;
        };
        let mut carry = digit as u16;
        for byte in decoded.iter_mut().rev() {
            carry += u16::from(*byte) * 58;
            *byte = carry as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return false;
        }
    }
    &decoded == wallet
}

/// A `solana-pq-key-registry/v1/keys` key file for the bunker root, with
/// every key marked imported. `wallet_b58` must be the base58 form of
/// `wallet`. This is what bunkr's PQ Registry page loads.
pub fn key_file_json(
    wallet: &[u8; 32],
    wallet_b58: &str,
    ml_dsa_44_pk: &[u8],
    slot_pks: [&[u8]; 3],
) -> Result<String, RegistryError> {
    if !wallet_address_matches(wallet, wallet_b58) {
        return Err(RegistryError::WalletAddressMismatch);
    }
    let r = bunker_root(wallet, ml_dsa_44_pk, slot_pks)?;
    let set = bunker_key_set();
    let key_set_text = set.iter().map(|(id, n)| format!("{id:#06x}={n}")).collect::<Vec<_>>().join(",");
    let pks = committed_keys(ml_dsa_44_pk, slot_pks);
    let keys = set
        .iter()
        .zip(pks)
        .map(|(&(id, _), pk)| {
            format!(
                "{{\"schemeId\":\"{id:#06x}\",\"scheme\":\"{}\",\"keyIndex\":0,\"publicKey\":\"{}\",\"imported\":true}}",
                scheme_name(id),
                b64(pk)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    Ok(format!(
        "{{\"format\":\"solana-pq-key-registry/v1/keys\",\"wallet\":\"{wallet_b58}\",\"keySet\":\"{key_set_text}\",\"root\":\"{}\",\"keys\":[{keys}]}}",
        b64(&r)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648() {
        assert_eq!(b64(b""), "");
        assert_eq!(b64(b"f"), "Zg==");
        assert_eq!(b64(b"fo"), "Zm8=");
        assert_eq!(b64(b"foo"), "Zm9v");
        assert_eq!(b64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn bunker_key_set_is_canonical() {
        assert_eq!(bunker_key_set(), alloc::vec![(0x0101, 1), (0x0102, 1), (0x0301, 1)]);
        assert_eq!(encode_key_set(&bunker_key_set()), [3, 1, 1, 1, 2, 1, 1, 1, 3, 1]);
        assert!(check_key_set(&bunker_key_set()).is_ok());
    }

    #[test]
    fn clawd_registry_cannot_name_ml_dsa_65_yet() {
        assert_eq!(clawd_registry_schemes(&bunker_key_set()), Err(RegistryError::NotInClawdRegistry(0x0102)));
        assert_eq!(
            clawd_registry_schemes(&[(0x0101, 1), (0x0301, 1)]),
            Ok(alloc::vec![0x0010, 0x0020])
        );
        // Clawd 0x0001 is the fn-dsa 0.4.0 format; a round-3 key must not be filed there.
        assert_eq!(
            clawd_registry_schemes(&[(0x0101, 1), (0x0201, 1)]),
            Err(RegistryError::NotInClawdRegistry(0x0201))
        );
    }

    #[test]
    fn rules() {
        assert_eq!(root(&[0; 32], &[(0x0201, 1)], &[&[0; 897]]), Err(RegistryError::MissingMlDsa44));
        assert_eq!(
            root(&[0; 32], &[(0x0101, 1)], &[&[0; 10]]),
            Err(RegistryError::KeyLength { index: 0, expected: 1312, got: 10 })
        );
    }
}
