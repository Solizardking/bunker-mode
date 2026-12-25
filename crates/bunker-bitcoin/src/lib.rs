//! # bunker-bitcoin (PROTOTYPE, unaudited, regtest only)
//!
//! A second, separate build of the Bitcoin vault that Crust compiles and proves
//! (`examples/bitcoin/vault.crust` in the Crust repository): the owner can spend
//! at any time, and the backup key can spend once the coin is old enough.
//!
//! [`check_artifact`] rebuilds the vault from the two public keys and refuses
//! Crust's files if any byte differs. It does not check Crust's proof: it checks
//! that a receipt is about this vault.
//!
//! **This vault is not post-quantum.** Bitcoin checks ECDSA signatures here, not
//! the three schemes in `bunker-core`, and none of Bunker Mode's freeze, attesters
//! or cancellable recovery apply. See this crate's README.
//!
//! It takes public keys only. There is no signing, no networking and no mainnet.

use k256::PublicKey;
use serde_json::Value;
use sha2::{Digest, Sha256};

const IF: u8 = 0x63;
const ELSE: u8 = 0x67;
const ENDIF: u8 = 0x68;
const DROP: u8 = 0x75;
const CHECKSIG: u8 = 0xac;
const CHECKSEQUENCEVERIFY: u8 = 0xb2;
const PUSH_33: u8 = 0x21;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultError {
    /// 32 bytes is the size of a private key. Never pass one here.
    LooksLikePrivateKey,
    /// Not a 33-byte compressed point on Bitcoin's curve, so nobody could sign with it.
    BadPublicKey,
    /// One key in both roles would leave no backup.
    SameKey,
    /// The wait must be 1 to 65,535 blocks.
    BadWait,
    /// The file is not a Crust artifact or receipt that this crate understands.
    BadFile(&'static str),
    /// The file and the vault rebuilt from its keys differ in this field.
    Mismatch(&'static str),
}

impl core::fmt::Display for VaultError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::LooksLikePrivateKey => {
                write!(f, "that looks like a private key: give the public key only")
            }
            Self::BadPublicKey => write!(f, "not a compressed public key on Bitcoin's curve"),
            Self::SameKey => write!(f, "the owner and the backup have the same key"),
            Self::BadWait => write!(f, "the wait must be 1 to 65,535 blocks"),
            Self::BadFile(what) => write!(f, "not a supported Crust vault file: {what}"),
            Self::Mismatch(what) => write!(f, "the file does not match the rebuilt vault: {what}"),
        }
    }
}

impl std::error::Error for VaultError {}

/// The owner can spend at once. The backup can spend after `wait_blocks`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vault {
    owner: [u8; 33],
    backup: [u8; 33],
    wait_blocks: u16,
}

fn public_key(bytes: &[u8]) -> Result<[u8; 33], VaultError> {
    if bytes.len() == 32 {
        return Err(VaultError::LooksLikePrivateKey);
    }
    let key: [u8; 33] = bytes.try_into().map_err(|_| VaultError::BadPublicKey)?;
    if !matches!(key[0], 2 | 3) || PublicKey::from_sec1_bytes(&key).is_err() {
        return Err(VaultError::BadPublicKey);
    }
    Ok(key)
}

impl Vault {
    pub fn new(owner: &[u8], backup: &[u8], wait_blocks: u16) -> Result<Self, VaultError> {
        let (owner, backup) = (public_key(owner)?, public_key(backup)?);
        if owner == backup {
            return Err(VaultError::SameKey);
        }
        if wait_blocks == 0 {
            return Err(VaultError::BadWait);
        }
        Ok(Self {
            owner,
            backup,
            wait_blocks,
        })
    }

    /// `IF <owner> CHECKSIG ELSE <wait> CHECKSEQUENCEVERIFY DROP <backup> CHECKSIG ENDIF`
    pub fn witness_script(&self) -> Vec<u8> {
        let mut s = vec![IF, PUSH_33];
        s.extend(self.owner);
        s.extend([CHECKSIG, ELSE]);
        push_number(&mut s, self.wait_blocks);
        s.extend([CHECKSEQUENCEVERIFY, DROP, PUSH_33]);
        s.extend(self.backup);
        s.extend([CHECKSIG, ENDIF]);
        s
    }

    /// Version 0 witness program: `OP_0 <SHA-256 of the witness script>`.
    pub fn script_pubkey(&self) -> Vec<u8> {
        let mut s = vec![0x00, 0x20];
        s.extend(Sha256::digest(self.witness_script()));
        s
    }

    /// The address on regtest, Bitcoin's local test network. No other network is offered.
    pub fn regtest_address(&self) -> String {
        bech32_v0("bcrt", &self.script_pubkey()[2..])
    }

    /// The first block that can hold the backup's spend, for a coin confirmed at `height` (BIP 68).
    /// Moving the coin starts the wait again, even to the same address.
    pub fn backup_can_spend_from(&self, height: u32) -> u32 {
        height.saturating_add(u32::from(self.wait_blocks))
    }
}

/// Bitcoin's shortest push of a positive number: small opcodes to 16, then little-endian with a sign bit.
fn push_number(out: &mut Vec<u8>, n: u16) {
    if n <= 16 {
        out.push(0x50 + n as u8);
        return;
    }
    let mut data = n.to_le_bytes().to_vec();
    if data[1] == 0 {
        data.pop();
    }
    if data[data.len() - 1] & 0x80 != 0 {
        data.push(0);
    }
    out.push(data.len() as u8);
    out.extend(data);
}

/// BIP 173 encoding of a version 0 witness program.
fn bech32_v0(prefix: &str, program: &[u8]) -> String {
    const CHARS: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut data = vec![0u8];
    let (mut held, mut bits) = (0u32, 0);
    for byte in program {
        held = (held << 8 | u32::from(*byte)) & 0xfff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push((held >> bits & 31) as u8);
        }
    }
    if bits > 0 {
        data.push((held << (5 - bits) & 31) as u8);
    }
    let mut check = 1u32;
    let head = prefix.bytes().map(|c| c >> 5);
    let tail = prefix.bytes().map(|c| c & 31);
    let values = head.chain([0]).chain(tail).chain(data.iter().copied());
    for v in values.chain([0; 6]) {
        let top = check >> 25;
        check = (check & 0x1ff_ffff) << 5 ^ u32::from(v);
        for (i, g) in [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
            .into_iter()
            .enumerate()
        {
            if top >> i & 1 == 1 {
                check ^= g;
            }
        }
    }
    check ^= 1;
    data.extend((0..6).rev().map(|i| (check >> (5 * i) & 31) as u8));
    let coded: String = data.iter().map(|d| CHARS[*d as usize] as char).collect();
    format!("{prefix}1{coded}")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok())
        .collect()
}

fn parse(text: &str, schema: &'static str) -> Result<Value, VaultError> {
    let file: Value = serde_json::from_str(text).map_err(|_| VaultError::BadFile("not JSON"))?;
    if file["schema"] != schema {
        return Err(VaultError::BadFile("unknown schema"));
    }
    if file["network"] != "regtest" {
        return Err(VaultError::BadFile("only regtest is supported"));
    }
    Ok(file)
}

fn same(file: &Value, field: &'static str, want: impl Into<Value>) -> Result<(), VaultError> {
    if file[field] == want.into() {
        Ok(())
    } else {
        Err(VaultError::Mismatch(field))
    }
}

/// Rebuild the vault from the public keys in a Crust artifact, and check that the artifact's script,
/// address and ways to spend are that vault's.
pub fn check_artifact(artifact: &str) -> Result<Vault, VaultError> {
    let file = parse(artifact, "crust/bitcoin-policy/v1")?;
    let keys = file["keys"]
        .as_object()
        .filter(|k| k.len() == 2)
        .ok_or(VaultError::BadFile("expected an owner and a backup key"))?;
    let key = |name| {
        let text = keys.get(name).and_then(Value::as_str);
        text.and_then(unhex).ok_or(VaultError::BadPublicKey)
    };
    let spends = file["spends"]
        .as_array()
        .filter(|s| s.len() == 2)
        .ok_or(VaultError::BadFile("expected two ways to spend"))?;
    let wait = spends[1]["after_blocks"]
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(VaultError::BadWait)?;
    let vault = Vault::new(&key("owner")?, &key("backup")?, wait)?;

    let script = hex(&vault.witness_script());
    same(&file, "witness_script", script.as_str())?;
    same(&file, "witness_script_bytes", script.len() / 2)?;
    same(&file, "script_pubkey", hex(&vault.script_pubkey()))?;
    same(&file, "address", vault.regtest_address())?;
    let way = |name: &str, key: &str, blocks: u16, choice: &str| {
        let claim = (blocks > 0).then_some(blocks);
        serde_json::json!({
            "name": name, "signatures": 1, "keys": [key], "after_blocks": blocks,
            "transaction_version": claim.map(|_| 2), "sequence": claim,
            "witness": ["<signature 1>", choice, script],
        })
    };
    same(
        &file,
        "spends",
        vec![
            way("now", "owner", 0, "01"),
            way("recover", "backup", wait, ""),
        ],
    )?;
    Ok(vault)
}

/// Check that a Crust proof receipt says "proved" and is about this artifact and vault. The receipt is a
/// claim: only running Crust and Lean again checks the proof itself.
pub fn check_receipt(artifact: &str, receipt: &str, vault: &Vault) -> Result<(), VaultError> {
    let built = parse(artifact, "crust/bitcoin-policy/v1")?;
    let file = parse(receipt, "crust/bitcoin-policy-proof/v1")?;
    same(&file, "status", "proved")?;
    same(&file, "keys", built["keys"].clone())?;
    same(&file, "source_sha256", built["source_sha256"].clone())?;
    same(&file, "address", vault.regtest_address())?;
    same(
        &file,
        "witness_script_sha256",
        hex(&Sha256::digest(vault.witness_script())),
    )
}
