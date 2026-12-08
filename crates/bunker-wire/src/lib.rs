//! # bunker-wire (PROTOTYPE)
//!
//! One definition of every byte format shared between the off-chain
//! verifier (`bunker-core`) and the on-chain vault program
//! (`bunker-vault`):
//!
//! * the **signed-intent preimage** that every PQC approval signs,
//! * the **policy preimage** whose SHA-256 is the policy hash,
//! * the vault program's **instruction data**, and
//! * the vault program's **account layout**.
//!
//! Hashing is left to the caller (`sha2` off-chain, the `sol_sha256` syscall
//! on-chain) so this crate has no dependencies. Public keys appear only as
//! [`KeyRef`]s (scheme id + 32-byte key hash): the program never sees the
//! 0.9–2 KB PQC keys, and the hashes bind them just as well.
#![no_std]
extern crate alloc;
#[cfg(test)]
use alloc::vec;

use alloc::vec::Vec;

pub type Hash = [u8; 32];
pub type Pubkey = [u8; 32];

pub const INTENT_TAG: &[u8] = b"ZOLANA-BUNKER-INTENT-V2";
pub const POLICY_TAG: &[u8] = b"ZOLANA-BUNKER-POLICY-V2";
/// key_hash = SHA-256(PK_TAG || scheme || pk)
pub const PK_TAG: &[u8] = b"ZOLANA-BUNKER-PK-V1";
pub const VAULT_SEED: &[u8] = b"bunker-vault";
/// Receipt PDA seeds: `[RECEIPT_SEED, vault, nonce (u64 LE), witness_commitment]`.
pub const RECEIPT_SEED: &[u8] = b"bunker-receipt";
/// witness_commitment = SHA-256(WITNESS_TAG || for slot in 0..3: slot || scheme || len u32 LE || sig)
pub const WITNESS_TAG: &[u8] = b"ZOLANA-BUNKER-WITNESS-V1";

/// Encoded public-key and signature lengths per slot (ML-DSA-65, FN-DSA-512,
/// SLH-DSA-SHA2-128s). `bunker-core` tests assert these equal `bunker-pqc`'s.
pub const PK_LENS: [usize; 3] = [1952, 897, 32];
pub const SIG_LENS: [usize; 3] = [3309, 666, 7856];

/// Most attesters a vault can register.
pub const MAX_ATTESTERS: usize = 5;

/// Scheme ids pinned to slots 0, 1, 2 (ML-DSA-65, FN-DSA-512, SLH-DSA-SHA2-128s).
pub const SLOT_SCHEME_IDS: [u8; 3] = [1, 2, 3];

/// The slot whose scheme (FN-DSA-512) the vault can verify on-chain.
pub const FN_DSA_SLOT: usize = 1;

/// Domain-separation context every PQC approval is signed under. It must equal
/// `bunker_pqc::BUNKER_CTX` (a `bunker-core` test asserts this); the vault passes
/// it to the on-chain FN-DSA verifier.
pub const PQC_SIGN_CTX: &[u8] = b"ZOLANA-BUNKER-MODE-V1";

/// `VaultAccount::verifier` / `InitParams::verifier` value meaning "no on-chain
/// verifier": the FN-DSA slot is then checked only by the attesters, off-chain.
pub const NO_VERIFIER: Pubkey = [0u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    TrailingBytes,
    UnknownTag(u8),
    BadDiscriminator,
    BadAttesterSet,
}

// ------------------------------------------------------------------ attesters

/// M-of-N Ed25519 attester set. Only the first `count` keys are meaningful;
/// the rest must be zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct AttesterSet {
    /// M: distinct attesters that must co-sign a `SubmitApproved`.
    pub threshold: u8,
    /// N: registered attesters.
    pub count: u8,
    pub keys: [Pubkey; MAX_ATTESTERS],
}

impl AttesterSet {
    pub const LEN: usize = 2 + 32 * MAX_ATTESTERS;

    pub fn new(threshold: u8, members: &[Pubkey]) -> Result<Self, WireError> {
        if members.len() > MAX_ATTESTERS {
            return Err(WireError::BadAttesterSet);
        }
        let mut keys = [[0u8; 32]; MAX_ATTESTERS];
        keys[..members.len()].copy_from_slice(members);
        let s = AttesterSet { threshold, count: members.len() as u8, keys };
        if s.is_valid() {
            Ok(s)
        } else {
            Err(WireError::BadAttesterSet)
        }
    }

    pub fn members(&self) -> &[Pubkey] {
        &self.keys[..(self.count as usize).min(MAX_ATTESTERS)]
    }

    pub fn contains(&self, k: &Pubkey) -> bool {
        self.members().iter().any(|m| m == k)
    }

    /// 1 <= M <= N <= 5, members distinct and non-zero, unused slots zero.
    pub fn is_valid(&self) -> bool {
        let (m, n) = (self.threshold as usize, self.count as usize);
        if !(1 <= m && m <= n && n <= MAX_ATTESTERS) {
            return false;
        }
        let mem = &self.keys[..n];
        for (i, a) in mem.iter().enumerate() {
            if *a == [0u8; 32] || mem[..i].contains(a) {
                return false;
            }
        }
        self.keys[n..].iter().all(|k| *k == [0u8; 32])
    }

    fn put(&self, o: &mut Vec<u8>) {
        o.push(self.threshold);
        o.push(self.count);
        for k in &self.keys {
            o.extend_from_slice(k);
        }
    }

    /// Compact form used inside signed intents: threshold, count, members.
    fn put_compact(&self, o: &mut Vec<u8>) {
        o.push(self.threshold);
        o.push(self.count);
        for k in self.members() {
            o.extend_from_slice(k);
        }
    }
}

// ------------------------------------------------------------------ cursor

struct R<'a> {
    b: &'a [u8],
}

impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.b.len() < n {
            return Err(WireError::Truncated);
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
    fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn i64(&mut self) -> Result<i64, WireError> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn h32(&mut self) -> Result<[u8; 32], WireError> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn keyref(&mut self) -> Result<KeyRef, WireError> {
        Ok(KeyRef { scheme: self.u8()?, key_hash: self.h32()? })
    }
    fn keyrefs(&mut self) -> Result<[KeyRef; 3], WireError> {
        Ok([self.keyref()?, self.keyref()?, self.keyref()?])
    }
    fn attesters(&mut self) -> Result<AttesterSet, WireError> {
        let threshold = self.u8()?;
        let count = self.u8()?;
        let mut keys = [[0u8; 32]; MAX_ATTESTERS];
        for k in keys.iter_mut() {
            *k = self.h32()?;
        }
        Ok(AttesterSet { threshold, count, keys })
    }
    fn attesters_compact(&mut self) -> Result<AttesterSet, WireError> {
        let threshold = self.u8()?;
        let count = self.u8()?;
        if count as usize > MAX_ATTESTERS {
            return Err(WireError::BadAttesterSet);
        }
        let mut keys = [[0u8; 32]; MAX_ATTESTERS];
        for k in keys.iter_mut().take(count as usize) {
            *k = self.h32()?;
        }
        Ok(AttesterSet { threshold, count, keys })
    }
    fn end(&self) -> Result<(), WireError> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes)
        }
    }
}

// ------------------------------------------------------------------ keys

/// A public key as the chain sees it: scheme id + SHA-256(PK_TAG || scheme || pk).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct KeyRef {
    pub scheme: u8,
    pub key_hash: Hash,
}

impl KeyRef {
    pub const LEN: usize = 33;
    fn put(&self, o: &mut Vec<u8>) {
        o.push(self.scheme);
        o.extend_from_slice(&self.key_hash);
    }
}

/// Preimage for a key hash. Off-chain only (the program never sees keys).
pub fn key_hash_preimage(scheme: u8, pk: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(PK_TAG.len() + 1 + pk.len());
    v.extend_from_slice(PK_TAG);
    v.push(scheme);
    v.extend_from_slice(pk);
    v
}

/// True if each slot holds the scheme pinned to it.
pub fn slots_well_formed(keys: &[KeyRef; 3]) -> bool {
    keys.iter().zip(SLOT_SCHEME_IDS).all(|(k, s)| k.scheme == s)
}

/// Policy hash = SHA-256(policy_preimage(key_version, keys)).
pub fn policy_preimage(key_version: u64, keys: &[KeyRef; 3]) -> Vec<u8> {
    let mut v = Vec::with_capacity(POLICY_TAG.len() + 8 + 3 * KeyRef::LEN);
    v.extend_from_slice(POLICY_TAG);
    v.extend_from_slice(&key_version.to_le_bytes());
    for k in keys {
        k.put(&mut v);
    }
    v
}

// ------------------------------------------------------------------ actions

/// Actions a 3-of-3 approval can authorize.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Withdraw { to: Pubkey, amount: u64 },
    RotateSlot { slot: u8, key: KeyRef },
    SetOperator { new_operator: Pubkey },
    Engage,
    BeginDisengage,
    CancelDisengage,
    /// Authorized by the *recovery* policy.
    BeginRecovery { new_primary: [KeyRef; 3] },
    CancelRecovery,
    /// Replace the whole M-of-N attester set.
    SetAttesters { set: AttesterSet },
}

impl Action {
    /// Longest encoded action (SetAttesters with 5 members).
    pub const MAX_LEN: usize = 3 + 32 * MAX_ATTESTERS;

    pub fn decode(b: &[u8]) -> Result<Self, WireError> {
        let mut r = R { b };
        let a = Action::get(&mut r)?;
        r.end()?;
        Ok(a)
    }

    pub fn put(&self, o: &mut Vec<u8>) {
        match self {
            Action::Withdraw { to, amount } => {
                o.push(1);
                o.extend_from_slice(to);
                o.extend_from_slice(&amount.to_le_bytes());
            }
            Action::RotateSlot { slot, key } => {
                o.push(2);
                o.push(*slot);
                key.put(o);
            }
            Action::SetOperator { new_operator } => {
                o.push(3);
                o.extend_from_slice(new_operator);
            }
            Action::Engage => o.push(4),
            Action::BeginDisengage => o.push(5),
            Action::CancelDisengage => o.push(6),
            Action::BeginRecovery { new_primary } => {
                o.push(7);
                for k in new_primary {
                    k.put(o);
                }
            }
            Action::CancelRecovery => o.push(8),
            Action::SetAttesters { set } => {
                o.push(10);
                set.put_compact(o);
            }
        }
    }

    fn get(r: &mut R) -> Result<Self, WireError> {
        Ok(match r.u8()? {
            1 => Action::Withdraw { to: r.h32()?, amount: r.u64()? },
            2 => Action::RotateSlot { slot: r.u8()?, key: r.keyref()? },
            3 => Action::SetOperator { new_operator: r.h32()? },
            4 => Action::Engage,
            5 => Action::BeginDisengage,
            6 => Action::CancelDisengage,
            7 => Action::BeginRecovery { new_primary: r.keyrefs()? },
            8 => Action::CancelRecovery,
            10 => Action::SetAttesters { set: r.attesters_compact()? },
            t => return Err(WireError::UnknownTag(t)),
        })
    }

    pub fn needs_recovery_quorum(&self) -> bool {
        matches!(self, Action::BeginRecovery { .. })
    }
}

/// What every PQC approval signs. `vault` is the vault account address (the
/// PDA), which also binds the program id.
pub fn intent_preimage(chain_id: &Hash, vault: &Pubkey, key_version: u64, nonce: u64, expires_at: i64, action: &Action) -> Vec<u8> {
    let mut b = Vec::with_capacity(256);
    b.extend_from_slice(INTENT_TAG);
    b.extend_from_slice(chain_id);
    b.extend_from_slice(vault);
    b.extend_from_slice(&key_version.to_le_bytes());
    b.extend_from_slice(&nonce.to_le_bytes());
    b.extend_from_slice(&expires_at.to_le_bytes());
    action.put(&mut b);
    b
}

// ------------------------------------------------------------------ instructions

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitParams {
    pub vault_seed: Hash,
    pub chain_id: Hash,
    pub attesters: AttesterSet,
    pub operator: Pubkey,
    /// Program id of the FN-DSA-512 verifier the vault calls on every
    /// `SubmitApproved` ([`NO_VERIFIER`] = none). Fixed for the vault's life.
    pub verifier: Pubkey,
    pub primary: [KeyRef; 3],
    pub recovery: [KeyRef; 3],
    pub disengage_delay: i64,
    pub recovery_delay: i64,
    pub max_intent_ttl: i64,
}

/// What the attesters submit after verifying a 3-of-3 off-chain. Mirrors
/// `bunker_core::ExecutionRecord` plus the intent fields the program needs
/// to rebuild the preimage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approved {
    pub key_version: u64,
    pub nonce: u64,
    pub expires_at: i64,
    pub intent_digest: Hash,
    pub policy_commitment: Hash,
    pub witness_commitment: Hash,
    pub action: Action,
}

/// Vault program instructions.
///
/// Accounts per instruction:
/// * `Initialize`: `[payer (s,w), vault PDA (w), system program]`
/// * `OperatorEngage` / `OperatorSetOperator` / `OperatorCancelDisengage`: `[operator (s), vault (w)]`
/// * `OperatorWithdraw`: `[operator (s), vault (w), destination (w)]`
/// * `SubmitApproved`: `[vault (w), receipt (w)]`, then `[destination (w)]` for
///   `Withdraw`, then `[verifier program]` if the vault has a verifier (it must
///   be the vault's `verifier`), then at least M attester accounts, each a
///   transaction signer. With a verifier the transaction needs a raised
///   compute budget: measured 566k CU for a withdrawal (the verifier alone is
///   roughly 530k to 640k depending on message length and signature).
/// * `Finalize`: `[vault (w)]` (permissionless crank)
/// * `OpenReceipt`: `[opener (s,w), vault, receipt PDA (w), system program]`
/// * `WriteReceiptChunk`: `[opener (s), receipt (w)]`
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultInstruction {
    Initialize(InitParams),
    OperatorEngage,
    OperatorWithdraw { amount: u64 },
    OperatorSetOperator { new_operator: Pubkey },
    OperatorCancelDisengage,
    SubmitApproved(Approved),
    Finalize,
    /// Create the receipt PDA for one approval (permissionless; opener pays rent).
    OpenReceipt { nonce: u64, intent_digest: Hash, witness_commitment: Hash },
    /// Append `data` to the receipt payload at `offset` (must equal bytes written so far).
    WriteReceiptChunk { offset: u32, data: Vec<u8> },
}

impl VaultInstruction {
    pub fn pack(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(512);
        match self {
            VaultInstruction::Initialize(p) => {
                o.push(0);
                o.extend_from_slice(&p.vault_seed);
                o.extend_from_slice(&p.chain_id);
                p.attesters.put(&mut o);
                o.extend_from_slice(&p.operator);
                o.extend_from_slice(&p.verifier);
                for k in p.primary.iter().chain(p.recovery.iter()) {
                    k.put(&mut o);
                }
                o.extend_from_slice(&p.disengage_delay.to_le_bytes());
                o.extend_from_slice(&p.recovery_delay.to_le_bytes());
                o.extend_from_slice(&p.max_intent_ttl.to_le_bytes());
            }
            VaultInstruction::OperatorEngage => o.push(1),
            VaultInstruction::OperatorWithdraw { amount } => {
                o.push(2);
                o.extend_from_slice(&amount.to_le_bytes());
            }
            VaultInstruction::OperatorSetOperator { new_operator } => {
                o.push(3);
                o.extend_from_slice(new_operator);
            }
            VaultInstruction::OperatorCancelDisengage => o.push(4),
            VaultInstruction::SubmitApproved(a) => {
                o.push(5);
                o.extend_from_slice(&a.key_version.to_le_bytes());
                o.extend_from_slice(&a.nonce.to_le_bytes());
                o.extend_from_slice(&a.expires_at.to_le_bytes());
                o.extend_from_slice(&a.intent_digest);
                o.extend_from_slice(&a.policy_commitment);
                o.extend_from_slice(&a.witness_commitment);
                a.action.put(&mut o);
            }
            VaultInstruction::Finalize => o.push(6),
            VaultInstruction::OpenReceipt { nonce, intent_digest, witness_commitment } => {
                o.push(7);
                o.extend_from_slice(&nonce.to_le_bytes());
                o.extend_from_slice(intent_digest);
                o.extend_from_slice(witness_commitment);
            }
            VaultInstruction::WriteReceiptChunk { offset, data } => {
                o.push(8);
                o.extend_from_slice(&offset.to_le_bytes());
                o.extend_from_slice(&(data.len() as u16).to_le_bytes());
                o.extend_from_slice(data);
            }
        }
        o
    }

    pub fn unpack(data: &[u8]) -> Result<Self, WireError> {
        let mut r = R { b: data };
        let ix = match r.u8()? {
            0 => VaultInstruction::Initialize(InitParams {
                vault_seed: r.h32()?,
                chain_id: r.h32()?,
                attesters: r.attesters()?,
                operator: r.h32()?,
                verifier: r.h32()?,
                primary: r.keyrefs()?,
                recovery: r.keyrefs()?,
                disengage_delay: r.i64()?,
                recovery_delay: r.i64()?,
                max_intent_ttl: r.i64()?,
            }),
            1 => VaultInstruction::OperatorEngage,
            2 => VaultInstruction::OperatorWithdraw { amount: r.u64()? },
            3 => VaultInstruction::OperatorSetOperator { new_operator: r.h32()? },
            4 => VaultInstruction::OperatorCancelDisengage,
            5 => VaultInstruction::SubmitApproved(Approved {
                key_version: r.u64()?,
                nonce: r.u64()?,
                expires_at: r.i64()?,
                intent_digest: r.h32()?,
                policy_commitment: r.h32()?,
                witness_commitment: r.h32()?,
                action: Action::get(&mut r)?,
            }),
            6 => VaultInstruction::Finalize,
            7 => VaultInstruction::OpenReceipt { nonce: r.u64()?, intent_digest: r.h32()?, witness_commitment: r.h32()? },
            8 => {
                let offset = u32::from_le_bytes(r.take(4)?.try_into().unwrap());
                let n = u16::from_le_bytes(r.take(2)?.try_into().unwrap()) as usize;
                VaultInstruction::WriteReceiptChunk { offset, data: r.take(n)?.to_vec() }
            }
            t => return Err(WireError::UnknownTag(t)),
        };
        r.end()?;
        Ok(ix)
    }
}

// ------------------------------------------------------------------ verifier call

/// Instruction data of the on-chain FN-DSA-512 verifier the vault calls
/// (`Examples.FnDsa512Verify` in lean-svm; no accounts):
/// `pk[897] || sig[666] || ctx_len u8 || ctx || msg`.
///
/// The program succeeds iff `fn-dsa-vrfy` 0.4.0 accepts the signature in raw-message
/// mode with this domain context, and otherwise fails the whole transaction.
pub fn fndsa_verify_ix_data(pk: &[u8], sig: &[u8], ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    debug_assert_eq!(pk.len(), PK_LENS[FN_DSA_SLOT]);
    debug_assert_eq!(sig.len(), SIG_LENS[FN_DSA_SLOT]);
    debug_assert!(ctx.len() <= 255);
    let mut o = Vec::with_capacity(pk.len() + sig.len() + 1 + ctx.len() + msg.len());
    o.extend_from_slice(pk);
    o.extend_from_slice(sig);
    o.push(ctx.len() as u8);
    o.extend_from_slice(ctx);
    o.extend_from_slice(msg);
    o
}

// ------------------------------------------------------------------ account

pub const STATE_NORMAL: u8 = 0;
pub const STATE_BUNKER: u8 = 1;
pub const STATE_DISENGAGE_PENDING: u8 = 2;
pub const STATE_RECOVERY_PENDING: u8 = 3;

pub const VAULT_DISCRIMINATOR: [u8; 8] = *b"BNKRVLT2";

/// Vault account (the PDA `[VAULT_SEED, vault_seed]`). Fixed size, little
/// endian, field order = byte order. It also holds the vault's lamports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct VaultAccount {
    pub bump: u8,
    pub state: u8,
    pub vault_seed: Hash,
    pub chain_id: Hash,
    /// M-of-N Ed25519 attesters that must co-sign each `SubmitApproved`.
    pub attesters: AttesterSet,
    /// Classical hot key for Normal-mode operations and the panic button.
    pub operator: Pubkey,
    /// Program id of the on-chain FN-DSA-512 verifier ([`NO_VERIFIER`] = none).
    /// Set at `Initialize` and never changed.
    pub verifier: Pubkey,
    /// Policy epoch. Bumped by every key rotation and by recovery.
    pub key_version: u64,
    /// Approval counter: the nonce the next approval must carry.
    pub next_nonce: u64,
    pub primary: [KeyRef; 3],
    pub recovery: [KeyRef; 3],
    /// New primary set while RecoveryPending (zeroed otherwise).
    pub pending_primary: [KeyRef; 3],
    /// SHA-256(policy_preimage(key_version, primary))
    pub policy_hash: Hash,
    /// SHA-256(policy_preimage(key_version, recovery))
    pub recovery_policy_hash: Hash,
    pub disengage_delay: i64,
    pub recovery_delay: i64,
    pub max_intent_ttl: i64,
    pub engaged_at: i64,
    pub disengage_unlock_at: i64,
    pub recovery_unlock_at: i64,
    pub last_intent_hash: Hash,
    pub last_witness_hash: Hash,
}

impl VaultAccount {
    /// 8 disc + 1 layout version + 2 + 4*32 + attester set + 2*8 + 9*33 + 2*32 + 6*8 + 2*32
    pub const LEN: usize = 8 + 1 + 2 + 4 * 32 + AttesterSet::LEN + 2 * 8 + 9 * KeyRef::LEN + 2 * 32 + 6 * 8 + 2 * 32;
    pub const LAYOUT_VERSION: u8 = 3;

    pub fn pack(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(Self::LEN);
        o.extend_from_slice(&VAULT_DISCRIMINATOR);
        o.push(Self::LAYOUT_VERSION);
        o.push(self.bump);
        o.push(self.state);
        o.extend_from_slice(&self.vault_seed);
        o.extend_from_slice(&self.chain_id);
        self.attesters.put(&mut o);
        o.extend_from_slice(&self.operator);
        o.extend_from_slice(&self.verifier);
        o.extend_from_slice(&self.key_version.to_le_bytes());
        o.extend_from_slice(&self.next_nonce.to_le_bytes());
        for k in self.primary.iter().chain(self.recovery.iter()).chain(self.pending_primary.iter()) {
            k.put(&mut o);
        }
        o.extend_from_slice(&self.policy_hash);
        o.extend_from_slice(&self.recovery_policy_hash);
        for v in [
            self.disengage_delay,
            self.recovery_delay,
            self.max_intent_ttl,
            self.engaged_at,
            self.disengage_unlock_at,
            self.recovery_unlock_at,
        ] {
            o.extend_from_slice(&v.to_le_bytes());
        }
        o.extend_from_slice(&self.last_intent_hash);
        o.extend_from_slice(&self.last_witness_hash);
        debug_assert_eq!(o.len(), Self::LEN);
        o
    }

    pub fn unpack(data: &[u8]) -> Result<Self, WireError> {
        if data.len() != Self::LEN {
            return Err(WireError::Truncated);
        }
        let mut r = R { b: data };
        if r.take(8)? != VAULT_DISCRIMINATOR || r.u8()? != Self::LAYOUT_VERSION {
            return Err(WireError::BadDiscriminator);
        }
        let v = VaultAccount {
            bump: r.u8()?,
            state: r.u8()?,
            vault_seed: r.h32()?,
            chain_id: r.h32()?,
            attesters: r.attesters()?,
            operator: r.h32()?,
            verifier: r.h32()?,
            key_version: r.u64()?,
            next_nonce: r.u64()?,
            primary: r.keyrefs()?,
            recovery: r.keyrefs()?,
            pending_primary: r.keyrefs()?,
            policy_hash: r.h32()?,
            recovery_policy_hash: r.h32()?,
            disengage_delay: r.i64()?,
            recovery_delay: r.i64()?,
            max_intent_ttl: r.i64()?,
            engaged_at: r.i64()?,
            disengage_unlock_at: r.i64()?,
            recovery_unlock_at: r.i64()?,
            last_intent_hash: r.h32()?,
            last_witness_hash: r.h32()?,
        };
        r.end()?;
        Ok(v)
    }
}


// ------------------------------------------------------------------ receipts

pub const RECEIPT_DISCRIMINATOR: [u8; 8] = *b"BNKRRCP1";
pub const RECEIPT_OPEN: u8 = 1;
pub const RECEIPT_CONSUMED: u8 = 2;

/// Payload = pk0 | pk1 | pk2 | sig0 | sig1 | sig2 (slots 0..3, fixed sizes).
pub const PAYLOAD_LEN: usize = PK_LENS[0] + PK_LENS[1] + PK_LENS[2] + SIG_LENS[0] + SIG_LENS[1] + SIG_LENS[2];

pub fn pk_range(slot: usize) -> core::ops::Range<usize> {
    let start: usize = PK_LENS[..slot].iter().sum();
    start..start + PK_LENS[slot]
}

pub fn sig_range(slot: usize) -> core::ops::Range<usize> {
    let base: usize = PK_LENS.iter().sum();
    let start: usize = base + SIG_LENS[..slot].iter().sum::<usize>();
    start..start + SIG_LENS[slot]
}

/// The 6 bytes hashed before each signature in the witness commitment.
pub fn witness_entry_header(slot: u8, scheme: u8, sig_len: u32) -> [u8; 6] {
    let l = sig_len.to_le_bytes();
    [slot, scheme, l[0], l[1], l[2], l[3]]
}

/// Approval receipt: a program-owned PDA that publishes one approval's full
/// PQC public keys and signatures, so anyone can re-verify it offline.
/// Header fields below, then `PAYLOAD_LEN` payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptHeader {
    pub bump: u8,
    pub status: u8,
    pub vault: Pubkey,
    pub chain_id: Hash,
    pub nonce: u64,
    pub intent_digest: Hash,
    pub witness_commitment: Hash,
    /// Only the opener may write chunks.
    pub opener: Pubkey,
    /// Payload bytes written so far (append-only).
    pub written: u32,
    // ---- filled when the approval is consumed by SubmitApproved
    pub key_version: u64,
    pub policy_hash: Hash,
    pub expires_at: i64,
    pub action_len: u8,
    pub action: [u8; Action::MAX_LEN],
    pub schemes: [u8; 3],
    pub key_hashes: [Hash; 3],
    pub signer_count: u8,
    /// Attesters that co-signed the SubmitApproved transaction.
    pub signers: [Pubkey; MAX_ATTESTERS],
}

impl Default for ReceiptHeader {
    fn default() -> Self {
        ReceiptHeader {
            bump: 0,
            status: 0,
            vault: [0; 32],
            chain_id: [0; 32],
            nonce: 0,
            intent_digest: [0; 32],
            witness_commitment: [0; 32],
            opener: [0; 32],
            written: 0,
            key_version: 0,
            policy_hash: [0; 32],
            expires_at: 0,
            action_len: 0,
            action: [0; Action::MAX_LEN],
            schemes: [0; 3],
            key_hashes: [[0; 32]; 3],
            signer_count: 0,
            signers: [[0; 32]; MAX_ATTESTERS],
        }
    }
}

impl ReceiptHeader {
    pub const LEN: usize = 8 + 1 + 1 + 1 + 32 + 32 + 8 + 32 + 32 + 32 + 4 + 8 + 32 + 8 + 1 + Action::MAX_LEN + 3 + 96 + 1 + 32 * MAX_ATTESTERS;
    pub const LAYOUT_VERSION: u8 = 1;
    /// Full receipt account size.
    pub const ACCOUNT_LEN: usize = Self::LEN + PAYLOAD_LEN;

    pub fn pack(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(Self::LEN);
        o.extend_from_slice(&RECEIPT_DISCRIMINATOR);
        o.push(Self::LAYOUT_VERSION);
        o.push(self.bump);
        o.push(self.status);
        o.extend_from_slice(&self.vault);
        o.extend_from_slice(&self.chain_id);
        o.extend_from_slice(&self.nonce.to_le_bytes());
        o.extend_from_slice(&self.intent_digest);
        o.extend_from_slice(&self.witness_commitment);
        o.extend_from_slice(&self.opener);
        o.extend_from_slice(&self.written.to_le_bytes());
        o.extend_from_slice(&self.key_version.to_le_bytes());
        o.extend_from_slice(&self.policy_hash);
        o.extend_from_slice(&self.expires_at.to_le_bytes());
        o.push(self.action_len);
        o.extend_from_slice(&self.action);
        o.extend_from_slice(&self.schemes);
        for k in &self.key_hashes {
            o.extend_from_slice(k);
        }
        o.push(self.signer_count);
        for k in &self.signers {
            o.extend_from_slice(k);
        }
        debug_assert_eq!(o.len(), Self::LEN);
        o
    }

    /// Parse the header from the start of a receipt account's data.
    pub fn unpack(data: &[u8]) -> Result<Self, WireError> {
        if data.len() < Self::LEN {
            return Err(WireError::Truncated);
        }
        let mut r = R { b: &data[..Self::LEN] };
        if r.take(8)? != RECEIPT_DISCRIMINATOR || r.u8()? != Self::LAYOUT_VERSION {
            return Err(WireError::BadDiscriminator);
        }
        let mut h = ReceiptHeader {
            bump: r.u8()?,
            status: r.u8()?,
            vault: r.h32()?,
            chain_id: r.h32()?,
            nonce: r.u64()?,
            intent_digest: r.h32()?,
            witness_commitment: r.h32()?,
            opener: r.h32()?,
            written: u32::from_le_bytes(r.take(4)?.try_into().unwrap()),
            key_version: r.u64()?,
            policy_hash: r.h32()?,
            expires_at: r.i64()?,
            action_len: r.u8()?,
            ..Default::default()
        };
        h.action.copy_from_slice(r.take(Action::MAX_LEN)?);
        h.schemes.copy_from_slice(r.take(3)?);
        h.key_hashes = [r.h32()?, r.h32()?, r.h32()?];
        h.signer_count = r.u8()?;
        for k in h.signers.iter_mut() {
            *k = r.h32()?;
        }
        r.end()?;
        Ok(h)
    }

    pub fn action(&self) -> Result<Action, WireError> {
        Action::decode(&self.action[..(self.action_len as usize).min(Action::MAX_LEN)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips() {
        let k = KeyRef { scheme: 2, key_hash: [7; 32] };
        let acts = [
            Action::Withdraw { to: [1; 32], amount: 5 },
            Action::RotateSlot { slot: 1, key: k },
            Action::SetOperator { new_operator: [2; 32] },
            Action::Engage,
            Action::BeginDisengage,
            Action::CancelDisengage,
            Action::BeginRecovery { new_primary: [k; 3] },
            Action::CancelRecovery,
            Action::SetAttesters { set: AttesterSet::new(2, &[[3; 32], [4; 32], [5; 32]]).unwrap() },
        ];
        for a in acts {
            let ix = VaultInstruction::SubmitApproved(Approved {
                key_version: 3,
                nonce: 9,
                expires_at: -1,
                intent_digest: [4; 32],
                policy_commitment: [5; 32],
                witness_commitment: [6; 32],
                action: a,
            });
            assert_eq!(VaultInstruction::unpack(&ix.pack()), Ok(ix.clone()));
            let mut extra = ix.pack();
            extra.push(0);
            assert_eq!(VaultInstruction::unpack(&extra), Err(WireError::TrailingBytes));
        }
        let v = VaultAccount {
            bump: 254,
            state: 3,
            verifier: [0xAA; 32],
            key_version: 7,
            attesters: AttesterSet::new(1, &[[8; 32]]).unwrap(),
            primary: [k; 3],
            last_witness_hash: [9; 32],
            ..Default::default()
        };
        let b = v.pack();
        assert_eq!(b.len(), VaultAccount::LEN);
        assert_eq!(VaultAccount::unpack(&b), Ok(v));

        let mut rh = ReceiptHeader { bump: 9, status: RECEIPT_OPEN, nonce: 4, written: 77, signer_count: 2, ..Default::default() };
        let act = Action::Withdraw { to: [1; 32], amount: 5 };
        let mut ab = Vec::new();
        act.put(&mut ab);
        rh.action[..ab.len()].copy_from_slice(&ab);
        rh.action_len = ab.len() as u8;
        let b = rh.pack();
        assert_eq!(b.len(), ReceiptHeader::LEN);
        assert_eq!(ReceiptHeader::unpack(&b), Ok(rh));
        assert_eq!(rh.action(), Ok(act));
        let ix = VaultInstruction::WriteReceiptChunk { offset: 1000, data: vec![1, 2, 3] };
        assert_eq!(VaultInstruction::unpack(&ix.pack()), Ok(ix.clone()));
        assert_eq!(sig_range(2).end, PAYLOAD_LEN);
        assert_eq!(pk_range(2).end, sig_range(0).start);
    }

    #[test]
    fn initialize_roundtrips_with_verifier() {
        let k = KeyRef { scheme: 2, key_hash: [7; 32] };
        for verifier in [NO_VERIFIER, [0xBB; 32]] {
            let ix = VaultInstruction::Initialize(InitParams {
                vault_seed: [1; 32],
                chain_id: [2; 32],
                attesters: AttesterSet::new(2, &[[3; 32], [4; 32], [5; 32]]).unwrap(),
                operator: [6; 32],
                verifier,
                primary: [k; 3],
                recovery: [k; 3],
                disengage_delay: 10,
                recovery_delay: 20,
                max_intent_ttl: 30,
            });
            assert_eq!(VaultInstruction::unpack(&ix.pack()), Ok(ix.clone()));
            // the verifier sits between the operator and the key sets
            let b = ix.pack();
            let at = 1 + 32 + 32 + AttesterSet::LEN + 32;
            assert_eq!(&b[at..at + 32], &verifier);
        }
    }

    #[test]
    fn fndsa_verifier_ix_layout() {
        let (pk, sig, msg) = ([1u8; 897], [2u8; 666], [3u8; 40]);
        let d = fndsa_verify_ix_data(&pk, &sig, PQC_SIGN_CTX, &msg);
        assert_eq!(d.len(), 897 + 666 + 1 + PQC_SIGN_CTX.len() + msg.len());
        assert_eq!(&d[..897], &pk[..]);
        assert_eq!(&d[897..897 + 666], &sig[..]);
        assert_eq!(d[1563] as usize, PQC_SIGN_CTX.len());
        assert_eq!(&d[1564..1564 + PQC_SIGN_CTX.len()], PQC_SIGN_CTX);
        assert_eq!(&d[1564 + PQC_SIGN_CTX.len()..], &msg[..]);
        assert_eq!(SLOT_SCHEME_IDS[FN_DSA_SLOT], 2);
    }

    #[test]
    fn attester_set_bounds() {
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        assert!(AttesterSet::new(2, &[a, b, c]).is_ok());
        assert!(AttesterSet::new(0, &[a]).is_err());
        assert!(AttesterSet::new(2, &[a]).is_err());
        assert!(AttesterSet::new(1, &[a, a]).is_err());
        assert!(AttesterSet::new(1, &[[0; 32]]).is_err());
        assert!(AttesterSet::new(1, &[[9; 32]; 6]).is_err());
        assert!(AttesterSet::new(5, &[[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]]).is_ok());
        let mut s = AttesterSet::new(1, &[a]).unwrap();
        s.keys[3] = b; // garbage past count
        assert!(!s.is_valid());
    }
}
