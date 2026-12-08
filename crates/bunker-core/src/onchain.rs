//! Bridge between off-chain 3-of-3 approvals and the vault program, plus a
//! watcher that re-verifies published receipts.
//!
//! Flow for one approval (see `docs/BUNKER-MODE.md`):
//! 1. Each attester independently runs [`attest`] (verifies all three PQC
//!    signatures against the full public keys) and gets identical bytes.
//! 2. Anyone opens the receipt PDA ([`open_receipt_ix_data`]) and uploads
//!    [`receipt_payload`] (public keys + signatures) in chunks
//!    ([`receipt_chunks`]).
//! 3. M attesters co-sign one transaction carrying `SubmitApproved`
//!    ([`attest_ix_data`]); the program checks the receipt against the
//!    intent digest, witness commitment and registered key hashes.
//! 4. Watchers fetch the receipt account and run [`watcher_verify`].
//!
//! The program does not verify ML-DSA or SLH-DSA signatures; steps 1 and 4 do.
//! It does verify the FN-DSA-512 signature itself, by CPI to a verifier
//! program, if the vault was initialised with one (see [`init_params_with_verifier`]).

use crate::{verify_quorum, witness_commitment, Approval, BunkerError, Hash, Intent, Policy, Pubkey, Vault};
use alloc::vec::Vec;
use bunker_pqc::{verify, Scheme, BUNKER_CTX, SLOT_SCHEMES};
use bunker_wire::{
    intent_preimage, key_hash_preimage, pk_range, policy_preimage, sig_range, Approved, InitParams, KeyRef, ReceiptHeader,
    VaultInstruction, WireError, NO_VERIFIER, PAYLOAD_LEN, RECEIPT_CONSUMED, RECEIPT_SEED,
};
use sha2::{Digest, Sha256};

fn sha256(b: &[u8]) -> Hash {
    Sha256::digest(b).into()
}

/// Approvals sorted by slot (the canonical order used for the witness
/// commitment and the receipt payload).
fn canonical(approvals: &[Approval]) -> Vec<Approval> {
    let mut v = approvals.to_vec();
    v.sort_by_key(|a| a.slot);
    v
}

/// Verify `approvals` for `intent` under `policy` (the primary policy, or
/// the recovery policy for `BeginRecovery`) and build the `SubmitApproved`
/// payload. Deterministic: every honest attester gets the same bytes.
pub fn attest(policy: &Policy, intent: &Intent, approvals: &[Approval]) -> Result<Approved, BunkerError> {
    let msg = intent.signing_bytes();
    verify_quorum(policy, &msg, approvals)?;
    Ok(Approved {
        key_version: intent.policy_epoch,
        nonce: intent.nonce,
        expires_at: intent.expires_at,
        intent_digest: sha256(&msg),
        policy_commitment: policy.commitment(intent.policy_epoch),
        witness_commitment: witness_commitment(&canonical(approvals)),
        action: intent.action.to_wire(),
    })
}

/// [`attest`] and pack as instruction data.
pub fn attest_ix_data(policy: &Policy, intent: &Intent, approvals: &[Approval]) -> Result<Vec<u8>, BunkerError> {
    Ok(VaultInstruction::SubmitApproved(attest(policy, intent, approvals)?).pack())
}

/// `OpenReceipt` data for an attested approval.
pub fn open_receipt_ix_data(a: &Approved) -> Vec<u8> {
    VaultInstruction::OpenReceipt { nonce: a.nonce, intent_digest: a.intent_digest, witness_commitment: a.witness_commitment }.pack()
}

/// Seeds of the receipt PDA (derive with the program id).
pub fn receipt_seeds(vault: &Pubkey, a: &Approved) -> [Vec<u8>; 4] {
    [RECEIPT_SEED.to_vec(), vault.to_vec(), a.nonce.to_le_bytes().to_vec(), a.witness_commitment.to_vec()]
}

/// pk0 | pk1 | pk2 | sig0 | sig1 | sig2 — exactly what the program stores.
pub fn receipt_payload(policy: &Policy, approvals: &[Approval]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PAYLOAD_LEN);
    for i in 0..3 {
        out.extend_from_slice(&policy.slot(i).pk);
    }
    for a in canonical(approvals) {
        out.extend_from_slice(&a.sig);
    }
    out
}

/// `WriteReceiptChunk` instruction data for `payload`, `chunk` bytes each.
pub fn receipt_chunks(payload: &[u8], chunk: usize) -> Vec<Vec<u8>> {
    payload
        .chunks(chunk)
        .enumerate()
        .map(|(i, c)| VaultInstruction::WriteReceiptChunk { offset: (i * chunk) as u32, data: c.to_vec() }.pack())
        .collect()
}

/// `Initialize` parameters for an on-chain vault mirroring `vault`'s config.
/// `vault.vault_id()` must be the PDA derived from `vault_seed`.
pub fn init_params(vault: &Vault, vault_seed: Hash) -> InitParams {
    init_params_with_verifier(vault, vault_seed, NO_VERIFIER)
}

/// [`init_params`] for a vault that checks its FN-DSA-512 slot on-chain by
/// calling `verifier` (the program id of the lean-svm `FnDsa512Verify`
/// program) on every `SubmitApproved`. The choice is permanent for the vault.
pub fn init_params_with_verifier(vault: &Vault, vault_seed: Hash, verifier: Pubkey) -> InitParams {
    let c = vault.config();
    InitParams {
        vault_seed,
        chain_id: c.chain_id,
        attesters: c.attesters,
        operator: c.operator,
        verifier,
        primary: c.primary.key_refs(),
        recovery: c.recovery.key_refs(),
        disengage_delay: c.disengage_delay,
        recovery_delay: c.recovery_delay,
        max_intent_ttl: c.max_intent_ttl,
    }
}

// ------------------------------------------------------------------ watcher

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchError {
    Wire(WireError),
    NotConsumed,
    IncompletePayload,
    IntentDigest,
    PolicyHash,
    WrongScheme { slot: u8 },
    KeyHash { slot: u8 },
    Signature { slot: u8 },
    WitnessCommitment,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchReport {
    pub vault: Pubkey,
    pub nonce: u64,
    pub key_version: u64,
    pub policy_hash: Hash,
    pub action: bunker_wire::Action,
    pub attesters: Vec<Pubkey>,
}

/// Independently re-verify a consumed approval receipt from its raw
/// account data alone: rebuild the intent, check key hashes and the policy
/// hash, verify all three PQC signatures with `bunker-pqc`, and recompute
/// the witness commitment. Compare `report.policy_hash` with the vault's
/// history (and `report.attesters` with its attester set) to finish the
/// audit; an `Err` means the attesters signed off on something invalid.
pub fn watcher_verify(receipt: &[u8]) -> Result<WatchReport, WatchError> {
    let h = ReceiptHeader::unpack(receipt).map_err(WatchError::Wire)?;
    if h.status != RECEIPT_CONSUMED {
        return Err(WatchError::NotConsumed);
    }
    if h.written as usize != PAYLOAD_LEN || receipt.len() < ReceiptHeader::LEN + PAYLOAD_LEN {
        return Err(WatchError::IncompletePayload);
    }
    let payload = &receipt[ReceiptHeader::LEN..ReceiptHeader::LEN + PAYLOAD_LEN];
    let action = h.action().map_err(WatchError::Wire)?;
    let msg = intent_preimage(&h.chain_id, &h.vault, h.key_version, h.nonce, h.expires_at, &action);
    if sha256(&msg) != h.intent_digest {
        return Err(WatchError::IntentDigest);
    }
    let refs: [KeyRef; 3] = [0, 1, 2].map(|i| KeyRef { scheme: h.schemes[i], key_hash: h.key_hashes[i] });
    if sha256(&policy_preimage(h.key_version, &refs)) != h.policy_hash {
        return Err(WatchError::PolicyHash);
    }
    let mut approvals = Vec::with_capacity(3);
    for (i, scheme) in SLOT_SCHEMES.iter().enumerate() {
        let slot = i as u8;
        if h.schemes[i] != *scheme as u8 {
            return Err(WatchError::WrongScheme { slot });
        }
        let pk = &payload[pk_range(i)];
        let sig = &payload[sig_range(i)];
        if sha256(&key_hash_preimage(*scheme as u8, pk)) != h.key_hashes[i] {
            return Err(WatchError::KeyHash { slot });
        }
        verify(Scheme::from_u8(h.schemes[i]).unwrap(), pk, &msg, BUNKER_CTX, sig).map_err(|_| WatchError::Signature { slot })?;
        approvals.push(Approval { slot, scheme: h.schemes[i], sig: sig.to_vec() });
    }
    if witness_commitment(&approvals) != h.witness_commitment {
        return Err(WatchError::WitnessCommitment);
    }
    Ok(WatchReport {
        vault: h.vault,
        nonce: h.nonce,
        key_version: h.key_version,
        policy_hash: h.policy_hash,
        action,
        attesters: h.signers[..(h.signer_count as usize).min(h.signers.len())].to_vec(),
    })
}
