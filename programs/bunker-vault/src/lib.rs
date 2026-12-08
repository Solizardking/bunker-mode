//! # bunker-vault (PROTOTYPE, unaudited)
//!
//! On-chain half of Bunker Mode. One program-owned PDA per vault
//! (`[b"bunker-vault", vault_seed]`) holds both the vault's lamports and its
//! state (`bunker_wire::VaultAccount`, `VaultAccount::LEN` bytes, layout
//! version 2, including the M-of-N attester set).
//!
//! ## What the program enforces
//! * the bunker state machine (Normal / Bunker / DisengagePending /
//!   RecoveryPending) and its timelocks, using the Clock sysvar;
//! * the operator (classical Ed25519 transaction signer) path: outside
//!   Normal the operator cannot withdraw or change authority;
//! * for each `SubmitApproved`: that at least M distinct registered
//!   **attesters** (the M-of-N Ed25519 set on `VaultAccount`) signed the
//!   transaction, that a fully written receipt's key hashes and witness
//!   commitment match, that key version, approval counter and expiry match,
//!   that the intent digest equals SHA-256 of the preimage the program
//!   rebuilds from its own chain id, its own address and the submitted
//!   action, and that the attested policy hash equals the stored one;
//! * the per-slot key hashes, the policy hashes it recomputes, and the
//!   last intent / witness hashes.
//!
//! ## What it does NOT do
//! It does **not** verify ML-DSA or SLH-DSA signatures. Those verifiers
//! don't fit SBF (see `bunker-mode/MEASUREMENTS.md`). The M attesters verify
//! them off-chain with `bunker-core` and publish the public keys and
//! signatures in the receipt.
//!
//! FN-DSA-512 (slot 1) is different: if the vault was initialised with a
//! `verifier` program, `SubmitApproved` takes that program's account and
//! calls it by CPI with the slot's public key, signature and the intent
//! preimage the program rebuilt itself. An invalid signature fails the whole
//! transaction. The verifier is a separate program (lean-svm's
//! `Examples.FnDsa512Verify`); the vault only pins its address. A vault with
//! no verifier behaves as before.
//!
//! Still, a colluding quorum of M registered attesters can authorize any
//! action whose ML-DSA and SLH-DSA slots are forged, and, on a vault without
//! a verifier, any action at all. This is a testnet prototype, not
//! trustless post-quantum custody.
#![allow(unexpected_cfgs)]
extern crate alloc;

pub mod processor;

#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint {
    use solana_account_info::AccountInfo;
    use solana_address::Address;
    use solana_program_error::ProgramResult;

    solana_program_entrypoint::entrypoint!(process_instruction);

    fn process_instruction(program_id: &Address, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
        crate::processor::process(program_id, accounts, data)
    }
}
