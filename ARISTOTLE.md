# Formally verify bunker-mode

Verify the Rust in this workspace as submitted. Properties are about the functions and types named below. Do not rewrite the sources. A property that is false is a refutation, not a reason to edit the program.

This file is the specification. Prove each named requirement independently. A requirement that depends on a function you cannot handle stays unverified; the others still go through.

## Build pin

Verify the release profile in the workspace `Cargo.toml`: `opt-level = 3` and `overflow-checks = true`. With that flag, overflowing integer addition, subtraction, multiplication, negation, and shifts panic. Do not verify the default release profile, where those operations wrap.

Verify the vault program as Rust built with `target_os = "solana"`, the `process` function in `programs/bunker-vault`. Do not verify sBPF bytecode, the Anza sBPF layout, or a deployed program id. Host tests and `bunker-bench` are not proof targets.

## Verification boundary

- **Assumed contracts.** The bodies of `ml-dsa`, `fn-dsa`, `fn-dsa-vrfy`, and `slh-dsa` are assumed contracts, not proof targets. `verify` returns `Ok(())` only when that scheme's maintained crate would accept the public key, message, context, and signature, and returns `Err` otherwise. `check_public_key` returns `Ok(())` only when the maintained crate would accept the bytes as a public key of that scheme. State-machine requirements call these functions. They do not unfold those crate bodies. A signature check accepts only when the maintained crate would.
- **Out of scope.** sBPF stack, heap, and bytecode layout. Equivalence of the deployed `.so` to this Rust. SPL token custody. Closing a receipt. An Ed25519-AND-PQC hybrid. Spend limits. Stopping a colluding attester quorum.
- **Runtime assumptions.** Solana syscalls used by `process` — the Clock sysvar, SHA-256 (`solana_sha256_hasher`), program-derived addresses, and cross-program invocation into the System program — behave as the Solana runtime's assumed contracts. Log output is discarded. Programs invoked through CPI are not verified. For the optional FN-DSA verifier, CPI success is an assumed interface result, not a proof of signature validity or executable identity. R6 is a runtime-transaction atomicity requirement; a raw host call without rollback is a separate model.
- **Not reached.** `bunker-bench` and `pqc-verify-bench` are measurement tools. No requirement reaches them. Say so in the boundary.

## Requested evidence

For each requirement, report proved or refuted.

- For every refutation, give a counterexample program: a sequence of calls, or one `process` invocation with account inputs, on which the requirement fails.
- List the assumptions you added, including any precondition that was not written here.
- List the functions no property reaches, and the functions you cannot handle yet.

## Non-claims

- **N1. Conditional verification only.** `process` never verifies ML-DSA or SLH-DSA; it delegates slot 1 FN-DSA verification to a pinned executable program via CPI when `VaultAccount.verifier != NO_VERIFIER`. With no verifier, all three checks are off-chain. CPI success alone does not establish cryptographic correctness or verifier binary identity.
- **N2. A colluding M-of-N attester set is not prevented.** If M distinct registered attesters co-sign `VaultInstruction::SubmitApproved` and the receipt bindings match, `process` may apply the action when the published ML-DSA or SLH-DSA signatures would fail `verify`, and when FN-DSA would fail if no verifier is configured. With a pinned, correct FN-DSA verifier, that slot must pass. That is the threat the receipt records. It is not a bug in these requirements.

## R1. 3-of-3 quorum

**Functions and types.** `verify_quorum`, `Policy`, `Approval`, `verify`, `Scheme`.

**Preconditions.** `policy` was built by `Policy::new`, so slot 0 is ML-DSA-65, slot 1 is FN-DSA-512, and slot 2 is SLH-DSA-SHA2-128s. `verify` is the assumed contract above. `msg` is the byte string the approvals were made over.

**Requirement.** `verify_quorum` returns `Ok(())` if and only if `approvals` contains exactly one `Approval` for each slot 0, 1, and 2, in any order, each `Approval::scheme` equals that slot's registered scheme, and `verify` accepts that slot's public key, `msg`, the bunker context, and `Approval::sig`. It returns `Err` when a slot is missing, a slot appears twice, a scheme id does not match the slot, a slot index is not 0, 1, or 2, or `verify` rejects the signature. It does not require a particular order.

## R2. A rejected approval leaves nonce and state unchanged

**Functions and types.** `Vault::execute_signed`, `Vault::next_nonce`, `Vault::state`, `Vault::balance`, `Vault::operator`, `Vault::primary`, `Vault::recovery`, `Intent`, `Approval`.

**Preconditions.** `vault` is any value `execute_signed` can be called on. The rejection is one of: quorum failure from R1 (`InvalidSignature`, `MissingSigner`, `DuplicateSigner`, `WrongScheme`, `UnknownSlot`), `BadNonce`, `Expired`, `ExpiryTooFar`, `WrongDomain`, or `StaleEpoch`. `policy_epoch` is not `u64::MAX`. The action's lamport amount does not exceed the balance.

**Requirement.** If `execute_signed` returns `Err` for one of those rejected approvals, `next_nonce`, `state`, `balance`, `operator`, `primary`, and `recovery` are unchanged, and a later call with a valid quorum for the same nonce can still succeed.

## R3. Outside Normal the operator cannot withdraw or change authority

**Functions and types.** `Vault::operator_action`, `OperatorAction`, `Vault::execute_signed`, `Action`, `State`.

**Preconditions.** `caller` is the vault's operator. For the approved path, the intent's domain, nonce, expiry, and epoch match the vault, and `verify_quorum` accepts the approvals under R1.

**Requirement.** If `state` is not `State::Normal`, `operator_action` with `OperatorAction::Withdraw` or `OperatorAction::SetOperator` returns `Err` and leaves the vault unchanged. In that same state, `execute_signed` of `Action::Withdraw` or `Action::SetOperator` still applies when the preconditions hold: the balance or operator changes and `next_nonce` increases by one.

## R4. Disengage and recovery do not finalize before their delays

**Functions and types.** `Vault::finalize`, `State::DisengagePending`, `State::RecoveryPending`, and the vault program's `finalize` reached from `process` on `VaultInstruction::Finalize`.

**Preconditions.** The vault is `DisengagePending` or `RecoveryPending`, and `now` (core) or the Clock sysvar (program) is strictly less than the stored unlock time. No other account is required for the core function. For `process`, the vault account is owned by the program and its data is a `VaultAccount` that `unpack` accepts.

**Requirement.** `Vault::finalize` returns `Err` and does not change `state`, the primary policy, or `policy_epoch`. `process` of `Finalize` returns an error and does not change the vault account data.

## R5. Recovery installs the new primary and bumps the epoch

**Functions and types.** `Vault::finalize`, `Vault::policy_epoch`, `Vault::primary`, `process`, `VaultInstruction::Finalize`, `VaultAccount`, `bump_key_version` is private; the observable fields are `VaultAccount::primary`, `VaultAccount::key_version`, and `VaultAccount::state`.

**Preconditions.** State is recovery-pending, the unlock time has been reached, and the current epoch is not `u64::MAX`. The pending primary is three well-formed slot keys.

**Requirement.** After a successful finalize, the primary policy is the pending primary, the state is bunker (not Normal), and the policy epoch (`policy_epoch` in core, `key_version` on `VaultAccount`) is one greater than before. An `execute_signed` or `SubmitApproved` whose epoch or key version is the old value returns `Err` and does not apply, including when its approvals were valid under the old primary.

## R6. Every instruction applies or leaves accounts unchanged

**Functions and types.** `process`, `VaultInstruction`, `VaultInstruction::unpack`, `VaultAccount`, `VaultAccount::pack`, `VaultAccount::unpack`.

**Preconditions.** `program_id` is the vault program. `accounts` and `data` are attacker-supplied. `data` either fails `VaultInstruction::unpack` or decodes to one instruction. Each account's owner, signer bit, writable bit, lamports, and data are arbitrary. The Clock, rent, SHA-256, PDA, and System CPI contracts hold.

**Requirement.** For each `VaultInstruction` variant, `process` either applies that variant's transition (the state change its success path writes, including lamport movement for a withdraw) or returns `Err` and leaves every account's data and lamports unchanged.

## R7. SubmitApproved needs M signers and a matching receipt

**Functions and types.** `process`, `VaultInstruction::SubmitApproved`, `Approved`, `VaultAccount`, `AttesterSet`, `ReceiptHeader`, `key_hash_preimage`, `witness_commitment`, `intent_preimage`, `policy_preimage`.

**Preconditions.** The vault account `unpack`s as a `VaultAccount` owned by the program. `AttesterSet::threshold` is M and `AttesterSet::count` is N, with `1 <= M <= N <= 5`. The receipt account is the PDA the program derives for this vault, nonce, and witness commitment.

**Requirement.** `process` applies `SubmitApproved` only if at least M of the trailing accounts are transaction signers, their keys are distinct and members of `VaultAccount::attesters`, and the receipt is fully written (`written` covers the payload) with public-key hashes matching the policy's `key_hash_preimage` values and a witness commitment matching the published signatures. A missing signer, a duplicate signer, an unknown signer, a short receipt, a mismatched key hash, or a mismatched witness commitment makes `process` return `Err` and leave the vault's `next_nonce` and `state` unchanged. ML-DSA and SLH-DSA remain off-chain; FN-DSA is conditional on the configured verifier (N1, R9).

## R8. Intent and policy preimages bind every field

**Functions and types.** `intent_preimage`, `policy_preimage`, `key_hash_preimage`, `Intent::signing_bytes`, `VaultInstruction::pack`, `VaultInstruction::unpack`, `VaultAccount::pack`, `VaultAccount::unpack`.

**Preconditions.** Inputs are in-range values of the named types. For `pack` / `unpack`, the buffer length is the length that `pack` writes (`VaultAccount::LEN` for a vault account).

**Requirement.** `intent_preimage` changes if any of chain id, vault, key version, nonce, expiry, or action changes. `Intent::signing_bytes` is that preimage. `policy_preimage` changes if the key version or any of the three key refs changes. `key_hash_preimage` changes if the scheme id or the public-key bytes change. `VaultInstruction::unpack` of `pack` output returns the same instruction, and `VaultAccount::unpack` of `pack` output returns the same account. A truncated or trailing-length buffer is an error from `unpack`.

## R9. Conditional FN-DSA delegation (current V1)

**Functions and types.** `submit_approved`, `check_and_consume_receipt`, `verify_fn_dsa_on_chain`, `VaultAccount.verifier`, `NO_VERIFIER`.

**Requirement.** For a successful approval with a nonzero verifier, the supplied executable must match the stored program ID and the CPI must succeed for the registered policy's slot-1 public key, receipt signature, domain context and reconstructed intent. This includes recovery-policy approvals. A rejected CPI must leave all transaction state unchanged under Solana rollback semantics. The no-verifier legacy path is explicitly not PQ-enforced. Establish these claims only relative to the assumed CPI contract; verifier implementation, upgrade authority, binary identity and full runtime correspondence are separate obligations.

**Status:** unproved; see [V2 research design](docs/BUNKER-V2.md).
