# Bunker Mode: 3-of-3 PQC cold storage (prototype)

Status: **prototype, unaudited, not deployed.** Built on December 4, 2026 (off-chain model, then the on-chain vault program, then M-of-N attesters and published approval receipts, all the same day) as the first code for milestone 2 ("Clawd testnet account prototype") of [QUANTUM-BUNKER-INTEGRATION.md](https://github.com/8bitsats/SolanaFork/blob/b4567333444d1bf5035f9ad99db390bcf9f8073f/docs/QUANTUM-BUNKER-INTEGRATION.md) in SolanaFork. Nothing here has been independently reviewed, run against Clawd Chain, or touched any public network. It does not make any account, vault or chain quantum-resistant on its own, and it is not a claim to be first.

Code: this repository (the `bunker-mode/` workspace of SolanaFork, synced to main `b4567333`). Raw numbers: [`MEASUREMENTS.md`](../MEASUREMENTS.md).

## What was built

| Path | What it is |
| --- | --- |
| `crates/bunker-pqc` | Scheme-tagged verify for ML-DSA-65, FN-DSA-512 (`fn-dsa` 0.4.0 format) and SLH-DSA-SHA2-128s. Length checks, context binding and error mapping only; all cryptography comes from maintained crates. `no_std`. Feature `signer` adds runtime keygen and signing for tests and tools. |
| `crates/bunker-core` | Deterministic vault model: policy (3 slots, one scheme each), signed-intent encoding, 3-of-3 quorum check, bunker state machine, timelocked disengage, timelocked recovery, SHA-256 commitments. `no_std`, so the same transition code can later run inside a program or native builtin. 16 behaviour tests. |
| `crates/bunker-wire` | Shared byte formats, with no dependencies and `no_std`: the signed-intent and policy preimages, the vault program's instruction data and its account layout. Both `bunker-core` and the program use it, so they can't drift apart. |
| `programs/bunker-vault` | **The on-chain vault program.** It enforces the state machine, timelocks, counter, expiry and hash bindings. It requires M-of-N Ed25519 attesters to co-sign every 3-of-3 approval, and it publishes the full PQC public keys and signatures for each approval in an on-chain receipt. It delegates FN-DSA-512 to the optional pinned verifier by CPI; ML-DSA and SLH-DSA are not verified on chain; see [On-chain vault program](#on-chain-vault-program) and [Trust model](#trust-model). 14 LiteSVM tests. |
| `programs/pqc-verify-bench` | Measurement-only SBF program. It verifies one witness from account data. It is not a vault and holds no funds. |
| `crates/bunker-bench` | Host harness. It runs the SBF program in LiteSVM (local only) and prints sizes, host timings, staging math and in-VM results. |

It is a standalone Cargo workspace, extracted from SolanaFork. It has no dependency on the vendored Solana tree.

## Scheme choices

Each primary slot is pinned to a different NIST PQC scheme. Forging a 3-of-3 approval then needs a break (or key theft) in all three, not just one:

| Slot | Scheme | Family | Crate | Standard status |
| --- | --- | --- | --- | --- |
| 0 | ML-DSA-65 (Dilithium) | Module lattice | RustCrypto `ml-dsa` 0.1.2 | FIPS 204, final |
| 1 | FN-DSA-512 (`fn-dsa-draft-0.4.0`) | NTRU lattice | `fn-dsa` 0.4.0 (T. Pornin) | **Draft.** The crate warns that encodings, pre-hashing and domain separation may change in the final standard. Keys made today may not be interoperable with final FN-DSA. |
| 2 | SLH-DSA-SHA2-128s (SPHINCS+) | Stateless hash-based | RustCrypto `slh-dsa` 0.2.0 | FIPS 205, final |

Two of the three are lattice schemes, so the diversity is partial. SLH-DSA is the slot that depends only on hash-function security. Parameter sets were picked to keep sizes down: ML-DSA-65 is category 3, while Falcon-512 and SLH-DSA-128s are category 1. Each slot's scheme is fixed in `SLOT_SCHEMES`. Every approval is signed with context `ZOLANA-BUNKER-MODE-V1`, which is the FIPS 204/205 context string and the FN-DSA domain context.

None of these crates has had an independent audit for this use. Pin versions, add known-answer vectors, and review them before any custody use.

## Signature and key sizes

Host timings below are from the box used for this build (Intel Xeon, release build). Absolute numbers will vary.

| Scheme | Public key (B) | Signature (B) | Keygen | Sign | Verify |
| --- | --- | --- | --- | --- | --- |
| ML-DSA-65 | 1,952 | 3,309 | 0.6 ms | 1.5–3.1 ms | ~235–258 µs |
| FN-DSA-512 | 897 | 666 | 1.9 ms | 0.2–0.3 ms | ~15–18 µs |
| SLH-DSA-SHA2-128s | 32 | 7,856 | 20 ms | ~150–160 ms | ~148 µs |
| **3-of-3 total** | **2,881** | **11,831** | | | **~0.4 ms** |

The 3-of-3 signatures alone are 9.6× a legacy/v0 packet (1,232 B) and 2.9× a v1 transaction (4,096 B), before any public keys or transaction overhead.

## Authorization model

**Signed intent.** Every PQC approval signs `Intent::signing_bytes()` (`bunker_wire::intent_preimage`, tag `ZOLANA-BUNKER-INTENT-V2`). That's a versioned, fixed-width encoding of `chain_id` (genesis hash), `vault` (the vault PDA address, which also binds the program id), `policy_epoch` (key version), `nonce`, `expires_at` and the complete action. Public keys inside actions appear as a scheme id plus `key_hash = SHA-256("ZOLANA-BUNKER-PK-V1" || scheme || pk)`. That lets the program rebuild the preimage without the 0.9–2 KB keys, and the hash binds the key just as well. A test checks that changing any field changes the bytes. V2 replaced V1's inline keys when the program was added, so nothing signed under V1 carries over.

**Quorum check** (`verify_quorum`). There must be exactly one approval for each of slots 0, 1 and 2, in any order. Each approval's declared scheme must equal the scheme registered for that slot. Structure checks run before any signature verification. Rejections: unknown slot, duplicate slot, missing slot, wrong declared scheme, invalid signature.

**Replay and staleness.** The nonce must equal `next_nonce` and is consumed atomically on success. Any failure leaves the vault unchanged, nonce included. Intents past `expires_at` are rejected, and so are intents whose expiry is more than `max_intent_ttl` away, which keeps pre-signed intents bounded. A policy-epoch mismatch is rejected: every key rotation or recovery bumps the epoch, which invalidates every outstanding signature. Intents for another chain or vault are rejected.

**Policy registration.** `Policy::new` rejects a key tagged with the wrong scheme for its slot, two keys of one scheme, and key bytes that don't decode as the slot's scheme. The same checks apply to `RotateSlot` and to the new policy in `BeginRecovery`.

**Commitments.** `Policy::commitment(epoch)` (= SHA-256 of `bunker_wire::policy_preimage`, built from the three key hashes; the program recomputes the same value), `Intent::digest()` and `witness_commitment(approvals)` are SHA-256 digests. A successful `execute_signed` returns an `ExecutionRecord { policy_commitment, intent_digest, witness_commitment, nonce }`. That record is the on-chain footprint in the placement design below.

## Bunker state machine

```mermaid
stateDiagram-v2
    [*] --> Normal
    Normal --> Bunker: Engage (operator hot key OR PQC 3-of-3)
    Bunker --> DisengagePending: BeginDisengage (PQC 3-of-3)
    DisengagePending --> Bunker: CancelDisengage (operator or PQC) / Engage / any key rotation
    DisengagePending --> Normal: finalize() after disengage_delay
    Normal --> RecoveryPending: BeginRecovery (recovery 3-of-3)
    Bunker --> RecoveryPending: BeginRecovery (recovery 3-of-3)
    DisengagePending --> RecoveryPending: BeginRecovery (recovery 3-of-3)
    RecoveryPending --> Bunker: CancelRecovery (primary 3-of-3)
    RecoveryPending --> Bunker: finalize() after recovery_delay, new primary installed, epoch+1
```

| State | Operator (classical) path | PQC primary 3-of-3 | Recovery 3-of-3 |
| --- | --- | --- | --- |
| Normal | Withdraw, change operator, engage | Everything, including engage and slot rotation | BeginRecovery |
| Bunker | **Frozen**: no withdrawals, no authority changes | Withdraw, rotate slot, set operator, BeginDisengage | BeginRecovery |
| DisengagePending | Frozen, except CancelDisengage | As in Bunker, plus cancel or re-engage | BeginRecovery |
| RecoveryPending | Frozen | Withdraw, rotate, CancelRecovery (veto) | Nothing else |

- **Engage** is cheap on purpose. Anyone holding the operator hot key can freeze the vault.
- **Disengage is timelocked.** It needs PQC 3-of-3 to start, then `disengage_delay` (48 h in the tests) before the permissionless `finalize()`. Restrictions stay on while it's pending. A key rotation during the delay cancels it, because the disengage was approved under the old policy.
- **Emergency recovery** covers a lost or compromised primary key, which would otherwise strand a 3-of-3 vault. A separately registered recovery policy, with the same three-scheme shape and kept offline elsewhere, starts the replacement. Its only power is `BeginRecovery`. After `recovery_delay` (7 days in the tests), `finalize()` installs the new primary and bumps the epoch, so the old primary keys and all their outstanding signatures stop working. Within the delay, the existing primary quorum can veto. That's the defence against stolen recovery keys.

### Deviations from the plan document (for review)

1. **3-of-3 distinct schemes instead of 2-of-3 hybrid Ed25519 AND PQ.** This follows the owner's Bunker Mode brief for cold storage. The plan's hybrid AND rule (each counted signer gives Ed25519 *and* PQ) is not implemented yet. On a real chain, the classical transaction signer would cover the operator path only.
2. **Recovery lands in Bunker, not Normal.** The new keyholders must disengage, which is itself timelocked, before the operator path reopens. This is stricter than the plan's diagram.
3. **The recovery quorum is "stronger" only by a longer delay and separate custody.** It has the same 3-of-3 structure, not a larger threshold.

## Where verification lives: compute and transaction-size findings

The question was whether a program on Clawd Chain or Solana could verify the three signatures inside the SBF VM, or whether verification has to run elsewhere. These are measured results, all local (LiteSVM 0.18.3, `cargo-build-sbf` 4.4.0 / platform-tools v1.57, SBF v3 default). Full output is in `MEASUREMENTS.md`.

**1. Unmodified crates don't fit SBF's stack.** SBF allows 4,096 bytes per stack frame. `cargo-build-sbf` reports these frames:

| Verifier | Largest frame |
| --- | --- |
| ML-DSA-65 (`ml-dsa` inlined) | **156,608 B** (38× the limit) |
| SLH-DSA-SHA2-128s (`slh-dsa` inlined) | **16,064 B** (3.9×) |
| FN-DSA-512 (`fn-dsa-vrfy`) | **6,464 B** (1.6×) |

**2. In the VM, all three fail.** The witness was loaded from account data, with a 256 KiB heap requested through a custom bump allocator:

| Scheme | 1.4M CU (max per tx) | 1e9 CU (uncapped) |
| --- | --- | --- |
| ML-DSA-65 | Exceeded the CU meter: used the **entire 1.4M CU** without finishing | Access violation just below the stack region (stack exhausted) |
| FN-DSA-512 | Access violation (corrupted pointer from the frame overflow) | Same |
| SLH-DSA-SHA2-128s | Exceeded the CU meter: used the **entire 1.4M CU** without finishing | Budget exceeded |

LiteSVM charges the whole budget on a fault, so the CU column only means something where the meter itself tripped. "Over 1.4M CU" for ML-DSA-65 and SLH-DSA is a lower bound measured under undefined behaviour, so treat it as indicative, not as a cost. No valid in-VM CU cost could be measured for any scheme, because none ran to completion.

**3. The inputs don't fit in a transaction.** The three signatures are 11,831 B and the three public keys are 2,881 B. With roughly 1,023 B of payload per legacy write transaction, staging just the signatures into a witness account takes **12 legacy transactions** (8 for SLH-DSA alone), or **4 v1 transactions** if Clawd's pinned Agave and wallets support v1 (unverified). Storing keys on chain means storing the 32-byte commitment plus the keys in an account; address lookup tables don't compress signatures.

**Decision for this milestone.** Verification runs **off-chain**, in `bunker-core`. That's the same deterministic `no_std` code intended for eventual on-chain or builtin use. The chain side holds **commitments and the state machine**: the policy commitment (32 B per epoch), the nonce, the state with its timelock deadlines, and one `ExecutionRecord` per executed intent (4 × 32 B + 8 B). Anyone holding the witness can re-verify any record.

**What this does not give you:** trustless PQ custody. In the off-chain design, whoever submits records to the chain is trusted, and that submitter is normally authenticated with a classical Ed25519 key. This is acceptable for a testnet prototype and for exercising the policy logic. It is not acceptable for real funds.

**Path to enforcement, in order of expected effort:**

1. **An account-aware native builtin or syscall on Clawd's own Agave build.** This is the plan's P0. Host verify costs are 15–258 µs per scheme, about 0.4 ms for all three, so native verification is plausible. It would need its own cost model and DoS bounds, and it needs a custom validator image.
2. **Stack-safe SBF verifiers.** FN-DSA is closest, at 6.4 KB against a 4 KB limit. It would need heap-allocated buffers in `fn-dsa-vrfy` (an upstream patch, not hand-rolled code), then a real CU measurement, then splitting verification across transactions if it's over budget. ML-DSA-65 and SLH-DSA-128s would need far larger changes, and probably more than 1.4M CU each.
3. A combination: one verifier on chain (for example FN-DSA), with the others verified natively or off-chain. That weakens the "all three enforced" property and would have to be disclosed.

## On-chain vault program

`programs/bunker-vault` is a native Solana program (no Anchor) built with `cargo-build-sbf`. It's 117,880 bytes as built here. It has **no fixed program id**: nothing is deployed, and no program keypair is committed. The vault and receipt addresses are PDAs, so whatever id it gets at deploy time is bound into every intent.

### Vault account: PDA `["bunker-vault", vault_seed]`, 758 bytes, program-owned

One account holds both the vault's lamports and its state. The layout is `bunker_wire::VaultAccount`, little-endian, in this field order:

| Field | Bytes | Meaning |
| --- | --- | --- |
| discriminator | 8 | `BNKRVLT2` |
| layout version | 1 | `2` |
| bump | 1 | PDA bump |
| state | 1 | 0 Normal, 1 Bunker, 2 DisengagePending, 3 RecoveryPending |
| vault_seed | 32 | PDA seed |
| chain_id | 32 | Genesis hash bound into every intent |
| attesters | 2 + 5 × 32 | M (threshold), N (count), then up to 5 Ed25519 keys, with unused slots zeroed. Valid sets have 1 ≤ M ≤ N ≤ 5 and distinct, non-zero keys. |
| operator | 32 | Classical hot key: Normal-mode operations and the panic button |
| key_version | 8 | Policy epoch. Bumped by every rotation and by recovery |
| next_nonce | 8 | Approval counter |
| primary[3] | 3 × 33 | Scheme id + key hash per slot (ML-DSA-65, FN-DSA-512, SLH-DSA-128s) |
| recovery[3] | 3 × 33 | Recovery set, same shape |
| pending_primary[3] | 3 × 33 | New primary set while RecoveryPending |
| policy_hash | 32 | SHA-256(policy_preimage(key_version, primary)) |
| recovery_policy_hash | 32 | SHA-256(policy_preimage(key_version, recovery)) |
| disengage_delay, recovery_delay, max_intent_ttl | 3 × 8 | Seconds |
| engaged_at, disengage_unlock_at, recovery_unlock_at | 3 × 8 | Unix seconds (0 when not set) |
| last_intent_hash | 32 | Digest of the last applied approval |
| last_witness_hash | 32 | `witness_commitment` of the last applied approval. Together with `next_nonce - 1`, it locates that approval's receipt. |

### Approval receipt: PDA `["bunker-receipt", vault, nonce (u64 LE), witness_commitment]`, 15,367 bytes

Each 3-of-3 approval gets a program-owned receipt that publishes **the full public keys and the full signatures**. A watcher can then re-verify every approval offline with `bunker-pqc`, using nothing but the account data.

The witness commitment is part of the seed, so nobody can squat the receipt address for a given counter with different bytes. Anyone can open a receipt for their own commitment; opening one for an already-used counter is refused.

| Part | Bytes | Contents |
| --- | --- | --- |
| Header | 655 | discriminator `BNKRRCP1`, layout version, bump, status (1 open, 2 consumed), vault, chain_id, nonce, intent_digest, witness_commitment, opener, bytes written. Filled in when consumed: key_version, policy_hash, expires_at, the action (length-prefixed, up to 163 bytes), the three scheme ids, the three key hashes, and the Ed25519 attesters who co-signed (count + up to 5 keys). |
| Payload | 14,712 | `pk0 (1,952) | pk1 (897) | pk2 (32) | sig0 (3,309) | sig1 (666) | sig2 (7,856)`, in slot order. For `BeginRecovery`, these are the recovery keys. |

Rent for one receipt is **78,714,600 lamports (about 0.079 SOL)**, paid by the opener. Receipts are permanent in this prototype; there is no close instruction yet.

### Instructions

| # | Instruction | Signer(s) | Accounts | What it does |
| --- | --- | --- | --- | --- |
| 0 | `Initialize` | payer | payer, vault PDA, system program | Creates the vault PDA and registers chain id, the M-of-N attester set, operator, the 3 primary and 3 recovery key hashes (each slot must hold its pinned scheme), and the delays. Computes both policy hashes. |
| 1 | `OperatorEngage` | operator | operator, vault | Normal → Bunker (panic button). |
| 2 | `OperatorWithdraw` | operator | operator, vault, destination | Normal only. **Frozen** in every other state. |
| 3 | `OperatorSetOperator` | operator | operator, vault | Normal only. **Frozen** otherwise. |
| 4 | `OperatorCancelDisengage` | operator | operator, vault | DisengagePending → Bunker (tightening only). |
| 5 | `SubmitApproved` | **M attesters** | vault, receipt, (destination for `Withdraw`), then the attester accounts | Applies one 3-of-3-approved action after checking the attesters and the receipt (below). |
| 6 | `Finalize` | none (permissionless) | vault | After the timelock: DisengagePending → Normal, or RecoveryPending → Bunker with the new primary installed and the key version bumped. |
| 7 | `OpenReceipt` | opener | opener, vault, receipt PDA, system program | Creates the receipt for `(nonce, intent_digest, witness_commitment)`. It prefunds rent for the full 15,367 bytes but allocates 10,240 (the CPI create cap); the first chunk write that needs more grows it. |
| 8 | `WriteReceiptChunk` | opener | opener, receipt | Append-only: `offset` must equal the bytes written so far. Only the opener may write, and only while the receipt is open. |

`SubmitApproved` carries `key_version, nonce, expires_at, intent_digest, policy_commitment, witness_commitment, action`. The actions are `Withdraw`, `RotateSlot`, `SetOperator`, `SetAttesters` (replace the whole M-of-N set; 3-of-3 only), `Engage`, `BeginDisengage`, `CancelDisengage`, `BeginRecovery` (checked against the **recovery** policy hash), and `CancelRecovery` (veto). The program checks, in order:

1. **Attesters.** Every account after vault, receipt and the optional destination must be a transaction signer, a member of the set, and distinct, and there must be at least M of them. A non-signer, an outsider or a duplicate fails the whole transaction. The Ed25519 signatures themselves are verified by the Solana runtime, because attesters co-sign the transaction message, and that message contains the full `SubmitApproved` payload.
2. `key_version` matches, `nonce == next_nonce`, `now <= expires_at`, and `expires_at - now <= max_intent_ttl`.
3. It rebuilds the intent preimage from **its own** `chain_id`, **its own** address and the submitted fields and action, and requires `SHA-256(preimage) == intent_digest`.
4. `policy_commitment` equals the stored `policy_hash`, or `recovery_policy_hash` for `BeginRecovery`.
5. **Receipt.** It must sit at the right PDA, be open and fully written, and match the vault, nonce, intent digest and witness commitment. SHA-256 of each published public key must equal the registered key hash for its slot. The program recomputes the witness commitment over the three published signatures and requires it to equal the attested one. That catches any tampering with chunks.
6. The state precondition, and for `Withdraw`, that the destination equals the signed `to` and the vault stays rent-exempt.

Only then does it apply the action, seal the receipt (status consumed, plus key version, policy hash, expiry, action, schemes, key hashes and the co-signing attesters), store `last_intent_hash` and `last_witness_hash`, and increment the counter. Any failure leaves both accounts unchanged.

### Cost per approval (measured in LiteSVM)

| Step | Transactions | CU | Largest tx |
| --- | --- | --- | --- |
| `OpenReceipt` | 1 | 8,425 | 342 B |
| `WriteReceiptChunk` × 15 (1,000-byte chunks) | 15 | 1,695–1,761 each, 25,491 total | 1,211 B (fits the 1,232 B legacy packet) |
| `SubmitApproved(Withdraw)`, 2-of-3 attesters | 1 | 18,204 | 625 B |
| `SubmitApproved(Withdraw)`, 5-of-5 | 1 | 19,316 | 916 B |
| `SubmitApproved(Withdraw)`, 1-of-1 | 1 | 17,855 | 528 B |
| **Total, 2-of-3** | **17 legacy txs** | **about 52k CU** | |

The receipt check in `SubmitApproved`, which hashes about 14.7 KB through the `sol_sha256` syscall, adds about 12k CU over the previous single-attester version (5.8k). With v1 transactions (4,096 B), if Clawd supports them (unverified), the upload would take about 4 chunk transactions instead of 15.

### From an off-chain approval to the transactions

```rust
// Every attester, independently, with the full public keys (learned out of band):
assert_eq!(policy.commitment(onchain.key_version), onchain.policy_hash);
let approved = bunker_core::onchain::attest(&policy, &intent, &approvals)?; // verifies all 3 PQC sigs; identical bytes for every honest attester
// Anyone (e.g. a coordinator) publishes the receipt:
let open = bunker_core::onchain::open_receipt_ix_data(&approved);           // + receipt PDA from onchain::receipt_seeds
let chunks = bunker_core::onchain::receipt_chunks(&bunker_core::onchain::receipt_payload(&policy, &approvals), 1_000);
// Then M attesters co-sign one transaction:
let submit = bunker_wire::VaultInstruction::SubmitApproved(approved).pack();
// Watchers, later, from the receipt account bytes alone:
let report = bunker_core::onchain::watcher_verify(&receipt_account_data)?;
```

`watcher_verify` checks the following, then returns the vault, counter, key version, policy hash, action and co-signing attesters, so the caller can compare them with the vault's history:
- it rebuilds the intent from the receipt and checks its digest;
- it checks the policy hash against the published key hashes;
- it checks each published public key against its key hash;
- it verifies all three signatures with `bunker-pqc`;
- it recomputes the witness commitment.

## Trust model

**Enforced on-chain, trustlessly:**
- the bunker state machine and its timelocks (Clock sysvar);
- operator-path freezes;
- the approval counter, expiry and TTL;
- key-version and policy-hash binding;
- binding of the executed action to the exact intent digest for this chain and this vault;
- withdrawal destination and amount;
- the rent floor;
- **M distinct registered attesters co-signing**;
- **publication of the full PQC public keys and signatures**, consistent with the registered key hashes and the attested witness commitment.

**Enforced for one slot only: FN-DSA-512, through a pinned verifier.** A vault initialised with a `verifier` (a program id stored in `VaultAccount.verifier`, layout version 3) takes that program's account in `SubmitApproved`, after the destination and before the attesters, and calls it by CPI with `pk[897] ‖ sig[666] ‖ ctxLen ‖ ctx ‖ msg`. The public key and signature are the bytes bound by the key hash and witness commitment, the context is `ZOLANA-BUNKER-MODE-V1`, and the message is the intent preimage the program rebuilt itself, so a valid signature over anything else fails. A failed CPI aborts the transaction (the verifier's custom error, 4 for a malformed signature and 5 for a failed norm check, is what the client sees). The vault rejects any account other than the pinned, executable verifier with `BadVerifier`. Measured cost: 566k CU for a withdrawal, so the transaction must raise its compute budget (up to the 1.4M maximum). The verifier is lean-svm's certified `Examples.FnDsa512Verify`, differentially tested against the `fn-dsa-vrfy` crate; it is not built in this repository (tests take `FNDSA_VERIFIER_SO`).

**Not enforced: the ML-DSA and SLH-DSA signatures.** The program still cannot verify them, and on a vault with no verifier it cannot verify FN-DSA either. The published receipt is *consistent* (right keys, right commitment), but whether its signatures are *valid* is only checked off-chain: by each honest attester before co-signing, and by any watcher afterwards.

What that means in practice:

- **One compromised attester key can no longer act alone** (with M ≥ 2). It can't withdraw, rotate keys, replace the attester set or start a disengage. Taking over the vault through the approval path now needs M of the N classical attester keys.
- **A colluding quorum of M attesters can still authorize anything** that passes the binding checks, by publishing garbage "signatures" and co-signing. The test `colluding_quorum_is_detectable_not_prevented` shows exactly this: the forged withdrawal lands. What changed is that the forgery is now **public and attributable**. The receipt holds the bogus signature bytes and names the attesters who co-signed it, and `watcher_verify` flags it immediately (`Signature { slot: 0 }`). Before, a watcher needed the witness from somewhere else. Now it's on-chain at a derivable address for every approval.
- **Detection is not prevention.** Nothing automatic happens when a watcher flags a receipt. A watcher holding the operator key could hit `OperatorEngage` to freeze the vault. But engaging doesn't stop the approval path (that's the path that works *in* Bunker), so a colluding quorum that already acted has already acted. The timelocks only protect transitions out of Bunker, recovery, and anything an attacker would need a disengage for.
- **Against a quantum adversary this still fails.** Attesters, operator and fee payer are all classical Ed25519 keys. An adversary who can forge Ed25519 can impersonate M attesters as easily as one. Multi-attester and published signatures raise the **classical** compromise bar and make abuse auditable. They provide **no post-quantum protection**.
- **Upgrade authority.** If the program is deployed upgradeable, the upgrade authority can replace all of this. It should be made immutable or governed by the same policy before holding anything of value.

So this remains a **testnet prototype of the policy, state machine and audit trail, not trustless post-quantum custody.** That still needs on-chain PQC verification: a native verifier on Clawd's validator, or stack-safe SBF verifiers.

**Operational guidance for a testnet deployment:**
- choose attesters run by independent operators on independent infrastructure;
- run at least one watcher that calls `watcher_verify` on every new receipt and alerts;
- keep the operator key with the watcher as a circuit breaker;
- keep long disengage and recovery delays.

## Reproducing

```sh
cargo-build-sbf --manifest-path programs/bunker-vault/Cargo.toml       # vault program (tests also build it if missing)
cargo test --workspace --release        # 18 model + 4 scheme + 2 wire + 14 LiteSVM vault-program tests
cargo test -p bunker-vault --release -- --nocapture cost_report   # tx counts, sizes, CU, rent
cargo-build-sbf --manifest-path programs/pqc-verify-bench/Cargo.toml   # prints the frame-size errors above
cargo run -p bunker-bench --release      # sizes, timings, staging math, LiteSVM results
```

Test keys are generated at runtime from the OS RNG and never written to disk. `cargo-build-sbf` writes a throwaway program keypair to `target/deploy/`. It is gitignored (`target/` and `*keypair*.json`) and must not be committed.

## Tests

| Requirement | Test (`crates/bunker-core/tests/vault.rs`) |
| --- | --- |
| Valid 3-of-3, any order | `valid_3_of_3_withdraw_and_record` |
| Any single-scheme failure: corrupted sig, impostor key, sig over another intent, per slot | `any_single_scheme_failure_rejects` |
| Missing, duplicate or unknown signer | `missing_or_duplicate_signer_rejects` |
| Replay, future nonce, expired, expiry too far, cross-chain, cross-vault, stale epoch | `replayed_and_stale_messages_reject` |
| Wrong-scheme key in a slot (registration, duplicate scheme, mislabeled bytes, rotation) | `wrong_scheme_key_in_slot_rejected`, `rotating_a_slot_to_the_wrong_scheme_is_rejected` |
| Approval declaring the wrong scheme, or sigs swapped between slots | `approval_declaring_wrong_scheme_rejected` |
| Engage blocks withdrawals and authority changes except via PQC | `engage_blocks_withdrawals_and_authority_changes`, `pqc_quorum_can_engage_too` |
| Disengage timelock (early, exact boundary, restrictions while pending) | `disengage_respects_timelock` |
| Cancelling a disengage (operator, PQC, re-engage, rotation) | `pending_disengage_can_be_cancelled` |
| Recovery: only the recovery quorum starts it, timelock, old keys die, new keys work | `recovery_replaces_lost_primary_after_timelock` |
| Primary veto of a recovery | `primary_can_veto_recovery` |
| Recovery rejects a malformed new policy | `recovery_rejects_bad_new_policy` |
| Every intent field is bound | `intent_encoding_binds_every_field` |

On-chain program (`programs/bunker-vault/tests/litesvm.rs`, LiteSVM 0.18.3, real PQC signatures and Ed25519 attesters generated in memory):

| Requirement | Test |
| --- | --- |
| Initialize layout; policy hashes equal `bunker-core` commitments; double init rejected; attester-set bounds (M > N, duplicates rejected; 1-of-1 and 5-of-5 allowed) | `initialize_layout_bounds_and_double_init` |
| M-of-N happy path with any M-subset, and with all N | `m_of_n_happy_path_and_any_m_subset` |
| Reject M-1 attesters, a duplicated attester, an unknown attester (alone or alongside a quorum), and a listed but unsigned attester | `rejects_m_minus_1_duplicate_and_unknown_attesters` |
| Rotate the attester set via 3-of-3; invalid set refused; old attesters rejected; new threshold enforced | `rotate_attester_set_via_3_of_3` |
| Receipt required; partially uploaded receipt rejected; out-of-order, overflowing and non-opener chunks rejected; no reopen; no writes after consumption | `receipt_required_and_incomplete_rejected` |
| Tampered signature (witness mismatch), swapped public key (key-hash mismatch), receipt for a different intent digest | `tampered_receipt_bytes_rejected` |
| Published bytes equal exactly what `bunker-pqc` verified; watcher re-verifies from raw account data; watcher catches tampered bytes | `published_bytes_match_and_watcher_reverifies` |
| A colluding M-of-N quorum forging approvals succeeds on-chain but is flagged by the watcher (honest attesters refuse) | `colluding_quorum_is_detectable_not_prevented` |
| With a verifier pinned, a forged or wrong-intent FN-DSA signature is rejected even with a full quorum; forged ML-DSA/SLH-DSA still land and are flagged (ignored tests, need `FNDSA_VERIFIER_SO`) | `verified_vault_rejects_forged_fn_dsa_even_with_full_quorum`, `verified_vault_rejects_a_valid_signature_over_a_different_intent`, `verified_vault_still_cannot_see_the_other_two_slots` |
| Only the pinned executable verifier account is accepted; recovery path is verified too | `verified_vault_requires_the_pinned_verifier_account`, `verified_recovery_path_is_checked_too` |
| Engage blocks withdraw and authority change without approval (operator frozen, swapped action, wrong policy, wrong destination, 2-of-3 refused); full path lands while engaged | `engage_blocks_withdraw_and_authority_change_without_approval` |
| Approved operator change and slot rotation while engaged; old key rejected after rotation; wrong-scheme rotation refused | `approved_authority_changes_land_while_engaged` |
| Disengage timelock (early by 1 s, exact boundary, frozen while pending) and both cancel paths | `disengage_timelock_enforced` |
| Recovery: primary keys can't start it, veto, timelock, recovery receipt verifies under the recovery policy, new keys work, old keys dead | `recovery_veto_then_recovery_finalizes` |
| Wrong vault, wrong key version, expired, replayed counter, receipt for a used counter | `replay_wrong_vault_key_version_and_expiry_rejected` |
| Tx counts, sizes, CU and rent (prints only) | `cost_report` |

`bunker-pqc` unit tests cover round-trip, wrong message, wrong context, bit flips and other-key rejection for each scheme; rejection of cross-scheme keys and signatures; encoded sizes; and a check that `Debug` never prints secret material.

## Known gaps

- **The vault program trusts an M-of-N quorum of classical Ed25519 attesters for the PQC check** (see [Trust model](#trust-model)). A native PQC verifier, or stack-safe SBF verifiers, are still needed for trustless custody. Watchers aren't wired to anything automatic: there's no on-chain challenge or slashing, and a flagged receipt doesn't freeze the approval path.
- **Receipts cost about 0.079 SOL each and can't be closed.** Abandoned (never-submitted) receipts also strand their rent. Each approval takes 17 legacy transactions.
- **The vault program holds native lamports only.** No SPL tokens, no CPI allowlist, no events beyond `msg!` logs.
- **The recovery key set can't be rotated** (in the model or on-chain), and there is no way to close a vault.
- **No known-answer test vectors.** Tests are round-trip only, against the pinned crate versions. There are no cross-implementation or cross-platform vectors yet (milestone 2 evidence list).
- **FN-DSA is pre-standard**, and Falcon signing uses floating-point emulation on non-x86/ARM targets. Side channels in owner-device signing have not been reviewed.
- **No hybrid Ed25519 AND PQ rule**, no per-intent spend limits or destination allowlist in Bunker, and no rate limits.
- **Not covered:** token delegates, mint and freeze authorities, upgrade authority, and bridge custody. The plan requires every authority that can move assets to be routed through the policy. The vault program's own upgrade authority would be a bypass unless it's made immutable or put under this policy.
- **SLH-DSA registration** only checks that the public key is 32 bytes. Any 32 bytes form a syntactically valid key, so proof of possession at registration (as the plan recommends) is still to do.
- **Staged-witness accounts** (sealing to intent and epoch, atomic consumption, rent bounds) are not implemented.

## Next milestones

1. **Pin the baseline.** Confirm Clawd's Agave version, active features and v1 transaction support (milestone 1 in the plan).
2. **Native verifier spike.** Build an account-aware builtin on a local Agave fork for the three verifiers, with deterministic cost accounting, input bounds and activation tests. Measure CU-equivalent cost on localnet.
3. **Harden the vault program further.** A receipt close and rent-reclaim path; a watcher service plus an on-chain challenge window (delay approved outflows above a limit so a flagged receipt can trigger a freeze before funds move); SPL token custody; recovery-set rotation; and an immutable deploy or an upgrade authority under the PQC policy. Then a localnet deploy against Clawd's pinned Agave.
4. **Stack-safe FN-DSA in SBF.** Work upstream on heap buffers in `fn-dsa-vrfy`, then measure real CU.
5. **Known-answer vectors and proof of possession** at registration and rotation.
6. **Hybrid rule and Bunker spend policy** (limits, allowlists), then an external review before anything holds real value.

## Browser wallet signer (`crates/bunker-wasm`, experimental)

`bunker-wasm` exposes slot key derivation, signing under `ZOLANA-BUNKER-MODE-V1`, verification, key hashes, the policy hash and the intent preimage as a WebAssembly module with a plain C ABI and no imports. The Clawd Connect Chrome extension uses it for an opt-in, experimental Bunker Mode.

- **Derivation.** Each slot key comes from a 32-byte slot seed through `SHA-256("ZOLANA-BUNKER-SLOT-KDF-V1" || scheme || label || seed)` (`bunker-pqc`, feature `seeded`). The extension derives the three slot seeds from its BIP39 seed with HMAC-SHA256 and a key version, so the recovery phrase restores the keyset and a new key version rotates all three keys.
- **Entropy.** The module has no RNG. FN-DSA signing is seeded from 32 bytes the host draws from `crypto.getRandomValues` for every signature; ML-DSA-65 and SLH-DSA sign deterministically.
- **Weaker than the design target.** One browser profile holds all three slot seeds. That keeps the scheme diversity (two lattice families plus a hash-based scheme) but drops the separate-device property the 3-of-3 policy is meant to give: malware on that one machine can sign with all three slots. For real holdings each slot belongs on a separate offline device.
- **Not constant-time.** FN-DSA signing uses floating-point Gaussian sampling, and nothing about wasm in a browser makes timing guarantees.
- **Scope.** Signing an intent is not a Solana transaction. Accounts, fees, the operator and the attesters stay Ed25519, as in the trust model at the top of the README. Devnet and test chain only.
- **Vectors.** `cargo run -p bunker-wasm --example vectors` prints the public-key hashes, key hashes, policy hash and a withdraw preimage for fixed seeds. The extension's tests assert the same values.
