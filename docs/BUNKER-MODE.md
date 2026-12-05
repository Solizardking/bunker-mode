# Bunker Mode: 3-of-3 PQC cold storage (prototype)

Status: **prototype, unaudited, not deployed.** Built on December 4, 2026 as the first code for milestone 2 ("Clawd testnet account prototype") of [`QUANTUM-BUNKER-INTEGRATION.md`](QUANTUM-BUNKER-INTEGRATION.md). Nothing here has been independently reviewed, run against Clawd Chain, or touched any public network. It does not make any account, vault or chain quantum-resistant on its own, and it is not a claim to be first.

Code: this repository (originally the `bunker-mode/` directory of SolanaFork PR #48). Raw numbers: [`MEASUREMENTS.md`](../MEASUREMENTS.md).

## What was built

| Path | What it is |
| --- | --- |
| `crates/bunker-pqc` | Scheme-tagged verify for ML-DSA-65, FN-DSA-512 (Falcon) and SLH-DSA-SHA2-128s. Length checks, context binding and error mapping only; all cryptography comes from maintained crates. `no_std`. Feature `signer` adds runtime keygen and signing for tests and tools. |
| `crates/bunker-core` | Deterministic vault model: policy (3 slots, one scheme each), signed-intent encoding, 3-of-3 quorum check, bunker state machine, timelocked disengage, timelocked recovery, SHA-256 commitments. `no_std`, so the same transition code can later run inside a program or native builtin. 16 behaviour tests. |
| `programs/pqc-verify-bench` | Measurement-only SBF program. It verifies one witness from account data. It is not a vault and holds no funds. |
| `crates/bunker-bench` | Host harness. It runs the SBF program in LiteSVM (local only) and prints sizes, host timings, staging math and in-VM results. |

It is a standalone Cargo workspace, extracted from SolanaFork. It has no dependency on the vendored Solana tree.

## Scheme choices

Each primary slot is pinned to a different NIST PQC scheme. Forging a 3-of-3 approval then needs a break (or key theft) in all three, not just one:

| Slot | Scheme | Family | Crate | Standard status |
| --- | --- | --- | --- | --- |
| 0 | ML-DSA-65 (Dilithium) | Module lattice | RustCrypto `ml-dsa` 0.1.2 | FIPS 204, final |
| 1 | FN-DSA-512 (Falcon-512) | NTRU lattice | `fn-dsa` 0.4.0 (T. Pornin) | **Draft.** The crate warns that encodings, pre-hashing and domain separation may change in the final standard. Keys made today may not be interoperable with final FN-DSA. |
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

**Signed intent.** Every PQC approval signs `Intent::signing_bytes()`. That's a versioned, fixed-width encoding of `chain_id` (genesis hash), `vault`, `policy_epoch`, `nonce`, `expires_at` and the complete action, keys included. A test checks that changing any field changes the bytes.

**Quorum check** (`verify_quorum`). There must be exactly one approval for each of slots 0, 1 and 2, in any order. Each approval's declared scheme must equal the scheme registered for that slot. Structure checks run before any signature verification. Rejections: unknown slot, duplicate slot, missing slot, wrong declared scheme, invalid signature.

**Replay and staleness.** The nonce must equal `next_nonce` and is consumed atomically on success. Any failure leaves the vault unchanged, nonce included. Intents past `expires_at` are rejected, and so are intents whose expiry is more than `max_intent_ttl` away, which keeps pre-signed intents bounded. A policy-epoch mismatch is rejected: every key rotation or recovery bumps the epoch, which invalidates every outstanding signature. Intents for another chain or vault are rejected.

**Policy registration.** `Policy::new` rejects a key tagged with the wrong scheme for its slot, two keys of one scheme, and key bytes that don't decode as the slot's scheme. The same checks apply to `RotateSlot` and to the new policy in `BeginRecovery`.

**Commitments.** `Policy::commitment(epoch)`, `Intent::digest()` and `witness_commitment(approvals)` are SHA-256 digests. A successful `execute_signed` returns an `ExecutionRecord { policy_commitment, intent_digest, witness_commitment, nonce }`. That record is the on-chain footprint in the placement design below.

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

## Reproducing

```sh
cargo test --workspace --release        # 16 vault tests + 4 scheme tests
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

`bunker-pqc` unit tests cover round-trip, wrong message, wrong context, bit flips and other-key rejection for each scheme; rejection of cross-scheme keys and signatures; encoded sizes; and a check that `Debug` never prints secret material.

## Known gaps

- **No on-chain vault program yet.** The chain side of the placement decision (commitment accounts, record submission, events) is designed, not written.
- **No known-answer test vectors.** Tests are round-trip only, against the pinned crate versions. There are no cross-implementation or cross-platform vectors yet (milestone 2 evidence list).
- **FN-DSA is pre-standard**, and Falcon signing uses floating-point emulation on non-x86/ARM targets. Side channels in owner-device signing have not been reviewed.
- **No hybrid Ed25519 AND PQ rule**, no per-intent spend limits or destination allowlist in Bunker, and no rate limits.
- **Not covered:** token delegates, mint and freeze authorities, upgrade authority, and bridge custody. The plan requires every authority that can move assets to be routed through the policy. The vault program's own upgrade authority would be a bypass unless it's made immutable or put under this policy.
- **SLH-DSA registration** only checks that the public key is 32 bytes. Any 32 bytes form a syntactically valid key, so proof of possession at registration (as the plan recommends) is still to do.
- **Staged-witness accounts** (sealing to intent and epoch, atomic consumption, rent bounds) are not implemented.

## Next milestones

1. **Pin the baseline.** Confirm Clawd's Agave version, active features and v1 transaction support (milestone 1 in the plan).
2. **Native verifier spike.** Build an account-aware builtin on a local Agave fork for the three verifiers, with deterministic cost accounting, input bounds and activation tests. Measure CU-equivalent cost on localnet.
3. **Vault program.** A program that stores the policy commitment, state and nonce, consumes sealed witness accounts, and calls into `bunker-core` transition logic. LiteSVM tests mirror today's model tests. Make it immutable or put its upgrade authority under the PQC policy.
4. **Stack-safe FN-DSA in SBF.** Work upstream on heap buffers in `fn-dsa-vrfy`, then measure real CU.
5. **Known-answer vectors and proof of possession** at registration and rotation.
6. **Hybrid rule and Bunker spend policy** (limits, allowlists), then an external review before anything holds real value.
