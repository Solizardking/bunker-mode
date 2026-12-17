# Bunker Mode V2 — research design (not deployed)

## Baseline and evidence

- Bunker V1: `b0cac1e30b42e7c6c78b9165b0487038453e365e` (local prototype; do not use real funds).
- [Lean-SVM PR #37](https://github.com/aeyakovenko/lean-svm/pull/37), open as of 2026-12-13 EST; fork `Solizardking/lean-svm`, exact head `f55fdf8459abdfc9fa30a6e44dd2fc4aeae5582c`, Lean 4.36.0.
- [Exact-head SDK conformance run](https://github.com/Solizardking/clawd-chain-sdk/actions/runs/48872356811): PR reports 23 synthetic vectors, 154 verified optimization steps, zero unverified peephole rewrites, FN-DSA ELF 10,872 bytes, SHA-256 `8f1ed507b61d8862ef663387679813de9913bc1cf8d9dcf2a52db9e225ea6ad1`. This is a reported reference digest, not a fresh independent reproduction.
- [Vector Vault](https://github.com/ASCorreia/vector-vault) demonstrates a different design: the ML-DSA-44 verifier authorizes a Vector PDA. Research reference only; no code copied or dependency added. ML-DSA-44 is not a substitute for our ML-DSA-65 slot.

V1 delegates FN-DSA to a configured program, but does not require that verifier and still relies on classical attesters for the other two slots. A program ID alone is not a binary-identity guarantee. The current prototype has no release authorization.

## Flagship milestone M1 — single-verifier evidence chain

The research claim is a checkable chain from Lean specification to verifier binary to vault authorization decision. Retain the existing classical attester quorum and the other off-chain scheme checks throughout M1. Do not claim trustless PQ custody, three-scheme on-chain enforcement, or production correctness.

Sequence: exact-head local reproduction and test evidence; reviewed devnet-only plan; isolated devnet deployment using disposable test keys and devnet SOL only; finalized readback of program identities and executable evidence; independent HADES replay; owner review. M1 is not accepted until the independent receipt covers the exact evidence subject. No mainnet deployment or real funds are permitted.

| Acceptance case | Expected outcome |
|---|---|
| Valid vault-bound FN-DSA authorization with required attesters | Accepted; exactly the intended state transition |
| Missing FN-DSA authorization | Rejected; protected vault state unchanged |
| Invalid or mismatched authorization | Rejected; protected vault state unchanged |
| Replayed authorization | Rejected; protected vault state unchanged |

For each case retain the network identity, vault and verifier program identities, finalized transaction outcome, before/after vault data digest, nonce, policy epoch, custody balance, and relevant receipt state. Compare the protected vault state, not the fee payer balance: failed transactions may still incur fees. Record whether a rejection was by the vault, verifier, or runtime; a client-side refusal alone does not establish on-chain rejection. Record exact build source, toolchain, compiler evidence, raw ELF digest, deployed ProgramData evidence (including loader format/padding), and upgrade authority. A program ID alone does not establish executable correspondence. Do not conflate a successful CPI with full mathematical refinement.

HADES must reproduce from a separately controlled environment and independently check the finalized evidence, report mismatches and residual assumptions, and return an authenticated receipt bound to the exact source, verifier and vault evidence. A locally generated receipt or an unexecuted checklist does not meet this gate. Defer additional scheme implementation and attester removal until M1 is reviewed.

## Proposed architecture

Separate the authorization policy from evidence/attestation. A future V2 profile must fail closed if any required verifier or its approved identity is unavailable. No implicit migration from V1; distinct versioned policy, explicit owner review, and offline synthetic test environments only. Keep the existing state machine, timelocks, recovery and receipt semantics as research targets.

Phase A: reproduce the existing optional FN-DSA CPI integration against the exact reference ELF. Specify a new profile requiring FN-DSA for protected transitions; do not claim all-three enforcement. Review every authority-changing path, including recovery, migration and operator policy, before enabling even a test profile.

Phase B (after M1 HADES review): research stack-safe ML-DSA-65 and SLH-DSA-SHA2-128s verification with conservative resource budgets. Any alternative parameter set is a separate policy requiring a documented compatibility and security review. Preserve three independent scheme slots; attesters and watchers may provide evidence, but cannot replace required cryptographic authorization.

Phase C (secondary to M1): investigate Vector as an optional interoperability layer; establish compatibility, upgrade trust, canonical transaction binding, and independent source-to-executable correspondence before any adoption. No Vector deployment is required for Phase A.

## Proof and evidence gates

| Gate | Evidence required | Status |
|---|---|---|
| G1 exact-head build | Pinned source, toolchain, matching ELF length and SHA-256, compiler output | Passed: CI replay, PR 11; owner sign-off 2026-12-17 |
| G2 local vault integration | Existing ignored FN-DSA LiteSVM tests run against G1 ELF; retain raw logs and exit status | Passed: 8/8 in CI replay, PR 11; owner sign-off 2026-12-17 |
| G3 mandatory profile specification | No classical-only path to protected transitions; recovery and policy changes covered | Accepted by owner 2026-12-17 (specification only) |
| G4 AXIOM | Kernel-checked theorems, axiom inventory, explicit CPI/runtime assumptions, subject hashes | Pending |
| G5 HADES | Independent clean reproduction of G1–G4; authenticated subject-bound receipt | Pending |
| G6 all-three authorization | Independently reviewed verifiers, bounded resource usage, invariant and composition proofs | Pending |
| G7 release | Audit, explicit owner decision, finalized deployment and upgrade policy verification | Blocked |

Compiler certification is not full cryptographic or executable correctness: PR #37 leaves full FN-DSA program refinement and parts of Falcon entrypoint refinement open. Formal requirements in ARISTOTLE.md are not completed proofs. A local replay is not AXIOM admission or HADES certification.

## Automated local replay

The M1 local verifier replay workflow checks out the pinned source, builds the verifier, requires the reference digest and eight verifier-backed integration tests, and retains checksummed evidence. CI is not independent HADES verification or devnet acceptance. Partial or failed output is diagnostic only. The workflow first passed on 2026-12-17 (Solizardking/bunker-mode PR 11, head 715e00a): both replay jobs reproduced the 10872-byte reference ELF with SHA-256 8f1ed507b61d8862ef663387679813de9913bc1cf8d9dcf2a52db9e225ea6ad1 and passed all eight verifier-backed integration tests. Earlier runs were killed by runner memory exhaustion during the Lean build. The owner signed off G1 and G2 on this evidence and accepted the G3 specification on 2026-12-17. G4–G6 need evidence that does not exist yet (kernel-checked theorems, an independent authenticated reproduction, independently reviewed verifiers), so they stay pending; an owner sign-off does not replace that evidence.

## Local replay

Run `bash scripts/replay-fndsa-evidence.sh /path/to/clean/lean-svm-checkout /path/to/new/evidence-dir` from a trusted local environment with Lean 4.36.0 and the existing Bunker Rust/SBF tooling installed. Inspect the pinned upstream source before running it. The script checks the source and toolchain, builds and verifies the reference digest, and runs existing ignored local tests. No wallet, RPC, devnet or mainnet operations are needed. The script has not yet been independently executed. Do not substitute a different ELF if the digest mismatches; investigate and record the mismatch.

The [M1 devnet preflight](BUNKER-M1-DEVNET-PREFLIGHT.md) records the review and measurement checklist; it does not authorize execution.

## Release boundary

Research only. This PR does not deploy a program, fund or sign transactions, migrate custody, enable production, or certify custody. A separate reviewed devnet-only execution step is required for M1. Existing V1 behavior remains unchanged.
