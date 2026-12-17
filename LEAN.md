# Bunker Mode — Lean verification contract

Status: UNVERIFIED. This document is an integration plan, not a proof or certification.

## Scope
ARISTOTLE.md is the normative starting specification (R1–R9). Pin its exact bytes and the source commit before each audit. Review each requirement for sufficient preconditions and report any ambiguity separately; never silently weaken a claim.

## Proof stages
1. Define pure Lean models for vault state, authorization predicates, counters, policy epochs and serialization. Prove model invariants independently of Rust.
2. Establish source-to-model correspondence for each covered Rust function, including error behavior and checked arithmetic.
3. Establish runtime transaction semantics and executable refinement separately. Pin compiler, target, build flags, ELF digest and external verifier identity.
4. Independently replay the Lean kernel checks and inspect theorem dependencies. Reject sorryAx and unapproved axioms; distinguish declared assumptions from proved properties.

## Evidence contract
Each requirement receipt must contain source commit, specification SHA-256, requirement ID, theorem names, Lean/toolchain version, proof source digest, kernel replay result, axiom inventory, assumptions, correspondence level, and reviewer status. Record UNKNOWN for missing evidence; never equate a successful test or model proof with executable verification.

## Integration
Use the CLAWD Lean client for proof submission and independent kernel replay once its interface is validated. AXIOM indexes receipts; HADES reviews provenance and scope independently. ZEUS must not authorize custody based on a model-only proof. No credentials belong in receipts. No mainnet signing, broadcasting, deployment or fund movement is authorized by this plan.

## Release gates
All R1–R9 remain UNKNOWN until checked. Cryptographic library contracts, CPI identity, runtime rollback and executable refinement remain explicit separate obligations. The existing off-chain attester trust model is not removed by formal verification. Use synthetic local fixtures only. The repository is public as an unaudited prototype under the proprietary CSL-1.0 licence; security review remains pending.
