# Bunker M1: devnet preflight (not authorization to deploy)

This is the single-verifier milestone. Only FN-DSA-512 is checked by the pinned CPI; retain the classical quorum and the off-chain ML-DSA and SLH-DSA checks. No custody of real funds. No automatic deployment or public publication.

## Before anyone signs

1. Obtain a successful local replay against the pinned Lean-SVM commit, expected 10,872-byte ELF and SHA-256 in the replay script, and exact Bunker candidate commit. Record the workflow run, logs, compiler report, and both executable digests. Failing or missing evidence blocks the rehearsal.
2. Review a separate devnet-only execution plan with the owner. Bind it to Solana devnet genesis identity, exact vault and verifier artifacts, intended program IDs and upgrade authority, disposable test key *public* addresses, and a devnet-only fee and funding ceiling. No production wallets, credentials, or balances. No network, spending, key generation, or custody changes occur from this document.
3. After a separately approved deployment, read back both executable accounts and ProgramData at finalized commitment. Compare the executable payload after accounting for loader metadata and padding, record full account digests and upgrade authority, and reject identity or digest drift. An upgradeable verifier ID alone does not pin executable behavior.

## Required observations

| Case | Expected outcome |
| --- | --- |
| Valid FN-DSA signature over the canonical vault intent plus required classical quorum | The intended action lands exactly once. |
| Missing FN-DSA receipt bytes | The vault rejects the incomplete receipt before CPI; do not describe this as rejection by the verifier. |
| Invalid or wrong-intent FN-DSA signature | The pinned verifier rejects the signature; the outer instruction fails. |
| Replay of a previously consumed approval | The vault rejects the stale nonce; balances and receipt do not change. |

For each case, capture the transaction signature, finalized slot and transaction error (or success), action and intent digest, and finalized before/after vault, recipient and receipt account evidence. Compare account bytes, owner and lamports, nonce, policy epoch, and consumed status. Exclude the transaction payer from unchanged-balance assertions because execution fees can be charged even on failure. Record the source of each rejection. A frontend preflight rejection is not an on-chain test. For the missing case, the sequential receipt is truncated before the FN-DSA bytes, so later slots are also absent.

## HADES handoff

Provide the private reviewer exact source/ELF pins, the finalized devnet evidence and the complete test manifest. Require an independent clean reproduction plus independently fetched chain readback, with an authenticated subject-bound result and the remaining trust assumptions. Keep the milestone pending until then. M1 does not prove all-three enforcement, full verifier refinement, or production custody readiness.
