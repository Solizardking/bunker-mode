# CLAWD SHRINCS Research: signer state and recovery requirements

**Status:** research requirements only, 2026-12-24. No adapter exists, the scheme is disabled, and nothing here changes the three slots, their keys, the policy hash, the wire formats or the vault program. ML-DSA-65, FN-DSA-512 and SLH-DSA-SHA2-128s remain the only slot schemes.

Source: [BIP-363](https://github.com/bitcoin/bips/pull/2407), Draft v0.2.0, read at revision `19e39029f73ff8a1b096ec67798d8d9675955406`. The draft has no comprehensive test vectors yet, and its security proof is a work in progress.

## Why this does not fit Bunker Mode today

SHRINCS has a compact stateful path and a larger stateless path under one public key. The stateful path uses one-time keys. Signing two different messages with the same one-time key can allow forgeries.

Bunker Mode's browser signer derives every slot key deterministically: BIP39 seed, then HMAC-SHA256 with a key version, then a 32-byte slot seed, then the slot KDF. That is safe for the current schemes because they keep no signing state. For a stateful scheme, restoring the recovery phrase brings back the key but not the number of one-time keys already used. Starting again from zero would reuse them.

The current holders of state do not solve this:

| Candidate | Why it is not enough |
| --- | --- |
| Browser extension storage | Profile copies, sync and backups can roll it back or clone it |
| Counter saved with the recovery phrase | Stale after the next signature; the draft forbids backing up and restoring counters |
| Vault `next_nonce` | Counts approvals that landed on chain. It misses signatures that were made but never submitted, and any use outside the vault |

## Requirements for a possible future adapter

All are unmet today.

| ID | Requirement |
| --- | --- |
| S1 | The counter lives in durable, rollback-resistant hardware bound to the key. Profile copies, disk images and backups cannot lower or clone it. |
| S2 | The counter is advanced and confirmed durable before a signature is computed. If that fails, the signer does not use the stateful path. |
| S3 | A crash between the advance and the release burns that index. It is never retried with a different message. |
| S4 | Signing with one key is never concurrent, and one key never has two active stateful signers. |
| S5 | Exhaustion is recorded durably. Afterwards the signer uses the stateless path or refuses. |
| S6 | Missing, uncertain or unreadable state is treated as lost state, not as zero. |
| S7 | Import checks that the secret key equals the key-generation output for its seed and tree structure, as the draft requires. |

## Recovery rules

| ID | Rule |
| --- | --- |
| R1 | Restoring from a recovery phrase or any backup permanently disables the stateful path for that key. Only the stateless path may sign with it. |
| R2 | To get compact signatures back, rotate to a fresh key version that has never signed, on hardware that meets S1. |
| R3 | A counter supplied by a user, file, server or the chain never re-enables the stateful path. |
| R4 | The original device is retired before the restored key is used. R1 protects against the restored copy, not against two originals. |
| R5 | The user interface says plainly that a restored key signs only with the larger stateless signatures. |

A vault could also record the highest one-time index it has accepted and reject lower ones. That would be a backstop against some replays of old indices. It cannot see signatures that never reached the chain, so it does not replace S1 to S7.

## Acceptance tests to write before any adapter

1. Restore an old backup, then request a signature: the stateful path refuses.
2. Kill the process after the counter advances and before release: the index is burned and the next one differs.
3. Make the durable write fail: no stateful signature is produced.
4. Send two simultaneous requests: at most one proceeds at a time, with distinct indices.
5. Use the last index: later requests go stateless or are refused.
6. Clone the storage to a second device: the clone cannot sign statefully.

Crust's `ShrincsState.lean` models cases 1, 2 and 5 abstractly. It assumes a restore is detected. It is not evidence that any device meets S1.

## Gates

No adapter, slot, scheme id, vault change or fund-holding use before all of these exist: a stable specification with published vectors, a completed and independently reviewed security analysis, a reviewed implementation, a hardware state design that meets S1 to S7, and explicit owner approval. Testnet research also needs separate owner approval.
