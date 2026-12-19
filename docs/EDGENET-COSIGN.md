# EdgeNet 2-of-2 ML-DSA-44 Transaction v2 co-signing (demo)

> **Demo, unaudited. EdgeNet test SOL only, no value.** This is a two-party co-signing
> demo. It is separate from the Rust 3-of-3 on-chain post-quantum vault prototype
> documented in [BUNKER-MODE.md](BUNKER-MODE.md).

The code lives in [`examples/edgenet-cosign/`](../examples/edgenet-cosign/): a static
browser page, a Node SDK harness and an offline test suite. It shows two parties, each
with its own ML-DSA-44 key, co-signing one Solana Transaction v2 (SIMD-0759 typed-signer
draft) on the public EdgeNet test cluster.

## Flow

- Party A builds one v2 message: a transfer out of A's ML-DSA-44 typed-signer address, a
  transfer out of B's, and a Memo with the SHA-256 digest of a proposal that names both
  signers, the recipient and both amounts. EdgeNet therefore requires both signatures.
- A records the pre-signing TxV2 ID, `hex(BLAKE3("solana-tx-message-v1" || message))`,
  partial-signs (B's slot is a 65-byte zero placeholder) and exports a base64 JSON handoff.
- B verifies the TxV2 ID, the proposal digest, the Memo, that the proposal matches the wire,
  and A's signature, then co-signs.
- The co-signed transaction is verified locally and simulated on EdgeNet. Sending needs a
  passing simulation, a valid blockhash and the typed phrase `SUBMIT_EDGENET`.

## Properties checked

| Property | Result |
| --- | --- |
| Partially signed wire (A only) | 4,145 B |
| Fully co-signed wire (A and B) | 7,814 B, under the 8,192 B v2 limit |
| Pre-signing TxV2 ID (BLAKE3) | unchanged by A's partial signature and by B's co-signature; equals the experimental `@solana/web3.js` `TransactionV2` id |
| EdgeNet simulation of the co-signed wire (`sigVerify: true`) | succeeded (61,968 CU in the port check; 62,076 CU in the earlier run) |
| N1: B signed without the FIPS 204 context | rejected locally and by EdgeNet (`SignatureFailure`) |
| N2: wrong PDA bump byte in B's slot | rejected locally and by EdgeNet (`SignatureFailure`) |
| N3: attacker key and signature swapped into B's slot | rejected locally and by EdgeNet (`SignatureFailure`) |
| N4: 1-of-2 partial, B missing | rejected locally and by EdgeNet (`SignatureFailure`) |

The port check was simulate-only; nothing was broadcast.

## Safety

- Pinned to EdgeNet genesis `wnK3YuJPu95kQmNkCsSNZVphQBANPDxqXVrwBQndFWk`.
- Ephemeral keys in memory only; nothing is persisted.
- The Node harness is simulate-only by default; broadcasting needs `--send`.
- Status text on the page is written with `textContent` only.

## How it complements the 3-of-3 vault

The vault prototype in this repository is an on-chain program with a 3-of-3 policy across
ML-DSA-65, FN-DSA-512 and SLH-DSA-SHA2-128s, approved by Ed25519 attesters and tested
locally and in LiteSVM. This demo is different: it uses the native Transaction v2
typed-signer format, where an ML-DSA-44 key signs a Solana transaction directly and two
such signers must both sign one transaction. It is a client-side look at post-quantum
multi-party signing on a public test cluster, not a replacement for, or an integration
with, the vault.

## Run

```sh
cd examples/edgenet-cosign
npm test                          # offline tests (Node 20 and 24)
npm run serve                     # page at http://localhost:8370/
cd sdk && npm ci && node cosign.mjs --offline
```
