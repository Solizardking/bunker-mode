# EdgeNet 2-of-2 ML-DSA-44 Transaction v2 co-signing demo

> **Demo, unaudited. EdgeNet test SOL only; test SOL has no value. Keys are throwaway and live in memory only.**

This is a browser and Node demo in which two parties, each holding its own ML-DSA-44
key, co-sign **one** Solana Transaction v2 (the SIMD-0759 typed-signer draft) on
[EdgeNet](https://edgenet.solana.com/), a public test cluster. It is **separate from**
the Rust 3-of-3 on-chain post-quantum vault prototype in the rest of this repository:
nothing here is enforced by an on-chain program, and no vault, attester or receipt code
is involved.

## How it works

1. **Party A** (proposer and fee payer) builds one v2 message with three instructions:
   a System transfer from A's ML-DSA-44 typed-signer address, a System transfer from B's,
   and a Memo carrying `pq-vault-2of2 proposal sha256=<digest>`, where the digest is the
   SHA-256 of a proposal text that names both signers, the recipient, both amounts and a note.
   Because both addresses are debited and both sign the Memo, the runtime needs both signatures.
2. A computes the **pre-signing TxV2 ID**, `hex(BLAKE3("solana-tx-message-v1" || message))`,
   partial-signs, and leaves B's signature slot as a 65-byte zero placeholder. A hands B a
   base64 JSON envelope (`txv2-cosign-request`) with the partial wire, the ID, the proposal
   text and its digest. The envelope holds only public data.
3. **Party B** opens the envelope and checks that the TxV2 ID matches the wire, that the
   proposal matches its digest, that the Memo carries that digest, that the proposal names
   the same signers, recipient and amounts as the wire, that A signed and B has not, and
   that A's partial signature verifies. B then co-signs.
4. The co-signed wire is verified locally (both ML-DSA-44 signatures, canonical PDA bumps,
   FIPS 204 context = signer address), then **simulated** on EdgeNet with `sigVerify: true`.
   Sending requires a passing simulation, a valid blockhash and typing `SUBMIT_EDGENET`.

The TxV2 ID depends only on the message, so it is the same before signing, after A's
partial signature and after B co-signs.

| Wire | Size |
| --- | --- |
| Partially signed by A (B's slot is a 65-byte placeholder) | 4,145 B |
| Fully co-signed by A and B | 7,814 B |
| Transaction v2 size limit | 8,192 B |

## Safety properties

- Pinned to EdgeNet genesis `wnK3YuJPu95kQmNkCsSNZVphQBANPDxqXVrwBQndFWk`; a different genesis stops the check before simulating or sending.
- Keys are generated in the tab (or in the Node process) and kept in memory only. Nothing is written to `localStorage`, `sessionStorage`, IndexedDB or disk.
- Page status is rendered with `textContent` only.
- The Node harness simulates by default and never broadcasts unless you pass `--send`.

## Run the page

No install or build is needed for the page.

```sh
cd examples/edgenet-cosign
npm run serve          # or: node serve.mjs 8370
# open http://localhost:8370/
```

To try it alone, open the page in two tabs: make key B in one, paste B's address into
Party A in the other, then carry the handoff envelope across. Fund both keys with the
EdgeNet faucet buttons before the dry run.

## Offline tests

```sh
cd examples/edgenet-cosign
npm test               # node test/edgenet-cosign.mjs, no network, no dependencies
```

The tests cover the envelope round trip, pre-signing TxV2 ID stability, the 4,145 B and
7,814 B wire sizes, tampered digests, proposals, IDs and amounts, a wrong bump, a swapped
key, a missing FIPS 204 context, a missing co-signature, the submit gates (genesis pin,
phrase, failed simulation, expired blockhash, partial wire) and a page smoke check. They
run on Node 20 and Node 24.

## Node SDK harness

See [`sdk/`](sdk/) for the harness that cross-checks the wire with the experimental
`@solana/web3.js` `TransactionV2` and runs four negative cases against EdgeNet simulation.

## Files

| Path | Purpose |
| --- | --- |
| `index.html`, `cosign.js`, `cosign.css` | Static browser page |
| `cosign-submit.js` | Genesis pin, full 2-of-2 verification, simulate-first, phrase gate |
| `lib/cosign.js` | 2-of-2 wire builder, strict parser, verifier, handoff envelope |
| `lib/typed-signer.js` | ML-DSA-44 key derivation, typed-signer PDA address, typed signatures |
| `lib/base.js` | Byte, base58, SHA-256 and PDA helpers (plain Web Platform JS) |
| `lib/rpc.js` | EdgeNet RPC helper, endpoint, genesis pin, confirmation phrase |
| `vendor/mldsa.js`, `vendor/blake3.js` | MIT-licensed noble bundles, see [`vendor/LICENSES.md`](vendor/LICENSES.md) |
| `sdk/cosign.mjs` | Node harness |
| `test/edgenet-cosign.mjs` | Offline tests |

## What this does not claim

SIMD-0759 is a draft and EdgeNet is ephemeral and resets. This is a two-party co-signing
demo, not a vault or a multisig program. Local verification proves self-consistency only.
Do not reuse the throwaway keys and never put real funds on them.
