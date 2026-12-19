# Node harness: EdgeNet 2-of-2 ML-DSA-44 co-signing

Runs the same flow as the [browser page](../index.html) from Node and cross-checks the
wire bytes and signatures with the experimental `@solana/web3.js` `TransactionV2`.

```sh
cd examples/edgenet-cosign/sdk
npm ci
node cosign.mjs             # co-sign, EdgeNet simulate, 4 negative cases (simulate only, nothing broadcast)
node cosign.mjs --offline   # co-sign and negative cases locally, no RPC
node cosign.mjs --send      # ALSO BROADCASTS the co-signed tx on EdgeNet and tries to send the 1-of-2 partial
```

The default and `--offline` never broadcast. `--send` is the only mode that sends a
transaction, and it does so only on EdgeNet after the genesis pin check.

Party A builds one v2 transaction that moves test lamports out of both A's and B's
ML-DSA-44 typed-signer addresses, plus a Memo carrying the SHA-256 digest of the proposal,
so EdgeNet requires both signatures. A prints the pre-signing TxV2 ID (BLAKE3 of
`solana-tx-message-v1` || message), partial-signs, and hands B a base64 JSON envelope.
B checks the ID, the digest, the memo and A's signature, co-signs, verifies both signatures
locally and with web3.js, and simulates on EdgeNet. The partial wire is 4,145 bytes (B's
slot is a 65-byte zero placeholder) and the fully co-signed wire is 7,814 bytes, under the
8,192-byte v2 limit.

Negative cases, each checked locally and (unless `--offline`) by EdgeNet
`simulateTransaction` with `sigVerify: true`:

- **N1** B signed without the FIPS 204 context (the signer address)
- **N2** wrong PDA bump byte in B's slot
- **N3** an attacker key and signature swapped into B's slot
- **N4** the 1-of-2 partial with B missing

EdgeNet only, pinned to genesis `wnK3YuJPu95kQmNkCsSNZVphQBANPDxqXVrwBQndFWk`. Keys are
ephemeral and in memory only. This is a co-signing demo, not an on-chain multisig.
