# bunker-mode (prototype, unaudited)

A 3-of-3 post-quantum cold-storage policy with an enforced bunker state machine, an on-chain vault program, M-of-N Ed25519 attesters, and published approval receipts, for the Zolana / Clawd Chain testnet track.

> **Prototype, unaudited. Local and LiteSVM tests only; nothing here is deployed or touches any public network. Do not use it to hold real funds.**

> **Origin:** standalone copy of [`bunker-mode/`](https://github.com/8bitsats/SolanaFork/tree/b4567333444d1bf5035f9ad99db390bcf9f8073f/bunker-mode) plus [`docs/BUNKER-MODE.md`](https://github.com/8bitsats/SolanaFork/blob/b4567333444d1bf5035f9ad99db390bcf9f8073f/docs/BUNKER-MODE.md) from [SolanaFork](https://github.com/8bitsats/SolanaFork) main `b4567333`, including [PR #48](https://github.com/8bitsats/SolanaFork/pull/48), [PR #49](https://github.com/8bitsats/SolanaFork/pull/49), and [PR #51](https://github.com/8bitsats/SolanaFork/pull/51). See [NOTICE](NOTICE).

## Clawd Connect wallet integration

[Clawd Connect](https://wallet.lean.trading) is a separate self-custodial Chrome wallet for Solana. Its approval sheet shows the estimated SOL/token changes and signer accounts before signing. The extension keeps wallet keys encrypted locally. See the [wallet repository](https://github.com/Solizardking/clawd-wallet) and the [Chrome Web Store listing](https://chromewebstore.google.com/detail/cjbmphklccfleaejppplpekiolgjgjgn).

**Bunker Mode in Clawd Connect 0.7.0** is optional, off by default, and limited to Solana devnet and the Clawd test chain. In **Settings → Bunker Mode**, the wallet derives one key per scheme from the recovery phrase:

| Slot | Scheme |
| --- | --- |
| 0 | ML-DSA-65 (FIPS 204) |
| 1 | FN-DSA-512 (pre-standard draft) |
| 2 | SLH-DSA-SHA2-128s (FIPS 205) |

Connected dApps can use the `clawd:bunker` Wallet Standard feature or the `window.solana` methods `bunkerGetKeyset()` and `bunkerSignIntent(intent)`. Every Bunker signing request requires explicit approval and is never auto-approved. The wallet checks all three signatures locally before returning them. The extension's [WASM provenance record](https://github.com/Solizardking/clawd-wallet/blob/main/public/bunker/PROVENANCE.md) identifies the exact source commit, binary SHA-256, toolchain and ABI; this repository's current `main` is not a substitute for that pin.

This is a signing integration, not evidence of a deployed or audited vault from this repository. All three keys live in one browser profile, not on independent devices. Ordinary Solana accounts and network fees still use Ed25519. The prototype vault still relies on Ed25519 attesters and only checks FN-DSA on-chain when a verifier is configured; ML-DSA and SLH-DSA checks are off-chain. See the [trust model](#trust-model-read-this-first). Do not use the prototype to safeguard real funds.

The wallet's separate **Privacy Rings** feature detects confidential deposits on mainnet with a user-provided Helius API key. It is off by default, read-only, does not credit deposits, and is not part of Bunker Mode.

## Related projects

- **[Bunkr](https://github.com/Solizardking/bunkr)** (live testnet app: https://bunkr-i6h0.onrender.com) is a *different* project that shares the "Bunker Mode" name: a static web app for Squads v4 multisigs on Clawd Chain. It has no post-quantum features and does not use this workspace.
- **[clawd-chain-sdk](https://github.com/Solizardking/clawd-chain-sdk)** holds the Clawd Chain SDK and the post-quantum key registry; see its [docs/BUNKER-MODE.md](https://github.com/Solizardking/clawd-chain-sdk/blob/main/docs/BUNKER-MODE.md) for how the pieces relate and its roadmap for the Clawd Connect wallet status.

## EdgeNet 2-of-2 ML-DSA-44 co-signing demo

[`examples/edgenet-cosign/`](examples/edgenet-cosign/) is a static browser page and Node harness where two parties, each with its own ML-DSA-44 key, co-sign one Solana Transaction v2 (SIMD-0759 draft) on the public EdgeNet test cluster, using test SOL only. Party A builds the transaction and a Memo with the proposal's SHA-256 digest, records the pre-signing TxV2 ID (BLAKE3 of the message), partial-signs and hands B an envelope; B verifies the ID, digest, Memo and A's signature, then co-signs. The partial wire is 4,145 B and the co-signed wire is 7,814 B, under the 8,192 B v2 limit, and the TxV2 ID stays the same through signing. In a simulate-only EdgeNet check the co-signed transaction simulated successfully and four negative cases (missing FIPS 204 context, wrong bump, swapped key, missing co-signature) were rejected with `SignatureFailure`. Keys are ephemeral and in memory only, the cluster is pinned by genesis hash, and sending needs the `SUBMIT_EDGENET` phrase.

This demo is separate from the Rust 3-of-3 on-chain vault prototype described below; it is not enforced by any on-chain program. Details: [`docs/EDGENET-COSIGN.md`](docs/EDGENET-COSIGN.md).

## Trust model (read this first)

This is **not trustless post-quantum custody.** In particular:

- **N1. The on-chain program verifies only FN-DSA-512, and only if the vault pins a verifier.** `programs/bunker-vault` never verifies ML-DSA or SLH-DSA. FN-DSA-512 (slot 1) is checked by CPI to a separate verifier program (lean-svm's `Examples.FnDsa512Verify`) when the vault was initialised with one; without it, nothing is checked on-chain. Each honest attester is expected to verify all signatures off-chain before co-signing, and watchers can re-verify them later from the published receipt. A test that the vault "accepted an approval" is a proof of an on-chain post-quantum check only for slot 1 of a vault with a verifier.
- **N2. A colluding M-of-N attester quorum is not prevented.** If M distinct registered attesters co-sign `SubmitApproved` and the receipt bindings match, the program applies the action even when the ML-DSA and SLH-DSA signatures (and, on a vault without a verifier, the FN-DSA one) would fail verification. The receipt makes that forgery **detectable and attributable**, not impossible. Detection is not prevention: nothing automatic freezes the approval path when a watcher flags a receipt.
- **Against a quantum adversary this still fails.** Attesters, the operator, and the fee payer are all classical Ed25519 keys. An adversary who can forge Ed25519 can impersonate a quorum. Multi-attester and published signatures raise the **classical** compromise bar (a single compromised attester key can no longer act alone when M ≥ 2) and make abuse auditable. They provide **no post-quantum protection**.
- **FN-DSA-512 is pre-standard.** Signing and verification use Thomas Pornin's `fn-dsa` / `fn-dsa-vrfy` 0.4.0 (`fn-dsa-draft-0.4.0`), not a finished NIST standard. FIPS 206 conformance is pending: there is no final standard and there are no official vectors. The format is also not Falcon round-3: published round-3 keys are rejected here and these keys are rejected there. Never convert or reuse keys between them. For that reason the slot 1 key is left out of Solana PQ registry roots, whose `0x0201` id means round-3. ML-DSA-65 is RustCrypto `ml-dsa` 0.1.2 (FIPS 204). SLH-DSA-SHA2-128s is RustCrypto `slh-dsa` 0.2.0 (FIPS 205). No cryptography here is hand-rolled.
- Unmodified verifiers overflow the 4 KiB SBF stack and fail in LiteSVM, which is why verification is off-chain. The formal-verification targets in [`ARISTOTLE.md`](ARISTOTLE.md) include N1 and N2 as explicit non-claims (the file is a specification, not a proof).

Design, measurements, layouts, costs, and remaining gaps: [`docs/BUNKER-MODE.md`](docs/BUNKER-MODE.md).

## What it is

- **`crates/bunker-pqc`**: verifies ML-DSA-65, FN-DSA-512 (pre-standard), and SLH-DSA-SHA2-128s. Length checks, context binding and error mapping only; all cryptography comes from maintained crates.
- **`crates/bunker-core`** (`no_std`): a 3-of-3 quorum where each slot uses a different scheme, the signed-intent format, the bunker / timelocked-disengage / timelocked-recovery state machine, and `onchain` helpers (including `watcher_verify`).
- **`crates/bunker-wire`**: shared byte formats (intent and policy preimages, instructions, vault and receipt layouts).
- **`programs/bunker-vault`**: on-chain vault. It enforces the state machine, timelocks, counter, expiry and hash bindings. It requires M-of-N Ed25519 attesters to co-sign every 3-of-3 approval, and it publishes the full PQC public keys and signatures in a receipt PDA. It delegates FN-DSA-512 to the optional pinned verifier via CPI; it never verifies ML-DSA or SLH-DSA on chain.
- **`crates/bunker-wasm`**: the same key derivation, signing and intent encoding as a plain C-ABI WebAssembly module (no imports, no RNG of its own) for browser wallets. The host passes 32-byte slot seeds and fresh randomness in; only public data comes back. `bunker-pqc`'s `seeded` feature holds the deterministic derivation it uses. Used by the Clawd Connect extension's experimental Bunker Mode.
- **[`crates/bunker-bitcoin`](crates/bunker-bitcoin/README.md)**: checks Crust's proved Bitcoin vault by rebuilding it from public keys. Regtest only, **not post-quantum**, and not linked to the on-chain vault.
- **`programs/pqc-verify-bench`** and **`crates/bunker-bench`**: SBF and LiteSVM measurements, written to [`MEASUREMENTS.md`](MEASUREMENTS.md). Measurement only; not a vault.

## V2 research

See [Bunker Mode V2](docs/BUNKER-V2.md) for the pinned FN-DSA evidence replay and proposed mandatory authorization profile. No runtime changes or release claims are made by this research.

[SHRINCS state and recovery requirements](docs/SHRINCS-STATE-REQUIREMENTS.md) records what a stateful hash-based signer would need before it could be considered here. The scheme is disabled, and the three-slot policy is unchanged.

## Build, test, run

```sh
cargo test --workspace --release --locked   # model, scheme (signer + seeded), wire, wasm-ABI and LiteSVM vault tests
# (8 LiteSVM tests are #[ignore]d unless FNDSA_VERIFIER_SO points at a built verifier)
# LiteSVM vault tests need cargo-build-sbf 4.4.0 and platform-tools v1.57
# (CI installs them; locally: cargo install cargo-build-sbf --version 4.4.0 --locked)
cargo-build-sbf --manifest-path programs/pqc-verify-bench/Cargo.toml   # shows the frame-size errors
cargo run -p bunker-bench --release                                    # sizes, timings, staging math, LiteSVM results

# Browser wasm (no imports) and cross-language test vectors
rustup target add wasm32-unknown-unknown
cargo build --release --locked -p bunker-wasm --target wasm32-unknown-unknown
cargo run --release --locked -p bunker-wasm --example vectors
```

Toolchain: the Solana crates pinned in `Cargo.lock` need rustc 1.97.1 or newer (CI uses 1.100.0).

`Cargo.lock` is committed to pin the exact crypto crate versions. Test keys are generated at runtime and never written to disk. Never commit key material, `target/`, `.so` files, or program keypairs.

## Dependencies

All dependencies are published crates pinned in `Cargo.toml` / `Cargo.lock`; there is no dependency on the SolanaFork tree. The SBF build uses the Solana/Agave platform tools installed locally (or by CI).

## Licence

Proprietary. From 2026-12-17 this repository's original Bunker Mode material is licensed under the CLAWD Sovereign License v1.0 (CSL-1.0); see [LICENSE](LICENSE). It permits reading and private, noncommercial local evaluation only. Redistribution, derivative works, hosting and commercial use need prior written permission.

Versions published before 2026-12-17 were released under Apache-2.0 ([LICENSE-APACHE-2.0](LICENSE-APACHE-2.0)), and those grants are not revoked. Third-party crates keep their own licences. See [NOTICE](NOTICE).
