# bunker-mode (prototype, unaudited)

A 3-of-3 post-quantum cold-storage policy with an enforced "bunker" state machine, for the Zolana / Clawd Chain testnet track (milestone 2 of the Quantum Bunker integration plan).

> **Prototype, unaudited. Local tests only; nothing here touches any network. Do not use it to hold real funds.**

> **Origin:** extracted from [SolanaFork PR #48](https://github.com/8bitsats/SolanaFork/pull/48) (commit `4896bf2`, `bunker-mode/` + `docs/BUNKER-MODE.md`). The original is untouched; this repo is a standalone copy that continues from there. See [NOTICE](NOTICE).

## What it is

- **`crates/bunker-pqc`**: verifies ML-DSA-65 (RustCrypto `ml-dsa` 0.1.2), FN-DSA-512 / Falcon (`fn-dsa` 0.4.0, pre-standard) and SLH-DSA-SHA2-128s (RustCrypto `slh-dsa` 0.2.0). No hand-rolled crypto.
- **`crates/bunker-core`** (`no_std`): a 3-of-3 quorum where each slot uses a different scheme, plus the signed-intent format (chain, vault, epoch, nonce, expiry, action). The state machine covers engage, a timelocked disengage, and timelocked, vetoable recovery, with SHA-256 commitments.
- **`programs/pqc-verify-bench`** and **`crates/bunker-bench`**: SBF and LiteSVM measurements, written to [`MEASUREMENTS.md`](MEASUREMENTS.md). Measurement only; not a vault.
- **[`docs/BUNKER-MODE.md`](docs/BUNKER-MODE.md)**: architecture, scheme choices, sizes, compute and tx-size findings, gaps, next milestones.

## Key finding

Three signatures total 11,831 B (plus 2,881 B of public keys), far over packet limits, and the unmodified verifiers exceed SBF's 4 KiB stack frames and fail in LiteSVM. So this milestone verifies **off-chain** in `bunker-core` and keeps commitments plus the state machine on chain. That is **not trustless custody**: the record submitter is trusted. Next steps: a native, account-aware builtin on Clawd's Agave, or stack-safe FN-DSA in SBF.

## Build, test, run

```sh
cargo test --workspace --release                                       # 16 vault tests + 4 scheme tests
cargo-build-sbf --manifest-path programs/pqc-verify-bench/Cargo.toml   # needs Solana/Agave platform tools; shows the frame-size errors
cargo run -p bunker-bench --release                                    # sizes, timings, staging math, LiteSVM results
```

`Cargo.lock` is committed to pin the exact crypto crate versions. Test keys are generated at runtime and never written to disk. Never commit key material.

## Dependencies

All dependencies are published crates pinned in `Cargo.toml` / `Cargo.lock`; there is no dependency on the SolanaFork tree. The SBF build uses the Solana/Agave platform tools installed locally.

## Licence

Apache-2.0, as declared by the original workspace. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
