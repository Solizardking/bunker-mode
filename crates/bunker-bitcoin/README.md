# bunker-bitcoin (prototype, unaudited)

**For Bitcoin's local test network (regtest) only. Don't use it with real coins. It is not post-quantum.**

[Crust](https://github.com/Solizardking/Crust/tree/main/bitcoin) compiles a small Bitcoin vault and has Lean prove the script's
bytes: the owner can spend at any time, and a backup key can spend once the coin is 144 blocks old.

This crate builds the same vault a second way, from the two public keys, and checks that Crust's files match it byte for byte. Two
separate programs would have to make the same mistake for a wrong script to pass.

```sh
cargo run --locked -p bunker-bitcoin --example check -- \
  crates/bunker-bitcoin/tests/data/vault.bitcoin.json crates/bunker-bitcoin/tests/data/vault.proof.json
```

It takes public keys only. It has no signing, no networking and no mainnet address, and it refuses anything the size of a private key.

## How it differs from Bunker Mode

| | Bunker Mode vault | This Bitcoin vault |
| --- | --- | --- |
| Approval | 3-of-3 post-quantum, checked mostly by attesters | One ECDSA signature, checked by Bitcoin |
| Freeze | Yes, bunker mode | No. Bitcoin Script stores nothing to switch on |
| Recovery | Timelocked, and can be cancelled | Opens by itself after the wait |
| Stopping a recovery | Cancel it | Move the coin first, which restarts the wait |

- **A stolen owner key loses the coin.** The owner never waits, so the backup cannot stop a thief. The backup covers a lost key.
- **A quantum attacker could take it.** Spending shows the public key, and ECDSA is not post-quantum. Bunker's keys cannot be used here.
- **The two vaults are not linked.** Nothing on Solana controls the Bitcoin coin, and nothing on Bitcoin controls a Solana vault.

## What is checked

- The script, address and spending rules match Crust's proved example, and Crust's output for 13 waits from 1 to 65,535 blocks.
- One of those 13 is the vault Crust spent from in a private Bitcoin Core 32.1. There the backup was refused a block early and
  accepted at 144.
- Altered files are refused, including a swapped key, a shorter wait, another network and a receipt for another vault.

This crate does not rerun the proof. A receipt is a claim until Crust and Lean check it again.

## Test files

Made by Crust at commit [`70cb54b6`](https://github.com/Solizardking/Crust/tree/70cb54b6d86a9ab56465de844a9b5a422a8e7ef7), which is Apache-2.0.
The keys are well-known example keys: anyone can spend what they lock.

```sh
./crust bitcoin examples/bitcoin/vault.crust --network regtest \
  --key owner=0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 \
  --key backup=02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5 --out-dir build
```

`crust-cases.json` holds the same policy with other waits, using the throwaway test keys from Crust's `bitcoin/core_check.py`.
