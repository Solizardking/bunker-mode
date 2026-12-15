//! Prints cross-language test vectors for hosts (`cargo run -p bunker-wasm --example vectors`).
use bunker_pqc::seeded::keypair_from_seed;
use bunker_pqc::SLOT_SCHEMES;
use bunker_wire as wire;
use sha2::{Digest, Sha256};

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

fn main() {
    let seeds = [[1u8; 32], [2u8; 32], [3u8; 32]];
    let mut refs = [wire::KeyRef::default(); 3];
    for (i, s) in SLOT_SCHEMES.iter().enumerate() {
        let kp = keypair_from_seed(*s, &seeds[i]).unwrap();
        let pk_sha = Sha256::digest(&kp.public_key);
        refs[i] = wire::KeyRef { scheme: *s as u8, key_hash: Sha256::digest(wire::key_hash_preimage(*s as u8, &kp.public_key)).into() };
        println!("slot{i} scheme={} pk_sha256={} key_hash={}", *s as u8, hex(&pk_sha), hex(&refs[i].key_hash));
    }
    println!("policy_hash_v1={}", hex(&Sha256::digest(wire::policy_preimage(1, &refs))));
    let a = wire::Action::Withdraw { to: [4u8; 32], amount: 1_500_000_000 };
    println!("withdraw_preimage={}", hex(&wire::intent_preimage(&[1u8; 32], &[2u8; 32], 1, 7, 1_800_000_000, &a)));
}
