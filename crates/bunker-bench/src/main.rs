//! Measures what it costs to verify each Bunker Mode PQC scheme inside the
//! SBF VM (LiteSVM, local only, nothing touches any network), plus host
//! timings and transaction-size arithmetic.
//!
//! Build the program first:
//!   cargo-build-sbf --manifest-path programs/pqc-verify-bench/Cargo.toml
//! Then:
//!   cargo run -p bunker-bench --release
//!
//! Keys are generated at runtime and discarded.

use bunker_pqc::{signer::TestSigner, verify, Scheme, BUNKER_CTX, SLOT_SCHEMES};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_compute_budget::compute_budget::ComputeBudget;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::time::Instant;

const SO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/deploy/pqc_verify_bench.so");
const MAX_TX_CU: u32 = 1_400_000;
const MAX_HEAP: u32 = 256 * 1024;
/// Legacy/v0 packet limit and the v1 format limit discussed in
/// docs/QUANTUM-BUNKER-INTEGRATION.md.
const PACKET_LEGACY: usize = 1232;
const PACKET_V1: usize = 4096;

fn witness(scheme: Scheme, pk: &[u8], sig: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut w = vec![scheme as u8];
    w.extend_from_slice(&(msg.len() as u16).to_le_bytes());
    w.extend_from_slice(pk);
    w.extend_from_slice(sig);
    w.extend_from_slice(msg);
    w
}

struct Run {
    ok: bool,
    cu: u64,
    detail: String,
}

fn run(svm: &mut LiteSVM, program: Address, payer: &Keypair, w: &[u8], with_budget_ixs: bool) -> Run {
    let wit = Address::new_unique();
    svm.set_account(
        wit,
        Account { lamports: 1_000_000_000, data: w.to_vec(), owner: program, executable: false, rent_epoch: 0 },
    )
    .unwrap();
    let mut ixs = vec![];
    if with_budget_ixs {
        ixs.push(ComputeBudgetInstruction::set_compute_unit_limit(MAX_TX_CU));
        ixs.push(ComputeBudgetInstruction::request_heap_frame(MAX_HEAP));
    }
    ixs.push(Instruction { program_id: program, accounts: vec![AccountMeta::new_readonly(wit, false)], data: vec![] });
    let tx = Transaction::new_signed_with_payer(&ixs, Some(&payer.pubkey()), &[payer], svm.latest_blockhash());
    match svm.send_transaction(tx) {
        Ok(m) => Run { ok: true, cu: m.compute_units_consumed, detail: "verified".into() },
        Err(f) => {
            let last = f
                .meta
                .logs
                .iter()
                .rev()
                .find(|l| l.contains("failed") || l.contains("exceeded") || l.contains("violation") || l.contains("INVALID"))
                .cloned()
                .unwrap_or_else(|| format!("{:?}", f.err));
            Run { ok: false, cu: f.meta.compute_units_consumed, detail: last }
        }
    }
}

fn setup(budget: Option<ComputeBudget>) -> (LiteSVM, Address, Keypair) {
    let mut svm = LiteSVM::new();
    if let Some(b) = budget {
        svm = svm.with_compute_budget(b);
    }
    let program = Address::new_unique();
    svm.add_program_from_file(program, SO).expect("build pqc-verify-bench with cargo-build-sbf first");
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();
    (svm, program, payer)
}

fn main() {
    // A representative intent is ~200 bytes (see bunker-core Intent::signing_bytes).
    let msg = vec![0xA5u8; 200];

    println!("# Bunker Mode PQC measurements\n");
    println!("## Sizes and host timings (release build, this machine)\n");
    println!("| scheme | pk bytes | sig bytes | keygen ms | sign ms | verify us |");
    println!("|---|---|---|---|---|---|");
    let mut fixtures = vec![];
    for s in SLOT_SCHEMES {
        let t0 = Instant::now();
        let signer = TestSigner::generate(s);
        let kg = t0.elapsed();
        let t1 = Instant::now();
        let sig = signer.sign(&msg);
        let sg = t1.elapsed();
        let n = 50;
        let t2 = Instant::now();
        for _ in 0..n {
            verify(s, signer.public_key(), &msg, BUNKER_CTX, &sig).unwrap();
        }
        let vf = t2.elapsed() / n;
        println!(
            "| {} | {} | {} | {:.2} | {:.2} | {} |",
            s.name(),
            s.pk_len(),
            s.sig_len(),
            kg.as_secs_f64() * 1e3,
            sg.as_secs_f64() * 1e3,
            vf.as_micros()
        );
        fixtures.push((s, signer.public_key().to_vec(), sig));
    }
    let total_sig: usize = SLOT_SCHEMES.iter().map(|s| s.sig_len()).sum();
    let total_pk: usize = SLOT_SCHEMES.iter().map(|s| s.pk_len()).sum();
    println!("\n3-of-3 totals: {total_sig} signature bytes, {total_pk} public-key bytes, {} combined.", total_sig + total_pk);
    println!(
        "Packet limits: legacy/v0 {PACKET_LEGACY} B, v1 {PACKET_V1} B. 3-of-3 signatures alone are {:.1}x the legacy packet and {:.1}x v1.\n",
        total_sig as f64 / PACKET_LEGACY as f64,
        total_sig as f64 / PACKET_V1 as f64
    );

    // Staging: a write-chunk tx (1 fee payer sig, payer + buffer + program
    // accounts, blockhash, 1 ix with 4-byte offset header) leaves this many
    // payload bytes in a legacy packet.
    let legacy_overhead = 1 + 64 + 3 + 1 + 3 * 32 + 32 + 1 + (1 + 1 + 2 + 2) + 1 + 4;
    let chunk_legacy = PACKET_LEGACY - legacy_overhead;
    let chunk_v1 = PACKET_V1 - legacy_overhead;
    println!("Staging upload, payload per write tx: ~{chunk_legacy} B (legacy), ~{chunk_v1} B (v1, if supported).");
    println!("| witness | bytes | legacy txs | v1 txs |");
    println!("|---|---|---|---|");
    for (s, pk, sig) in &fixtures {
        let _ = pk;
        println!("| {} sig only | {} | {} | {} |", s.name(), sig.len(), sig.len().div_ceil(chunk_legacy), sig.len().div_ceil(chunk_v1));
    }
    println!("| all 3 sigs | {} | {} | {} |\n", total_sig, total_sig.div_ceil(chunk_legacy), total_sig.div_ceil(chunk_v1));

    println!("## SBF verification in LiteSVM 0.18.3\n");
    println!("Program: programs/pqc-verify-bench, platform-tools as installed (cargo-build-sbf). Witness in account data.\n");
    println!("| scheme | mainnet-like (1.4M CU, 256 KiB heap) | CU used | uncapped (1e9 CU, 256 KiB heap) | CU used |");
    println!("|---|---|---|---|---|");
    let uncapped = ComputeBudget {
        compute_unit_limit: 1_000_000_000,
        heap_size: MAX_HEAP,
        ..ComputeBudget::new_with_defaults(true)
    };
    let mut details = vec![];
    for (s, pk, sig) in &fixtures {
        let w = witness(*s, pk, sig, &msg);
        let (mut svm, program, payer) = setup(None);
        let a = run(&mut svm, program, &payer, &w, true);
        let (mut svm2, program2, payer2) = setup(Some(uncapped));
        let b = run(&mut svm2, program2, &payer2, &w, false);
        let fmt = |r: &Run| if r.ok { "PASS".to_string() } else { "FAIL".to_string() };
        println!("| {} | {} | {} | {} | {} |", s.name(), fmt(&a), a.cu, fmt(&b), b.cu);
        details.push(format!("- {} mainnet-like: {}\n- {} uncapped: {}", s.name(), a.detail, s.name(), b.detail));
    }
    // Negative control: a corrupted Falcon signature must fail in-VM too.
    {
        let (s, pk, sig) = &fixtures[1];
        let mut bad = sig.clone();
        bad[100] ^= 1;
        let (mut svm, program, payer) = setup(Some(uncapped));
        let r = run(&mut svm, program, &payer, &witness(*s, pk, &bad, &msg), false);
        details.push(format!("- negative control ({} corrupted sig, uncapped): ok={} cu={} [{}]", s.name(), r.ok, r.cu, r.detail));
    }
    println!("\nFailure details (last relevant log line):\n");
    for d in details {
        println!("{d}");
    }
}
