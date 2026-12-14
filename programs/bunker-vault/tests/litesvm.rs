//! Runs the built SBF program in LiteSVM (local only). PQC keys, attesters,
//! the operator and every other keypair are generated in memory per test
//! and discarded. The `.so` comes from
//! `cargo-build-sbf --manifest-path programs/bunker-vault/Cargo.toml`
//! (built automatically if missing; rebuild after changing the program).

use bunker_core::{onchain, Action, Approval, AttesterSet, BunkerError, Intent, Policy, SignerKey};
use bunker_pqc::{signer::TestSigner, Scheme, SLOT_SCHEMES};
use bunker_vault::processor::VaultError;
use bunker_wire::{
    Approved, ReceiptHeader, VaultAccount, NO_VERIFIER, VaultInstruction, PAYLOAD_LEN, RECEIPT_CONSUMED, RECEIPT_OPEN, STATE_BUNKER,
    STATE_DISENGAGE_PENDING, STATE_NORMAL, STATE_RECOVERY_PENDING, VAULT_SEED,
};
use litesvm::LiteSVM;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use sv_clock::Clock;

const SO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/deploy/bunker_vault.so");
const CHAIN: [u8; 32] = [7u8; 32];
const T0: i64 = 1_800_000_000;
const DISENGAGE_DELAY: i64 = 48 * 3600;
const RECOVERY_DELAY: i64 = 7 * 24 * 3600;
const TTL: i64 = 3600;
const SOL: u64 = 1_000_000_000;
const PACKET: usize = 1232;
/// Payload bytes per WriteReceiptChunk tx (fits a legacy 1,232-byte packet;
/// asserted in `publish`).
const CHUNK: usize = 1_000;

fn ensure_built() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if std::path::Path::new(SO).exists() {
            return;
        }
        let ok = std::process::Command::new("cargo-build-sbf")
            .arg("--manifest-path")
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
            .status()
            .expect("cargo-build-sbf not found")
            .success();
        assert!(ok, "cargo-build-sbf failed");
    });
}

struct Keys([TestSigner; 3]);
impl Keys {
    fn new() -> Self {
        Keys(SLOT_SCHEMES.map(TestSigner::generate))
    }
    fn signer_keys(&self) -> [SignerKey; 3] {
        [0, 1, 2].map(|i| SignerKey { scheme: self.0[i].scheme(), pk: self.0[i].public_key().to_vec() })
    }
    fn policy(&self) -> Policy {
        Policy::new(self.signer_keys()).unwrap()
    }
    fn approve(&self, intent: &Intent) -> Vec<Approval> {
        let m = intent.signing_bytes();
        (0..3).map(|i| Approval { slot: i as u8, scheme: self.0[i].scheme() as u8, sig: self.0[i].sign(&m) }).collect()
    }
}

/// An attested approval plus the bytes to publish in its receipt.
struct Prepared {
    a: Approved,
    payload: Vec<u8>,
}

#[derive(Default, Debug, Clone, Copy)]
struct Cost {
    txs: usize,
    cu: u64,
    max_tx_bytes: usize,
}

struct Env {
    svm: LiteSVM,
    program: Address,
    payer: Keypair,
    attesters: Vec<Keypair>,
    threshold: usize,
    operator: Keypair,
    vault: Address,
    primary: Keys,
    recovery: Keys,
    /// The FN-DSA verifier program the vault was initialised with, if any.
    /// `submit_raw` appends it (after the destination) and `send_sized` adds
    /// a compute-budget instruction when it is present.
    verifier: Option<Address>,
}

fn set_time(svm: &mut LiteSVM, t: i64) {
    let mut c: Clock = svm.get_sysvar();
    c.unix_timestamp = t;
    svm.set_sysvar(&c);
}

/// Custom program error code, if the transaction failed with one.
fn code<T: std::fmt::Debug, E: std::fmt::Debug>(r: &Result<T, E>) -> Option<u32> {
    let s = format!("{:?}", r.as_ref().err()?);
    let i = s.find("Custom(")? + 7;
    s[i..].split(')').next()?.parse().ok()
}

fn err(e: VaultError) -> Option<u32> {
    Some(e as u32)
}

fn attester_set(keys: &[Keypair], m: u8) -> AttesterSet {
    let members: Vec<[u8; 32]> = keys.iter().map(|k| k.pubkey().to_bytes()).collect();
    AttesterSet::new(m, &members).unwrap()
}

impl Env {
    /// Send one tx; returns (CU, serialized tx bytes).
    fn send_sized(&mut self, ix: Instruction, signers: &[&Keypair]) -> Result<(u64, usize), String> {
        self.svm.expire_blockhash(); // distinct tx signature every time
        let mut all: Vec<&Keypair> = vec![&self.payer];
        all.extend_from_slice(signers);
        let mut ixs = Vec::new();
        if self.verifier.is_some_and(|v| ix.accounts.iter().any(|m| m.pubkey == v)) {
            // The verifier alone costs ~0.5M CU; the default is 200k per instruction.
            let mut data = vec![2u8];
            data.extend_from_slice(&1_400_000u32.to_le_bytes());
            ixs.push(Instruction { program_id: solana_sdk_ids::compute_budget::ID, accounts: vec![], data });
        }
        ixs.push(ix);
        let tx = Transaction::new_signed_with_payer(&ixs, Some(&self.payer.pubkey()), &all, self.svm.latest_blockhash());
        let size = bincode::serialized_size(&tx).unwrap() as usize;
        self.svm
            .send_transaction(tx)
            .map(|m| (m.compute_units_consumed, size))
            .map_err(|f| format!("{:?} {:?}", f.err, f.meta.logs.last()))
    }

    fn send(&mut self, ix: Instruction, signers: &[&Keypair]) -> Result<u64, String> {
        self.send_sized(ix, signers).map(|x| x.0)
    }

    fn state(&self) -> VaultAccount {
        VaultAccount::unpack(&self.svm.get_account(&self.vault).unwrap().data).unwrap()
    }

    fn lamports(&self, a: &Address) -> u64 {
        self.svm.get_account(a).map(|a| a.lamports).unwrap_or(0)
    }

    fn now(&self) -> i64 {
        self.svm.get_sysvar::<Clock>().unix_timestamp
    }

    fn intent(&self, action: Action) -> Intent {
        let st = self.state();
        Intent {
            chain_id: CHAIN,
            vault: self.vault.to_bytes(),
            policy_epoch: st.key_version,
            nonce: st.next_nonce,
            expires_at: self.now() + 600,
            action,
        }
    }

    fn prepare_with(&self, keys: &Keys, intent: &Intent) -> Prepared {
        let approvals = keys.approve(intent);
        let a = onchain::attest(&keys.policy(), intent, &approvals).expect("off-chain 3-of-3 must verify");
        Prepared { a, payload: onchain::receipt_payload(&keys.policy(), &approvals) }
    }

    fn prepare(&self, recovery: bool, action: Action) -> Prepared {
        let i = self.intent(action);
        self.prepare_with(if recovery { &self.recovery } else { &self.primary }, &i)
    }

    fn receipt_addr(&self, a: &Approved) -> Address {
        let seeds = onchain::receipt_seeds(&self.vault.to_bytes(), a);
        let refs: Vec<&[u8]> = seeds.iter().map(|s| s.as_slice()).collect();
        Address::find_program_address(&refs, &self.program).0
    }

    /// Receipt address from the vault's stored counter and witness hash.
    fn receipt_for(&self, nonce: u64, witness: &[u8; 32]) -> Address {
        let n = nonce.to_le_bytes();
        Address::find_program_address(&[bunker_wire::RECEIPT_SEED, self.vault.as_ref(), &n, witness], &self.program).0
    }

    fn open_receipt(&mut self, a: &Approved) -> Result<(u64, usize), String> {
        let receipt = self.receipt_addr(a);
        let ix = Instruction {
            program_id: self.program,
            accounts: vec![
                AccountMeta::new(self.payer.pubkey(), true),
                AccountMeta::new_readonly(self.vault, false),
                AccountMeta::new(receipt, false),
                AccountMeta::new_readonly(Address::default(), false),
            ],
            data: onchain::open_receipt_ix_data(a),
        };
        self.send_sized(ix, &[])
    }

    fn write_chunk(&mut self, receipt: Address, data: Vec<u8>, writer: Option<&Keypair>) -> Result<(u64, usize), String> {
        let w = writer.map(|k| k.insecure_clone());
        let signer = w.as_ref().map(|k| k.pubkey()).unwrap_or(self.payer.pubkey());
        let ix = Instruction {
            program_id: self.program,
            accounts: vec![AccountMeta::new_readonly(signer, true), AccountMeta::new(receipt, false)],
            data,
        };
        match &w {
            Some(k) => self.send_sized(ix, &[k]),
            None => self.send_sized(ix, &[]),
        }
    }

    /// Open the receipt and upload all chunks. Asserts each tx fits a
    /// legacy packet.
    fn publish(&mut self, p: &Prepared) -> Cost {
        let mut c = Cost::default();
        let (cu, sz) = self.open_receipt(&p.a).unwrap();
        c = Cost { txs: c.txs + 1, cu: c.cu + cu, max_tx_bytes: c.max_tx_bytes.max(sz) };
        let receipt = self.receipt_addr(&p.a);
        for data in onchain::receipt_chunks(&p.payload, CHUNK) {
            let (cu, sz) = self.write_chunk(receipt, data, None).unwrap();
            assert!(sz <= PACKET, "chunk tx is {sz} bytes");
            c = Cost { txs: c.txs + 1, cu: c.cu + cu, max_tx_bytes: c.max_tx_bytes.max(sz) };
        }
        c
    }

    fn submit_as(&mut self, a: &Approved, dest: Option<Address>, signers: &[Keypair]) -> Result<(u64, usize), String> {
        let receipt = self.receipt_addr(a);
        self.submit_raw(VaultInstruction::SubmitApproved(*a).pack(), receipt, dest, signers)
    }

    fn submit_raw(&mut self, data: Vec<u8>, receipt: Address, dest: Option<Address>, signers: &[Keypair]) -> Result<(u64, usize), String> {
        let mut accounts = vec![AccountMeta::new(self.vault, false), AccountMeta::new(receipt, false)];
        if let Some(d) = dest {
            accounts.push(AccountMeta::new(d, false));
        }
        if let Some(v) = self.verifier {
            accounts.push(AccountMeta::new_readonly(v, false));
        }
        for s in signers {
            accounts.push(AccountMeta::new_readonly(s.pubkey(), true));
        }
        let ix = Instruction { program_id: self.program, accounts, data };
        let owned: Vec<Keypair> = signers.iter().map(|k| k.insecure_clone()).collect();
        let refs: Vec<&Keypair> = owned.iter().collect();
        self.send_sized(ix, &refs)
    }

    fn quorum(&self) -> Vec<Keypair> {
        self.attesters[..self.threshold].iter().map(|k| k.insecure_clone()).collect()
    }

    fn submit(&mut self, a: &Approved, dest: Option<Address>) -> Result<u64, String> {
        let q = self.quorum();
        self.submit_as(a, dest, &q).map(|x| x.0)
    }

    /// Full happy path: 3 PQC signatures -> M attesters verify off-chain ->
    /// receipt published -> SubmitApproved co-signed by M attesters.
    fn approved(&mut self, recovery: bool, action: Action, dest: Option<Address>) -> Result<u64, String> {
        let p = self.prepare(recovery, action);
        self.publish(&p);
        self.submit(&p.a, dest)
    }

    fn operator_ix(&mut self, ix: VaultInstruction, dest: Option<Address>) -> Result<u64, String> {
        let mut accounts = vec![AccountMeta::new_readonly(self.operator.pubkey(), true), AccountMeta::new(self.vault, false)];
        if let Some(d) = dest {
            accounts.push(AccountMeta::new(d, false));
        }
        let op = self.operator.insecure_clone();
        self.send(Instruction { program_id: self.program, accounts, data: ix.pack() }, &[&op])
    }

    fn finalize(&mut self) -> Result<u64, String> {
        let ix = Instruction { program_id: self.program, accounts: vec![AccountMeta::new(self.vault, false)], data: VaultInstruction::Finalize.pack() };
        self.send(ix, &[])
    }
}

#[allow(clippy::too_many_arguments)]
fn init_vault(svm: &mut LiteSVM, program: Address, payer: &Keypair, seed: [u8; 32], attesters: AttesterSet, operator: &Address, primary: &Keys, recovery: &Keys) -> Result<Address, String> {
    init_vault_with(svm, program, payer, seed, attesters, operator, primary, recovery, NO_VERIFIER)
}

#[allow(clippy::too_many_arguments)]
fn init_vault_with(svm: &mut LiteSVM, program: Address, payer: &Keypair, seed: [u8; 32], attesters: AttesterSet, operator: &Address, primary: &Keys, recovery: &Keys, verifier: [u8; 32]) -> Result<Address, String> {
    let (vault, _) = Address::find_program_address(&[VAULT_SEED, &seed], &program);
    let mirror = bunker_core::Vault::new(bunker_core::VaultConfig {
        chain_id: CHAIN,
        vault_id: vault.to_bytes(),
        operator: operator.to_bytes(),
        attesters,
        primary: primary.policy(),
        recovery: recovery.policy(),
        disengage_delay: DISENGAGE_DELAY,
        recovery_delay: RECOVERY_DELAY,
        max_intent_ttl: TTL,
        initial_balance: 0,
    });
    let p = onchain::init_params_with_verifier(&mirror, seed, verifier);
    let ix = Instruction {
        program_id: program,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(Address::default(), false),
        ],
        data: VaultInstruction::Initialize(p).pack(),
    };
    let tx = Transaction::new_signed_with_payer(&[ix], Some(&payer.pubkey()), &[payer], svm.latest_blockhash());
    svm.send_transaction(tx).map_err(|f| format!("{:?}", f.err))?;
    svm.airdrop(&vault, 10 * SOL).unwrap();
    Ok(vault)
}

/// Default: N = 3 attesters, M = 2.
fn env() -> Env {
    env_with(3, 2)
}

fn env_with(n: usize, m: usize) -> Env {
    env_build(n, m, false)
}

/// Where the built FN-DSA-512 verifier lives (see the `verified_*` tests).
fn verifier_so() -> String {
    std::env::var("FNDSA_VERIFIER_SO").expect("set FNDSA_VERIFIER_SO to the lean-svm fndsa512_verify.so")
}

/// A vault pinned to the FN-DSA verifier program.
fn env_verified() -> Env {
    env_build(3, 2, true)
}

fn env_build(n: usize, m: usize, with_verifier: bool) -> Env {
    ensure_built();
    let mut svm = LiteSVM::new();
    let program = Address::new_unique();
    svm.add_program_from_file(program, SO).unwrap();
    set_time(&mut svm, T0);
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100 * SOL).unwrap();
    let attesters: Vec<Keypair> = (0..n).map(|_| Keypair::new()).collect();
    let operator = Keypair::new();
    let (primary, recovery) = (Keys::new(), Keys::new());
    let set = attester_set(&attesters, m as u8);
    let verifier = with_verifier.then(|| {
        let v = Address::new_unique();
        svm.add_program_from_file(v, verifier_so()).unwrap();
        v
    });
    let pinned = verifier.map(|v| v.to_bytes()).unwrap_or(NO_VERIFIER);
    let vault = init_vault_with(&mut svm, program, &payer, [42u8; 32], set, &operator.pubkey(), &primary, &recovery, pinned).unwrap();
    let e = Env { svm, program, payer, attesters, threshold: m, operator, vault, primary, recovery, verifier };
    assert_eq!(e.state().verifier, pinned);
    let st = e.state();
    assert_eq!(st.state, STATE_NORMAL);
    assert_eq!(st.attesters, set);
    assert_eq!(st.policy_hash, e.primary.policy().commitment(0), "on-chain policy hash == bunker-core commitment");
    assert_eq!(st.recovery_policy_hash, e.recovery.policy().commitment(0));
    e
}

// ---------------------------------------------------------------- init

#[test]
fn initialize_layout_bounds_and_double_init() {
    let mut e = env();
    assert_eq!(e.svm.get_account(&e.vault).unwrap().owner, e.program);
    assert_eq!(e.svm.get_account(&e.vault).unwrap().data.len(), VaultAccount::LEN);
    let st = e.state();
    assert_eq!((st.key_version, st.next_nonce, st.attesters.threshold, st.attesters.count), (0, 0, 2, 3));
    assert_eq!(st.primary, e.primary.policy().key_refs());
    let payer = e.payer.insecure_clone();
    let set = attester_set(&e.attesters, 2);
    let o = e.operator.pubkey();
    assert!(init_vault(&mut e.svm, e.program, &payer, [42u8; 32], set, &o, &e.primary, &e.recovery).is_err(), "double init");
    // Out-of-bounds attester sets are rejected at Initialize.
    let bad = AttesterSet { threshold: 3, count: 2, keys: [[1; 32], [2; 32], [0; 32], [0; 32], [0; 32]] };
    let r = init_vault(&mut e.svm, e.program, &payer, [44u8; 32], bad, &o, &e.primary, &e.recovery);
    assert!(r.unwrap_err().contains(&format!("Custom({})", VaultError::BadAttesterSet as u32)));
    let dup = AttesterSet { threshold: 1, count: 2, keys: [[1; 32], [1; 32], [0; 32], [0; 32], [0; 32]] };
    assert!(init_vault(&mut e.svm, e.program, &payer, [45u8; 32], dup, &o, &e.primary, &e.recovery).is_err());
    // 1-of-1 and 5-of-5 are both allowed.
    let one = Keypair::new();
    assert!(init_vault(&mut e.svm, e.program, &payer, [46u8; 32], attester_set(&[one], 1), &o, &e.primary, &e.recovery).is_ok());
    let five: Vec<Keypair> = (0..5).map(|_| Keypair::new()).collect();
    assert!(init_vault(&mut e.svm, e.program, &payer, [47u8; 32], attester_set(&five, 5), &o, &e.primary, &e.recovery).is_ok());
}

// ---------------------------------------------------------------- M-of-N

#[test]
fn m_of_n_happy_path_and_any_m_subset() {
    let mut e = env();
    let alice = Address::new_unique();
    let p = e.prepare(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL });
    e.publish(&p);
    // attesters #1 and #2 (not #0) also form a quorum; all three is fine too
    let q = vec![e.attesters[1].insecure_clone(), e.attesters[2].insecure_clone()];
    e.submit_as(&p.a, Some(alice), &q).unwrap();
    assert_eq!(e.lamports(&alice), SOL);
    let p = e.prepare(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL });
    e.publish(&p);
    let all: Vec<Keypair> = e.attesters.iter().map(|k| k.insecure_clone()).collect();
    e.submit_as(&p.a, Some(alice), &all).unwrap();
    assert_eq!(e.lamports(&alice), 2 * SOL);
    assert_eq!(e.state().next_nonce, 2);
}

#[test]
fn rejects_m_minus_1_duplicate_and_unknown_attesters() {
    let mut e = env();
    let alice = Address::new_unique();
    let p = e.prepare(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL });
    e.publish(&p);
    // M-1 = 1 attester: one compromised classical key can't move funds alone.
    let one = vec![e.attesters[0].insecure_clone()];
    assert_eq!(code(&e.submit_as(&p.a, Some(alice), &one)), err(VaultError::NotEnoughAttesters));
    // The same attester listed twice doesn't count twice.
    let dup = vec![e.attesters[0].insecure_clone(), e.attesters[0].insecure_clone()];
    assert_eq!(code(&e.submit_as(&p.a, Some(alice), &dup)), err(VaultError::DuplicateAttester));
    // An outsider co-signing is rejected even alongside a valid quorum.
    let mallory = Keypair::new();
    let with_outsider = vec![e.attesters[0].insecure_clone(), mallory.insecure_clone()];
    assert_eq!(code(&e.submit_as(&p.a, Some(alice), &with_outsider)), err(VaultError::UnknownAttester));
    let quorum_plus = vec![e.attesters[0].insecure_clone(), e.attesters[1].insecure_clone(), mallory];
    assert_eq!(code(&e.submit_as(&p.a, Some(alice), &quorum_plus)), err(VaultError::UnknownAttester));
    // A listed attester account that didn't sign doesn't count.
    let receipt = e.receipt_addr(&p.a);
    let ix = Instruction {
        program_id: e.program,
        accounts: vec![
            AccountMeta::new(e.vault, false),
            AccountMeta::new(receipt, false),
            AccountMeta::new(alice, false),
            AccountMeta::new_readonly(e.attesters[0].pubkey(), true),
            AccountMeta::new_readonly(e.attesters[1].pubkey(), false),
        ],
        data: VaultInstruction::SubmitApproved(p.a).pack(),
    };
    let a0 = e.attesters[0].insecure_clone();
    assert_eq!(code(&e.send(ix, &[&a0])), err(VaultError::NotEnoughAttesters));
    assert_eq!(e.lamports(&alice), 0);
    assert_eq!(e.state().next_nonce, 0);
    e.submit(&p.a, Some(alice)).unwrap();
}

#[test]
fn rotate_attester_set_via_3_of_3() {
    let mut e = env();
    // Operator can't touch attesters; there is no operator instruction for it.
    let new: Vec<Keypair> = (0..4).map(|_| Keypair::new()).collect();
    let set = attester_set(&new, 3);
    // Invalid sets are refused off-chain (bunker-core) and on-chain.
    let bad = AttesterSet { threshold: 0, count: 1, keys: [[1; 32], [0; 32], [0; 32], [0; 32], [0; 32]] };
    let p = e.prepare(false, Action::SetAttesters { set: bad });
    e.publish(&p);
    assert_eq!(code(&e.submit(&p.a, None)), err(VaultError::BadAttesterSet));
    e.approved(false, Action::SetAttesters { set }, None).unwrap();
    assert_eq!(e.state().attesters, set);
    // Old attesters are now strangers; the new set needs 3 of 4.
    let p = e.prepare(false, Action::Engage);
    e.publish(&p);
    assert_eq!(code(&e.submit(&p.a, None)), err(VaultError::UnknownAttester));
    e.attesters = new;
    e.threshold = 2;
    assert_eq!(code(&e.submit(&p.a, None)), err(VaultError::NotEnoughAttesters));
    e.threshold = 3;
    e.submit(&p.a, None).unwrap();
    assert_eq!(e.state().state, STATE_BUNKER);
}

// ---------------------------------------------------------------- receipts

#[test]
fn receipt_required_and_incomplete_rejected() {
    let mut e = env();
    let alice = Address::new_unique();
    let p = e.prepare(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL });
    // No receipt at all.
    assert_eq!(code(&e.submit(&p.a, Some(alice))), err(VaultError::BadReceipt));
    // Opened but only partially uploaded.
    e.open_receipt(&p.a).unwrap();
    let receipt = e.receipt_addr(&p.a);
    let chunks = onchain::receipt_chunks(&p.payload, CHUNK);
    for c in &chunks[..chunks.len() - 1] {
        e.write_chunk(receipt, c.clone(), None).unwrap();
    }
    assert_eq!(code(&e.submit(&p.a, Some(alice))), err(VaultError::ReceiptIncomplete));
    // Out-of-order and overflowing chunks are refused.
    assert_eq!(code(&e.write_chunk(receipt, chunks[0].clone(), None)), err(VaultError::ChunkOutOfOrder));
    let over = VaultInstruction::WriteReceiptChunk { offset: ((chunks.len() - 1) * CHUNK) as u32, data: vec![0; CHUNK + 1000] }.pack();
    assert_eq!(code(&e.write_chunk(receipt, over, None)), err(VaultError::ChunkOutOfOrder));
    // Only the opener may write.
    let mallory = Keypair::new();
    e.svm.airdrop(&mallory.pubkey(), SOL).unwrap();
    assert_eq!(code(&e.write_chunk(receipt, chunks[chunks.len() - 1].clone(), Some(&mallory))), err(VaultError::NotOpener));
    // Re-opening the same receipt fails.
    assert!(e.open_receipt(&p.a).is_err());
    e.write_chunk(receipt, chunks[chunks.len() - 1].clone(), None).unwrap();
    let h = ReceiptHeader::unpack(&e.svm.get_account(&receipt).unwrap().data).unwrap();
    assert_eq!((h.status, h.written as usize), (RECEIPT_OPEN, PAYLOAD_LEN));
    e.submit(&p.a, Some(alice)).unwrap();
    // A consumed receipt can't be written to anymore.
    assert_eq!(code(&e.write_chunk(receipt, chunks[0].clone(), None)), err(VaultError::BadReceipt));
}

#[test]
fn tampered_receipt_bytes_rejected() {
    let mut e = env();
    let alice = Address::new_unique();
    // Flip one byte in a signature: the witness commitment no longer matches.
    let mut p = e.prepare(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL });
    let s = bunker_wire::sig_range(2).start + 100;
    p.payload[s] ^= 1;
    e.publish(&p);
    assert_eq!(code(&e.submit(&p.a, Some(alice))), err(VaultError::WitnessMismatch));
    // Swap in a different (but well-formed) public key: key hash mismatch.
    let mut p = e.prepare(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL / 2 });
    let other = TestSigner::generate(Scheme::FnDsa512);
    p.payload[bunker_wire::pk_range(1)].copy_from_slice(other.public_key());
    e.publish(&p);
    assert_eq!(code(&e.submit(&p.a, Some(alice))), err(VaultError::KeyHashMismatch));
    // A receipt opened for a different intent digest (same witness seeds) is a mismatch.
    let p = e.prepare(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL / 4 });
    let mut wrong = p.a;
    wrong.intent_digest = [0xAB; 32];
    e.open_receipt(&wrong).unwrap();
    let receipt = e.receipt_addr(&p.a);
    for c in onchain::receipt_chunks(&p.payload, CHUNK) {
        e.write_chunk(receipt, c, None).unwrap();
    }
    assert_eq!(code(&e.submit(&p.a, Some(alice))), err(VaultError::ReceiptMismatch));
    assert_eq!(e.lamports(&alice), 0);
}

#[test]
fn published_bytes_match_and_watcher_reverifies() {
    let mut e = env();
    let alice = Address::new_unique();
    let i = e.intent(Action::Withdraw { to: alice.to_bytes(), amount: SOL });
    let approvals = e.primary.approve(&i);
    let a = onchain::attest(&e.primary.policy(), &i, &approvals).unwrap();
    let p = Prepared { a, payload: onchain::receipt_payload(&e.primary.policy(), &approvals) };
    e.publish(&p);
    e.submit(&p.a, Some(alice)).unwrap();
    let data = e.svm.get_account(&e.receipt_addr(&p.a)).unwrap().data;
    let h = ReceiptHeader::unpack(&data).unwrap();
    assert_eq!(h.status, RECEIPT_CONSUMED);
    assert_eq!(data.len(), ReceiptHeader::ACCOUNT_LEN);
    // Byte-for-byte: the signatures on-chain are exactly what bunker-pqc verified.
    let payload = &data[ReceiptHeader::LEN..];
    for (slot, ap) in approvals.iter().enumerate() {
        assert_eq!(&payload[bunker_wire::sig_range(slot)], ap.sig.as_slice());
        assert_eq!(&payload[bunker_wire::pk_range(slot)], e.primary.0[slot].public_key());
    }
    // Watcher: re-verify from the raw account alone.
    let rep = onchain::watcher_verify(&data).expect("watcher re-verifies all three PQC signatures");
    assert_eq!(rep.vault, e.vault.to_bytes());
    assert_eq!((rep.nonce, rep.key_version), (0, 0));
    assert_eq!(rep.policy_hash, e.state().policy_hash);
    assert_eq!(rep.action, bunker_wire::Action::Withdraw { to: alice.to_bytes(), amount: SOL });
    let q: Vec<[u8; 32]> = e.attesters[..2].iter().map(|k| k.pubkey().to_bytes()).collect();
    assert_eq!(rep.attesters, q, "receipt names the attesters who co-signed");
    // A watcher catches tampering of the stored account (e.g. a bad RPC).
    let mut bad = data.clone();
    bad[ReceiptHeader::LEN + bunker_wire::sig_range(0).start + 7] ^= 1;
    assert_eq!(onchain::watcher_verify(&bad), Err(onchain::WatchError::Signature { slot: 0 }));
    let mut bad = data.clone();
    bad[ReceiptHeader::LEN + bunker_wire::pk_range(2).start] ^= 1;
    assert_eq!(onchain::watcher_verify(&bad), Err(onchain::WatchError::KeyHash { slot: 2 }));
}

/// The case multi-attester + receipts exist for: M colluding attesters
/// approve something the PQC keys never signed. The program can't stop it,
/// but the published receipt proves it to any watcher.
#[test]
fn colluding_quorum_is_detectable_not_prevented() {
    let mut e = env();
    let mallory = Address::new_unique();
    let i = e.intent(Action::Withdraw { to: mallory.to_bytes(), amount: SOL });
    // Forged "approvals": right lengths, wrong bytes.
    let forged: Vec<Approval> = (0..3).map(|s| Approval { slot: s as u8, scheme: SLOT_SCHEMES[s] as u8, sig: vec![0x5A; SLOT_SCHEMES[s].sig_len()] }).collect();
    assert!(matches!(onchain::attest(&e.primary.policy(), &i, &forged), Err(BunkerError::InvalidSignature { .. })), "honest attesters refuse");
    // Two dishonest attesters skip verification and hand-build the payload.
    let a = Approved {
        key_version: i.policy_epoch,
        nonce: i.nonce,
        expires_at: i.expires_at,
        intent_digest: i.digest(),
        policy_commitment: e.primary.policy().commitment(0),
        witness_commitment: bunker_core::witness_commitment(&forged),
        action: i.action.to_wire(),
    };
    let p = Prepared { a, payload: onchain::receipt_payload(&e.primary.policy(), &forged) };
    e.publish(&p);
    e.submit(&p.a, Some(mallory)).unwrap();
    assert_eq!(e.lamports(&mallory), SOL, "the program cannot verify PQC; a colluding M-of-N quorum succeeds");
    let data = e.svm.get_account(&e.receipt_addr(&p.a)).unwrap().data;
    let rep = onchain::watcher_verify(&data);
    assert_eq!(rep, Err(onchain::WatchError::Signature { slot: 0 }), "...but the published receipt exposes it");
}

// ---------------------------------------------------------------- bunker behaviour still holds

#[test]
fn engage_blocks_withdraw_and_authority_change_without_approval() {
    let mut e = env();
    let alice = Address::new_unique();
    e.operator_ix(VaultInstruction::OperatorWithdraw { amount: SOL }, Some(alice)).unwrap();
    e.operator_ix(VaultInstruction::OperatorEngage, None).unwrap();
    assert_eq!(e.state().state, STATE_BUNKER);
    assert_eq!(e.state().engaged_at, T0);
    assert_eq!(code(&e.operator_ix(VaultInstruction::OperatorWithdraw { amount: SOL }, Some(alice))), err(VaultError::Frozen));
    assert_eq!(code(&e.operator_ix(VaultInstruction::OperatorSetOperator { new_operator: [9; 32] }, None)), err(VaultError::Frozen));
    let p = e.prepare(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL });
    e.publish(&p);
    // Swapped action under a valid digest.
    let mut forged = p.a;
    forged.action = bunker_wire::Action::Withdraw { to: alice.to_bytes(), amount: 5 * SOL };
    let q = e.quorum();
    let receipt = e.receipt_addr(&p.a);
    assert_eq!(code(&e.submit_raw(VaultInstruction::SubmitApproved(forged).pack(), receipt, Some(alice), &q)), err(VaultError::IntentDigestMismatch));
    // Wrong policy hash.
    let mut forged = p.a;
    forged.policy_commitment = [0xEE; 32];
    assert_eq!(code(&e.submit_raw(VaultInstruction::SubmitApproved(forged).pack(), receipt, Some(alice), &q)), err(VaultError::PolicyMismatch));
    // Wrong destination.
    let bob = Address::new_unique();
    assert_eq!(code(&e.submit(&p.a, Some(bob))), err(VaultError::DestinationMismatch));
    let i = e.intent(Action::Withdraw { to: alice.to_bytes(), amount: SOL });
    assert_eq!(onchain::attest(&e.primary.policy(), &i, &e.primary.approve(&i)[..2]), Err(BunkerError::MissingSigner { slot: 2 }));
    assert_eq!(e.lamports(&alice), SOL);
    // With the full path the withdrawal lands while engaged.
    e.submit(&p.a, Some(alice)).unwrap();
    assert_eq!(e.lamports(&alice), 2 * SOL);
}

#[test]
fn approved_authority_changes_land_while_engaged() {
    let mut e = env();
    e.operator_ix(VaultInstruction::OperatorEngage, None).unwrap();
    let new_op = Keypair::new();
    e.approved(false, Action::SetOperator { new_operator: new_op.pubkey().to_bytes() }, None).unwrap();
    assert_eq!(e.state().operator, new_op.pubkey().to_bytes());
    let fresh = TestSigner::generate(Scheme::FnDsa512);
    let new_key = SignerKey { scheme: Scheme::FnDsa512, pk: fresh.public_key().to_vec() };
    e.approved(false, Action::RotateSlot { slot: 1, new_key: new_key.clone() }, None).unwrap();
    let st = e.state();
    assert_eq!(st.key_version, 1);
    let mut ks = e.primary.signer_keys();
    ks[1] = new_key;
    assert_eq!(st.policy_hash, Policy::new(ks).unwrap().commitment(1));
    // Old FN-DSA key no longer accepted (its published key hash mismatches).
    let p = e.prepare(false, Action::CancelDisengage);
    e.publish(&p);
    assert_eq!(code(&e.submit(&p.a, None)), err(VaultError::PolicyMismatch));
    e.primary.0[1] = fresh;
    let alice = Address::new_unique();
    e.approved(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL }, Some(alice)).unwrap();
    // Rotating a slot to the wrong scheme is refused on-chain.
    let bad = SignerKey { scheme: Scheme::FnDsa512, pk: TestSigner::generate(Scheme::FnDsa512).public_key().to_vec() };
    let i = e.intent(Action::RotateSlot { slot: 2, new_key: bad });
    let p = e.prepare_with(&e.primary, &i);
    e.publish(&p);
    assert_eq!(code(&e.submit(&p.a, None)), err(VaultError::BadSlotSchemes));
}

#[test]
fn disengage_timelock_enforced() {
    let mut e = env();
    e.operator_ix(VaultInstruction::OperatorEngage, None).unwrap();
    assert_eq!(code(&e.finalize()), err(VaultError::NothingToFinalize));
    e.approved(false, Action::BeginDisengage, None).unwrap();
    let st = e.state();
    assert_eq!(st.state, STATE_DISENGAGE_PENDING);
    assert_eq!(st.disengage_unlock_at, T0 + DISENGAGE_DELAY);
    let alice = Address::new_unique();
    assert_eq!(code(&e.operator_ix(VaultInstruction::OperatorWithdraw { amount: SOL }, Some(alice))), err(VaultError::Frozen));
    set_time(&mut e.svm, T0 + DISENGAGE_DELAY - 1);
    assert_eq!(code(&e.finalize()), err(VaultError::TimelockActive));
    set_time(&mut e.svm, T0 + DISENGAGE_DELAY);
    e.finalize().unwrap();
    assert_eq!(e.state().state, STATE_NORMAL);
    e.operator_ix(VaultInstruction::OperatorWithdraw { amount: SOL }, Some(alice)).unwrap();
    // cancel paths
    e.operator_ix(VaultInstruction::OperatorEngage, None).unwrap();
    e.approved(false, Action::BeginDisengage, None).unwrap();
    e.operator_ix(VaultInstruction::OperatorCancelDisengage, None).unwrap();
    assert_eq!(e.state().state, STATE_BUNKER);
    e.approved(false, Action::BeginDisengage, None).unwrap();
    e.approved(false, Action::CancelDisengage, None).unwrap();
    assert_eq!(e.state().state, STATE_BUNKER);
}

#[test]
fn recovery_veto_then_recovery_finalizes() {
    let mut e = env();
    e.operator_ix(VaultInstruction::OperatorEngage, None).unwrap();
    let attacker = Keys::new();
    let i = e.intent(Action::BeginRecovery { new_primary: attacker.signer_keys() });
    assert!(onchain::attest(&e.recovery.policy(), &i, &e.primary.approve(&i)).is_err(), "primary keys can't sign recovery");
    let wrong = e.prepare_with(&e.primary, &i);
    e.publish(&wrong);
    assert_eq!(code(&e.submit(&wrong.a, None)), err(VaultError::PolicyMismatch));
    e.approved(true, Action::BeginRecovery { new_primary: attacker.signer_keys() }, None).unwrap();
    let st = e.state();
    assert_eq!(st.state, STATE_RECOVERY_PENDING);
    assert_eq!(st.recovery_unlock_at, T0 + RECOVERY_DELAY);
    e.approved(false, Action::CancelRecovery, None).unwrap();
    assert_eq!(e.state().state, STATE_BUNKER);
    set_time(&mut e.svm, T0 + RECOVERY_DELAY);
    assert_eq!(code(&e.finalize()), err(VaultError::NothingToFinalize));

    let t1 = e.now();
    let fresh = Keys::new();
    e.approved(true, Action::BeginRecovery { new_primary: fresh.signer_keys() }, None).unwrap();
    // the recovery receipt publishes the RECOVERY keys and verifies
    let st = e.state();
    let last = e.svm.get_account(&e.receipt_for(st.next_nonce - 1, &st.last_witness_hash)).unwrap();
    let rep = onchain::watcher_verify(&last.data).unwrap();
    assert_eq!(rep.policy_hash, st.recovery_policy_hash);
    set_time(&mut e.svm, t1 + RECOVERY_DELAY - 1);
    assert_eq!(code(&e.finalize()), err(VaultError::TimelockActive));
    set_time(&mut e.svm, t1 + RECOVERY_DELAY);
    e.finalize().unwrap();
    let st = e.state();
    assert_eq!(st.state, STATE_BUNKER);
    assert_eq!(st.key_version, 1);
    assert_eq!(st.primary, fresh.policy().key_refs());
    let alice = Address::new_unique();
    let p = e.prepare(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL });
    e.publish(&p);
    assert_eq!(code(&e.submit(&p.a, Some(alice))), err(VaultError::PolicyMismatch));
    e.primary = fresh;
    e.approved(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL }, Some(alice)).unwrap();
    assert_eq!(e.lamports(&alice), SOL);
}

#[test]
fn replay_wrong_vault_key_version_and_expiry_rejected() {
    let mut e = env();
    let alice = Address::new_unique();
    let p = e.prepare(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL });
    e.publish(&p);
    // Wrong vault: same attesters registered on a second vault.
    let payer = e.payer.insecure_clone();
    let set = attester_set(&e.attesters, 2);
    let o = e.operator.pubkey();
    let vault_b = init_vault(&mut e.svm, e.program, &payer, [43u8; 32], set, &o, &e.primary, &e.recovery).unwrap();
    let vault_a = e.vault;
    let receipt_a = e.receipt_addr(&p.a);
    e.vault = vault_b;
    let q = e.quorum();
    assert_eq!(code(&e.submit_raw(VaultInstruction::SubmitApproved(p.a).pack(), receipt_a, Some(alice), &q)), err(VaultError::IntentDigestMismatch));
    e.vault = vault_a;
    // Wrong key version.
    let mut i = e.intent(Action::Withdraw { to: alice.to_bytes(), amount: SOL });
    i.policy_epoch = 1;
    let pk = e.prepare_with(&e.primary, &i);
    assert_eq!(code(&e.submit(&pk.a, Some(alice))), err(VaultError::StaleKeyVersion));
    // Expired.
    set_time(&mut e.svm, p.a.expires_at + 1);
    assert_eq!(code(&e.submit(&p.a, Some(alice))), err(VaultError::Expired));
    set_time(&mut e.svm, T0);
    // Lands once, then the replay is rejected by the counter.
    e.submit(&p.a, Some(alice)).unwrap();
    assert_eq!(code(&e.submit(&p.a, Some(alice))), err(VaultError::BadNonce));
    assert_eq!(e.lamports(&alice), SOL);
    // Receipts can't be opened for an already-used counter.
    let mut old = p.a;
    old.witness_commitment = [1; 32];
    assert_eq!(code(&e.open_receipt(&old)), err(VaultError::BadNonce));
}

/// Prints tx counts, sizes, CU and rent for docs/BUNKER-MODE.md.
/// Run with `-- --nocapture cost_report`.
#[test]
fn cost_report() {
    for (n, m) in [(3usize, 2usize), (5, 5), (1, 1)] {
        let mut e = env_with(n, m);
        let alice = Address::new_unique();
        let p = e.prepare(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL });
        let receipt = e.receipt_addr(&p.a);
        let (open_cu, open_sz) = e.open_receipt(&p.a).unwrap();
        let mut chunk_cu = vec![];
        let mut chunk_sz = 0;
        for data in onchain::receipt_chunks(&p.payload, CHUNK) {
            let (cu, sz) = e.write_chunk(receipt, data, None).unwrap();
            chunk_cu.push(cu);
            chunk_sz = chunk_sz.max(sz);
        }
        let q = e.quorum();
        let (sub_cu, sub_sz) = e.submit_as(&p.a, Some(alice), &q).unwrap();
        let rent = e.lamports(&receipt);
        if (n, m) == (3, 2) {
            println!(
                "COST receipt_account_bytes={} payload_bytes={} receipt_rent_lamports={} chunk_payload={} chunk_txs={}",
                ReceiptHeader::ACCOUNT_LEN,
                PAYLOAD_LEN,
                rent,
                CHUNK,
                chunk_cu.len()
            );
            println!(
                "COST open_receipt_cu={open_cu} open_tx_bytes={open_sz} chunk_cu_min={} chunk_cu_max={} chunk_cu_total={} chunk_tx_bytes_max={chunk_sz}",
                chunk_cu.iter().min().unwrap(),
                chunk_cu.iter().max().unwrap(),
                chunk_cu.iter().sum::<u64>()
            );
        }
        println!("COST n={n} m={m} submit_withdraw_cu={sub_cu} submit_tx_bytes={sub_sz} total_txs={}", 2 + chunk_cu.len());
    }
}

// ------------------------------------------------- on-chain FN-DSA verification
//
// These need the verifier program built from lean-svm
// (`lake exe lean-svm build Examples.FnDsa512Verify Examples.FnDsa512Verify.entrypoint -o fndsa512_verify.so --certify`):
//   FNDSA_VERIFIER_SO=/path/fndsa512_verify.so cargo test --release -p bunker-vault --test litesvm -- --ignored

/// Attested approvals whose signatures were replaced per slot: `Some(sig)`
/// swaps that slot's signature, `None` keeps the honest one. The off-chain
/// check is skipped, as a colluding attester quorum would.
fn colluding(e: &Env, i: &Intent, swap: [Option<Vec<u8>>; 3]) -> Prepared {
    let mut approvals = e.primary.approve(i);
    for (slot, s) in swap.into_iter().enumerate() {
        if let Some(sig) = s {
            approvals[slot].sig = sig;
        }
    }
    let a = Approved {
        key_version: i.policy_epoch,
        nonce: i.nonce,
        expires_at: i.expires_at,
        intent_digest: i.digest(),
        policy_commitment: e.primary.policy().commitment(0),
        witness_commitment: bunker_core::witness_commitment(&approvals),
        action: i.action.to_wire(),
    };
    Prepared { a, payload: onchain::receipt_payload(&e.primary.policy(), &approvals) }
}

fn junk(slot: usize) -> Option<Vec<u8>> {
    Some(vec![0x5A; SLOT_SCHEMES[slot].sig_len()])
}

#[test]
#[ignore = "needs FNDSA_VERIFIER_SO"]
fn verified_happy_path_lands_and_reports_cost() {
    let mut e = env_verified();
    let alice = Address::new_unique();
    let p = e.prepare(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL });
    e.publish(&p);
    let (cu, sz) = e.submit_as(&p.a, Some(alice), &e.quorum()).unwrap();
    println!("COST verified_submit_withdraw_cu={cu} tx_bytes={sz}");
    assert_eq!(e.lamports(&alice), SOL);
    assert_eq!(e.state().next_nonce, 1);
    assert!(cu > 400_000 && cu < 1_400_000, "unexpected CU {cu}");
    let data = e.svm.get_account(&e.receipt_addr(&p.a)).unwrap().data;
    assert!(onchain::watcher_verify(&data).is_ok(), "honest receipt verifies off-chain too");
}

#[test]
#[ignore = "needs FNDSA_VERIFIER_SO"]
fn verified_vault_rejects_forged_fn_dsa_even_with_full_quorum() {
    let mut e = env_verified();
    let mallory = Address::new_unique();
    let i = e.intent(Action::Withdraw { to: mallory.to_bytes(), amount: SOL });
    // All three signatures forged: the case `colluding_quorum_is_detectable_not_prevented` lets through.
    let p = colluding(&e, &i, [junk(0), junk(1), junk(2)]);
    e.publish(&p);
    let r = e.submit_as(&p.a, Some(mallory), &e.quorum());
    println!("forged FN-DSA -> {r:?}");
    assert_eq!(code(&r), Some(4), "verifier rejects the signature encoding");
    assert_eq!(e.lamports(&mallory), 0);
    assert_eq!(e.state().next_nonce, 0);
    // Only the FN-DSA slot forged: still rejected.
    let p = colluding(&e, &i, [None, junk(1), None]);
    e.publish(&p);
    let r = e.submit_as(&p.a, Some(mallory), &e.quorum());
    assert_eq!(code(&r), Some(4));
    assert_eq!(e.lamports(&mallory), 0);
}

#[test]
#[ignore = "needs FNDSA_VERIFIER_SO"]
fn verified_vault_rejects_a_valid_signature_over_a_different_intent() {
    let mut e = env_verified();
    let mallory = Address::new_unique();
    let i = e.intent(Action::Withdraw { to: mallory.to_bytes(), amount: SOL });
    let other = e.intent(Action::Withdraw { to: mallory.to_bytes(), amount: 5 * SOL });
    // A well-formed FN-DSA signature by the registered key, but over another intent.
    let wrong = e.primary.0[1].sign(&other.signing_bytes());
    let p = colluding(&e, &i, [None, Some(wrong), None]);
    e.publish(&p);
    let r = e.submit_as(&p.a, Some(mallory), &e.quorum());
    println!("wrong-intent FN-DSA -> {r:?}");
    assert_eq!(code(&r), Some(5), "norm check fails");
    assert_eq!(e.lamports(&mallory), 0);
    assert_eq!(e.state().next_nonce, 0);
}

#[test]
#[ignore = "needs FNDSA_VERIFIER_SO"]
fn verified_vault_still_cannot_see_the_other_two_slots() {
    let mut e = env_verified();
    let mallory = Address::new_unique();
    let i = e.intent(Action::Withdraw { to: mallory.to_bytes(), amount: SOL });
    // ML-DSA and SLH-DSA forged, FN-DSA honest: the program has no verifier for those.
    let p = colluding(&e, &i, [junk(0), None, junk(2)]);
    e.publish(&p);
    e.submit_as(&p.a, Some(mallory), &e.quorum()).unwrap();
    assert_eq!(e.lamports(&mallory), SOL);
    let data = e.svm.get_account(&e.receipt_addr(&p.a)).unwrap().data;
    assert_eq!(onchain::watcher_verify(&data), Err(onchain::WatchError::Signature { slot: 0 }), "the watcher still flags it");
}

#[test]
#[ignore = "needs FNDSA_VERIFIER_SO"]
fn verified_vault_requires_the_pinned_verifier_account() {
    let mut e = env_verified();
    let alice = Address::new_unique();
    let p = e.prepare(false, Action::Withdraw { to: alice.to_bytes(), amount: SOL });
    e.publish(&p);
    let good = e.verifier;
    // Another executable account in its place (the vault program itself).
    e.verifier = Some(e.program);
    assert_eq!(code(&e.submit_as(&p.a, Some(alice), &e.quorum())), err(VaultError::BadVerifier));
    // A non-executable account.
    e.verifier = Some(e.payer.pubkey());
    assert_eq!(code(&e.submit_as(&p.a, Some(alice), &e.quorum())), err(VaultError::BadVerifier));
    e.verifier = good;
    e.submit_as(&p.a, Some(alice), &e.quorum()).unwrap();
    assert_eq!(e.lamports(&alice), SOL);
}

#[test]
#[ignore = "needs FNDSA_VERIFIER_SO"]
fn verified_recovery_path_is_checked_too() {
    let mut e = env_verified();
    let attacker = Keys::new();
    let i = e.intent(Action::BeginRecovery { new_primary: attacker.signer_keys() });
    let p = colluding(&e, &i, [None, None, None]);
    // Same intent signed by the *recovery* policy but with a junk FN-DSA signature.
    let mut approvals = e.recovery.approve(&i);
    approvals[1].sig = vec![0x5A; SLOT_SCHEMES[1].sig_len()];
    let forged = Approved { policy_commitment: e.recovery.policy().commitment(0), witness_commitment: bunker_core::witness_commitment(&approvals), ..p.a };
    let bad = Prepared { a: forged, payload: onchain::receipt_payload(&e.recovery.policy(), &approvals) };
    e.publish(&bad);
    assert_eq!(code(&e.submit_as(&bad.a, None, &e.quorum())), Some(4));
    assert_eq!(e.state().state, STATE_NORMAL);
    // The honest recovery goes through.
    e.approved(true, Action::BeginRecovery { new_primary: attacker.signer_keys() }, None).unwrap();
    assert_eq!(e.state().state, STATE_RECOVERY_PENDING);
}

#[test]
#[ignore = "needs exact FNDSA_VERIFIER_SO"]
fn verified_vault_rejects_missing_fn_dsa_without_changing_accounts() {
    let mut e = env_verified();
    let destination = Address::new_unique();
    let p = e.prepare(false, Action::Withdraw { to: destination.to_bytes(), amount: SOL });
    e.open_receipt(&p.a).unwrap();
    let receipt = e.receipt_addr(&p.a);
    // Only write up to (but not including) the FN-DSA signature. The receipt
    // protocol writes sequentially, so later bytes are also still absent.
    let prefix = &p.payload[..bunker_wire::sig_range(1).start];
    for data in onchain::receipt_chunks(prefix, CHUNK) {
        e.write_chunk(receipt, data, None).unwrap();
    }
    let before = [e.vault, destination, receipt].map(|key| e.svm.get_account(&key));
    assert_eq!(code(&e.submit(&p.a, Some(destination))), err(VaultError::ReceiptIncomplete));
    let after = [e.vault, destination, receipt].map(|key| e.svm.get_account(&key));
    assert_eq!(after, before, "rejection changed vault, destination, or receipt");
}

#[test]
#[ignore = "needs exact FNDSA_VERIFIER_SO"]
fn verified_vault_rejects_replay_without_changing_accounts() {
    let mut e = env_verified();
    let destination = Address::new_unique();
    let p = e.prepare(false, Action::Withdraw { to: destination.to_bytes(), amount: SOL });
    e.publish(&p);
    e.submit(&p.a, Some(destination)).expect("first approval lands");
    let receipt = e.receipt_addr(&p.a);
    let before = [e.vault, destination, receipt].map(|key| e.svm.get_account(&key).unwrap());
    assert_eq!(e.state().next_nonce, 1);
    assert_eq!(code(&e.submit(&p.a, Some(destination))), err(VaultError::BadNonce));
    let after = [e.vault, destination, receipt].map(|key| e.svm.get_account(&key).unwrap());
    assert_eq!(after, before, "rejected replay changed vault, destination, or receipt");
}

#[test]
fn initialize_rejects_verifier_equal_to_program_and_stores_pinned_one() {
    let mut e = env();
    let payer = e.payer.insecure_clone();
    let set = attester_set(&e.attesters, 2);
    let o = e.operator.pubkey();
    let r = init_vault_with(&mut e.svm, e.program, &payer, [50u8; 32], set, &o, &e.primary, &e.recovery, e.program.to_bytes());
    assert!(r.unwrap_err().contains(&format!("Custom({})", VaultError::BadConfig as u32)));
    // Any other key is pinned as given; a vault with no verifier keeps today's behaviour.
    let v = Address::new_unique();
    let vault = init_vault_with(&mut e.svm, e.program, &payer, [51u8; 32], set, &o, &e.primary, &e.recovery, v.to_bytes()).unwrap();
    let st = VaultAccount::unpack(&e.svm.get_account(&vault).unwrap().data).unwrap();
    assert_eq!(st.verifier, v.to_bytes());
    assert_eq!(e.state().verifier, NO_VERIFIER);
}
