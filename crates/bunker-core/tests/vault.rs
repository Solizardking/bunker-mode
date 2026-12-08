//! Bunker Mode behaviour tests. All keys are generated at runtime with the
//! OS RNG and never written anywhere. No network, no chain.

use bunker_core::*;
use bunker_pqc::{signer::TestSigner, Scheme, SLOT_SCHEMES};

const CHAIN: Hash = [7u8; 32];
const VAULT: Pubkey = [9u8; 32];
const OPERATOR: Pubkey = [1u8; 32];
const ALICE: Pubkey = [0xA1; 32];
const T0: i64 = 1_800_000_000;
const DISENGAGE_DELAY: i64 = 48 * 3600;
const RECOVERY_DELAY: i64 = 7 * 24 * 3600;
const TTL: i64 = 3600;

struct Keys([TestSigner; 3]);

impl Keys {
    fn new() -> Self {
        Keys(SLOT_SCHEMES.map(TestSigner::generate))
    }
    fn policy(&self) -> Policy {
        Policy::new(self.signer_keys()).unwrap()
    }
    fn signer_keys(&self) -> [SignerKey; 3] {
        [0, 1, 2].map(|i| SignerKey { scheme: self.0[i].scheme(), pk: self.0[i].public_key().to_vec() })
    }
    fn approve(&self, intent: &Intent) -> Vec<Approval> {
        let msg = intent.signing_bytes();
        (0..3)
            .map(|i| Approval { slot: i as u8, scheme: self.0[i].scheme() as u8, sig: self.0[i].sign(&msg) })
            .collect()
    }
}

struct Fx {
    vault: Vault,
    primary: Keys,
    recovery: Keys,
}

fn fx() -> Fx {
    let primary = Keys::new();
    let recovery = Keys::new();
    let vault = Vault::new(VaultConfig {
        chain_id: CHAIN,
        vault_id: VAULT,
        operator: OPERATOR,
        attesters: AttesterSet::new(2, &[[5u8; 32], [6u8; 32], [7u8; 32]]).unwrap(),
        primary: primary.policy(),
        recovery: recovery.policy(),
        disengage_delay: DISENGAGE_DELAY,
        recovery_delay: RECOVERY_DELAY,
        max_intent_ttl: TTL,
        initial_balance: 1_000_000,
    });
    Fx { vault, primary, recovery }
}

fn intent(v: &Vault, action: Action, now: i64) -> Intent {
    Intent {
        chain_id: v.chain_id(),
        vault: v.vault_id(),
        policy_epoch: v.policy_epoch(),
        nonce: v.next_nonce(),
        expires_at: now + 600,
        action,
    }
}

fn signed(f: &mut Fx, action: Action, now: i64) -> Result<(Effect, ExecutionRecord), BunkerError> {
    let i = intent(&f.vault, action, now);
    let a = f.primary.approve(&i);
    f.vault.execute_signed(&i, &a, now)
}

fn engage(f: &mut Fx) {
    f.vault.operator_action(&OPERATOR, OperatorAction::Engage, T0).unwrap();
    assert_eq!(f.vault.state(), &State::Bunker);
}

// ------------------------------------------------------------ valid 3-of-3

#[test]
fn valid_3_of_3_withdraw_and_record() {
    let mut f = fx();
    let i = intent(&f.vault, Action::Withdraw { to: ALICE, amount: 250 }, T0);
    let a = f.primary.approve(&i);
    let (effect, rec) = f.vault.execute_signed(&i, &a, T0).unwrap();
    assert_eq!(effect, Effect::Transferred { to: ALICE, amount: 250 });
    assert_eq!(f.vault.balance(), 1_000_000 - 250);
    assert_eq!(f.vault.next_nonce(), 1);
    assert_eq!(rec.intent_digest, i.digest());
    assert_eq!(rec.policy_commitment, f.primary.policy().commitment(0));
    assert_eq!(rec.witness_commitment, witness_commitment(&a));
    // approvals may arrive in any order
    let i2 = intent(&f.vault, Action::Withdraw { to: ALICE, amount: 1 }, T0);
    let mut a2 = f.primary.approve(&i2);
    a2.reverse();
    f.vault.execute_signed(&i2, &a2, T0).unwrap();
}

// ------------------------------------------------------------ rejections

#[test]
fn any_single_scheme_failure_rejects() {
    let mut f = fx();
    let i = intent(&f.vault, Action::Withdraw { to: ALICE, amount: 10 }, T0);
    let good = f.primary.approve(&i);
    for slot in 0..3 {
        // corrupt one byte in exactly one scheme's signature
        let mut a = good.clone();
        let mid = a[slot].sig.len() / 2;
        a[slot].sig[mid] ^= 0x40;
        assert_eq!(
            f.vault.execute_signed(&i, &a, T0),
            Err(BunkerError::InvalidSignature { slot: slot as u8 }),
            "slot {slot} ({:?})",
            SLOT_SCHEMES[slot]
        );
        // a valid signature from a different key of the same scheme
        let mut a = good.clone();
        let impostor = TestSigner::generate(SLOT_SCHEMES[slot]);
        a[slot].sig = impostor.sign(&i.signing_bytes());
        assert_eq!(f.vault.execute_signed(&i, &a, T0), Err(BunkerError::InvalidSignature { slot: slot as u8 }));
        // a valid signature by the right key over a different intent
        let mut a = good.clone();
        let other = Intent { action: Action::Withdraw { to: ALICE, amount: 11 }, ..i.clone() };
        a[slot].sig = f.primary.0[slot].sign(&other.signing_bytes());
        assert_eq!(f.vault.execute_signed(&i, &a, T0), Err(BunkerError::InvalidSignature { slot: slot as u8 }));
    }
    assert_eq!(f.vault.balance(), 1_000_000);
    assert_eq!(f.vault.next_nonce(), 0, "failures must not consume the nonce");
    // and the untouched set still works
    f.vault.execute_signed(&i, &good, T0).unwrap();
}

#[test]
fn missing_or_duplicate_signer_rejects() {
    let mut f = fx();
    let i = intent(&f.vault, Action::Withdraw { to: ALICE, amount: 10 }, T0);
    let good = f.primary.approve(&i);
    for slot in 0..3 {
        let a: Vec<_> = good.iter().filter(|x| x.slot != slot).cloned().collect();
        assert_eq!(f.vault.execute_signed(&i, &a, T0), Err(BunkerError::MissingSigner { slot }));
    }
    assert_eq!(f.vault.execute_signed(&i, &[], T0), Err(BunkerError::MissingSigner { slot: 0 }));
    // duplicate: slot 0 twice instead of slot 1
    let a = vec![good[0].clone(), good[0].clone(), good[2].clone()];
    assert_eq!(f.vault.execute_signed(&i, &a, T0), Err(BunkerError::DuplicateSigner { slot: 0 }));
    // extra unknown slot
    let mut a = good.clone();
    a.push(Approval { slot: 3, scheme: 1, sig: good[0].sig.clone() });
    assert_eq!(f.vault.execute_signed(&i, &a, T0), Err(BunkerError::UnknownSlot { slot: 3 }));
}

#[test]
fn replayed_and_stale_messages_reject() {
    let mut f = fx();
    let i = intent(&f.vault, Action::Withdraw { to: ALICE, amount: 10 }, T0);
    let a = f.primary.approve(&i);
    f.vault.execute_signed(&i, &a, T0).unwrap();
    // exact replay
    assert_eq!(f.vault.execute_signed(&i, &a, T0), Err(BunkerError::BadNonce));
    // future nonce signed in advance
    let mut fut = intent(&f.vault, Action::Withdraw { to: ALICE, amount: 10 }, T0);
    fut.nonce += 1;
    let fa = f.primary.approve(&fut);
    assert_eq!(f.vault.execute_signed(&fut, &fa, T0), Err(BunkerError::BadNonce));
    // expired
    let i2 = intent(&f.vault, Action::Withdraw { to: ALICE, amount: 10 }, T0);
    let a2 = f.primary.approve(&i2);
    assert_eq!(f.vault.execute_signed(&i2, &a2, i2.expires_at + 1), Err(BunkerError::Expired));
    // expiry too far in the future (unbounded pre-signed intents)
    let mut far = i2.clone();
    far.expires_at = T0 + TTL + 1;
    let fa = f.primary.approve(&far);
    assert_eq!(f.vault.execute_signed(&far, &fa, T0), Err(BunkerError::ExpiryTooFar));
    // other chain / other vault (cross-domain replay)
    let mut oc = i2.clone();
    oc.chain_id = [8u8; 32];
    let oa = f.primary.approve(&oc);
    assert_eq!(f.vault.execute_signed(&oc, &oa, T0), Err(BunkerError::WrongDomain));
    let mut ov = i2.clone();
    ov.vault = [10u8; 32];
    let oa = f.primary.approve(&ov);
    assert_eq!(f.vault.execute_signed(&ov, &oa, T0), Err(BunkerError::WrongDomain));
    // stale policy epoch: signed before a rotation
    let pre = intent(&f.vault, Action::Withdraw { to: ALICE, amount: 10 }, T0);
    let pre_a = f.primary.approve(&pre);
    let new_ml = TestSigner::generate(Scheme::MlDsa65);
    signed(&mut f, Action::RotateSlot { slot: 0, new_key: SignerKey { scheme: Scheme::MlDsa65, pk: new_ml.public_key().to_vec() } }, T0).unwrap();
    let mut pre2 = pre.clone();
    pre2.nonce = f.vault.next_nonce(); // even with a fresh nonce
    let pre2_a = f.primary.approve(&pre2);
    assert_eq!(f.vault.execute_signed(&pre, &pre_a, T0), Err(BunkerError::StaleEpoch));
    assert_eq!(f.vault.execute_signed(&pre2, &pre2_a, T0), Err(BunkerError::StaleEpoch));
}

#[test]
fn wrong_scheme_key_in_slot_rejected() {
    let f = fx();
    let k = f.primary.signer_keys();
    // Falcon key registered in the ML-DSA slot (tag says Falcon)
    let bad = [k[1].clone(), k[0].clone(), k[2].clone()];
    assert_eq!(Policy::new(bad), Err(BunkerError::WrongSchemeForSlot { slot: 0 }));
    // two keys of the same scheme
    let dup = [k[0].clone(), k[0].clone(), k[2].clone()];
    assert_eq!(Policy::new(dup), Err(BunkerError::WrongSchemeForSlot { slot: 1 }));
    // tag says ML-DSA but bytes are a Falcon key
    let mislabeled = [SignerKey { scheme: Scheme::MlDsa65, pk: k[1].pk.clone() }, k[1].clone(), k[2].clone()];
    assert_eq!(Policy::new(mislabeled), Err(BunkerError::BadPublicKey { slot: 0 }));
    // SLH-DSA slot with a 32-byte blob of the right length but random content is
    // accepted at registration (any 32 bytes are a syntactically valid key), so
    // the test only checks length-based rejection for SLH-DSA:
    let short = [k[0].clone(), k[1].clone(), SignerKey { scheme: Scheme::SlhDsaSha2_128s, pk: vec![0; 31] }];
    assert_eq!(Policy::new(short), Err(BunkerError::BadPublicKey { slot: 2 }));
}

#[test]
fn approval_declaring_wrong_scheme_rejected() {
    let mut f = fx();
    let i = intent(&f.vault, Action::Withdraw { to: ALICE, amount: 10 }, T0);
    let mut a = f.primary.approve(&i);
    a[1].scheme = Scheme::MlDsa65 as u8; // Falcon slot claims ML-DSA
    assert_eq!(f.vault.execute_signed(&i, &a, T0), Err(BunkerError::WrongScheme { slot: 1 }));
    // swap two signatures between slots (scheme tags follow the sigs)
    let mut a = f.primary.approve(&i);
    let (s0, s2) = (a[0].clone(), a[2].clone());
    a[0] = Approval { slot: 0, ..s2 };
    a[2] = Approval { slot: 2, ..s0 };
    assert_eq!(f.vault.execute_signed(&i, &a, T0), Err(BunkerError::WrongScheme { slot: 0 }));
}

#[test]
fn rotating_a_slot_to_the_wrong_scheme_is_rejected() {
    let mut f = fx();
    let falcon = TestSigner::generate(Scheme::FnDsa512);
    let r = signed(&mut f, Action::RotateSlot { slot: 2, new_key: SignerKey { scheme: Scheme::FnDsa512, pk: falcon.public_key().to_vec() } }, T0);
    assert_eq!(r, Err(BunkerError::WrongSchemeForSlot { slot: 2 }));
    assert_eq!(f.vault.policy_epoch(), 0);
}

// ------------------------------------------------------------ bunker engage

#[test]
fn normal_mode_operator_can_withdraw_and_change_operator() {
    let mut f = fx();
    f.vault.operator_action(&OPERATOR, OperatorAction::Withdraw { to: ALICE, amount: 5 }, T0).unwrap();
    assert_eq!(f.vault.operator_action(&ALICE, OperatorAction::Withdraw { to: ALICE, amount: 5 }, T0), Err(BunkerError::NotOperator));
    f.vault.operator_action(&OPERATOR, OperatorAction::SetOperator { new_operator: [2; 32] }, T0).unwrap();
    assert_eq!(f.vault.operator(), &[2; 32]);
}

#[test]
fn engage_blocks_withdrawals_and_authority_changes() {
    let mut f = fx();
    engage(&mut f);
    // classical operator path frozen
    assert_eq!(f.vault.operator_action(&OPERATOR, OperatorAction::Withdraw { to: ALICE, amount: 1 }, T0), Err(BunkerError::Frozen));
    assert_eq!(f.vault.operator_action(&OPERATOR, OperatorAction::SetOperator { new_operator: [3; 32] }, T0), Err(BunkerError::Frozen));
    assert_eq!(f.vault.balance(), 1_000_000);
    assert_eq!(f.vault.operator(), &OPERATOR);
    // ... so is anything that isn't a full PQC quorum
    let i = intent(&f.vault, Action::Withdraw { to: ALICE, amount: 1 }, T0);
    let a = f.primary.approve(&i);
    assert_eq!(f.vault.execute_signed(&i, &a[..2], T0), Err(BunkerError::MissingSigner { slot: 2 }));
    // the PQC 3-of-3 path still works for both outflows and authority changes
    f.vault.execute_signed(&i, &a, T0).unwrap();
    assert_eq!(f.vault.balance(), 999_999);
    signed(&mut f, Action::SetOperator { new_operator: [4; 32] }, T0).unwrap();
    assert_eq!(f.vault.operator(), &[4; 32]);
    let new_fn = TestSigner::generate(Scheme::FnDsa512);
    signed(&mut f, Action::RotateSlot { slot: 1, new_key: SignerKey { scheme: Scheme::FnDsa512, pk: new_fn.public_key().to_vec() } }, T0).unwrap();
    assert_eq!(f.vault.policy_epoch(), 1);
    assert_eq!(f.vault.state(), &State::Bunker);
    // engaging twice is an error, not a silent no-op
    assert_eq!(f.vault.operator_action(&[4; 32], OperatorAction::Engage, T0), Err(BunkerError::InvalidState));
}

#[test]
fn pqc_quorum_can_engage_too() {
    let mut f = fx();
    signed(&mut f, Action::Engage, T0).unwrap();
    assert_eq!(f.vault.state(), &State::Bunker);
}

// ------------------------------------------------------------ disengage timelock

#[test]
fn disengage_respects_timelock() {
    let mut f = fx();
    engage(&mut f);
    // operator can't disengage at all; there is no operator BeginDisengage
    assert_eq!(f.vault.finalize(T0), Err(BunkerError::NothingToFinalize));
    signed(&mut f, Action::BeginDisengage, T0).unwrap();
    assert_eq!(f.vault.state(), &State::DisengagePending { unlock_at: T0 + DISENGAGE_DELAY });
    // restrictions stay on while pending
    assert_eq!(f.vault.operator_action(&OPERATOR, OperatorAction::Withdraw { to: ALICE, amount: 1 }, T0 + 10), Err(BunkerError::Frozen));
    // too early
    assert_eq!(f.vault.finalize(T0 + DISENGAGE_DELAY - 1), Err(BunkerError::TimelockActive { remaining: 1 }));
    assert_eq!(f.vault.finalize(T0), Err(BunkerError::TimelockActive { remaining: DISENGAGE_DELAY }));
    // exactly at unlock
    f.vault.finalize(T0 + DISENGAGE_DELAY).unwrap();
    assert_eq!(f.vault.state(), &State::Normal);
    f.vault.operator_action(&OPERATOR, OperatorAction::Withdraw { to: ALICE, amount: 1 }, T0 + DISENGAGE_DELAY).unwrap();
}

#[test]
fn pending_disengage_can_be_cancelled() {
    let mut f = fx();
    engage(&mut f);
    signed(&mut f, Action::BeginDisengage, T0).unwrap();
    // the hot key can tighten: cancel the disengage
    f.vault.operator_action(&OPERATOR, OperatorAction::CancelDisengage, T0 + 1).unwrap();
    assert_eq!(f.vault.state(), &State::Bunker);
    assert_eq!(f.vault.finalize(T0 + DISENGAGE_DELAY), Err(BunkerError::NothingToFinalize));
    // PQC cancel and re-engage paths
    signed(&mut f, Action::BeginDisengage, T0 + 2).unwrap();
    signed(&mut f, Action::CancelDisengage, T0 + 3).unwrap();
    assert_eq!(f.vault.state(), &State::Bunker);
    signed(&mut f, Action::BeginDisengage, T0 + 4).unwrap();
    signed(&mut f, Action::Engage, T0 + 5).unwrap();
    assert_eq!(f.vault.state(), &State::Bunker);
    // a key rotation while pending also cancels it
    signed(&mut f, Action::BeginDisengage, T0 + 6).unwrap();
    let new_slh = TestSigner::generate(Scheme::SlhDsaSha2_128s);
    signed(&mut f, Action::RotateSlot { slot: 2, new_key: SignerKey { scheme: Scheme::SlhDsaSha2_128s, pk: new_slh.public_key().to_vec() } }, T0 + 7).unwrap();
    assert_eq!(f.vault.state(), &State::Bunker);
}

// ------------------------------------------------------------ recovery

#[test]
fn recovery_replaces_lost_primary_after_timelock() {
    let mut f = fx();
    engage(&mut f);
    // Primary loses a key; the recovery quorum installs a fresh primary set.
    let fresh = Keys::new();
    let i = intent(&f.vault, Action::BeginRecovery { new_primary: fresh.signer_keys() }, T0);
    // the primary quorum cannot start recovery
    let pa = f.primary.approve(&i);
    assert!(matches!(f.vault.execute_signed(&i, &pa, T0), Err(BunkerError::InvalidSignature { .. })));
    let ra = f.recovery.approve(&i);
    f.vault.execute_signed(&i, &ra, T0).unwrap();
    assert!(matches!(f.vault.state(), State::RecoveryPending { unlock_at, .. } if *unlock_at == T0 + RECOVERY_DELAY));
    // bunker restrictions remain during recovery
    assert_eq!(f.vault.operator_action(&OPERATOR, OperatorAction::Withdraw { to: ALICE, amount: 1 }, T0), Err(BunkerError::Frozen));
    // recovery quorum can't do anything else
    let w = intent(&f.vault, Action::Withdraw { to: ALICE, amount: 1 }, T0);
    let wa = f.recovery.approve(&w);
    assert!(matches!(f.vault.execute_signed(&w, &wa, T0), Err(BunkerError::InvalidSignature { .. })));
    // timelock
    assert_eq!(f.vault.finalize(T0 + RECOVERY_DELAY - 1), Err(BunkerError::TimelockActive { remaining: 1 }));
    let e = f.vault.finalize(T0 + RECOVERY_DELAY).unwrap();
    assert_eq!(e, Effect::PolicyRotated { epoch: 1 });
    assert_eq!(f.vault.state(), &State::Bunker, "recovery lands in Bunker, not Normal");
    assert_eq!(f.vault.primary(), &fresh.policy());
    // old primary is dead, new primary works
    let now = T0 + RECOVERY_DELAY;
    let w = intent(&f.vault, Action::Withdraw { to: ALICE, amount: 7 }, now);
    let old = f.primary.approve(&w);
    assert!(matches!(f.vault.execute_signed(&w, &old, now), Err(BunkerError::InvalidSignature { .. })));
    let new = fresh.approve(&w);
    f.vault.execute_signed(&w, &new, now).unwrap();
    assert_eq!(f.vault.balance(), 1_000_000 - 7);
}

#[test]
fn primary_can_veto_recovery() {
    let mut f = fx();
    let attacker_set = Keys::new();
    // Stolen recovery keys start a takeover...
    let i = intent(&f.vault, Action::BeginRecovery { new_primary: attacker_set.signer_keys() }, T0);
    let ra = f.recovery.approve(&i);
    f.vault.execute_signed(&i, &ra, T0).unwrap();
    // ...the real primary quorum cancels it within the delay.
    signed(&mut f, Action::CancelRecovery, T0 + 60).unwrap();
    assert_eq!(f.vault.state(), &State::Bunker);
    assert_eq!(f.vault.finalize(T0 + RECOVERY_DELAY), Err(BunkerError::NothingToFinalize));
    assert_eq!(f.vault.primary(), &f.primary.policy());
}

#[test]
fn recovery_rejects_bad_new_policy() {
    let mut f = fx();
    let fresh = Keys::new();
    let mut ks = fresh.signer_keys();
    ks.swap(0, 2);
    let i = intent(&f.vault, Action::BeginRecovery { new_primary: ks }, T0);
    let ra = f.recovery.approve(&i);
    assert_eq!(f.vault.execute_signed(&i, &ra, T0), Err(BunkerError::WrongSchemeForSlot { slot: 0 }));
}

#[test]
fn intent_encoding_binds_every_field() {
    let f = fx();
    let base = intent(&f.vault, Action::Withdraw { to: ALICE, amount: 1 }, T0);
    let variants = [
        Intent { chain_id: [0; 32], ..base.clone() },
        Intent { vault: [0; 32], ..base.clone() },
        Intent { policy_epoch: 1, ..base.clone() },
        Intent { nonce: 1, ..base.clone() },
        Intent { expires_at: base.expires_at + 1, ..base.clone() },
        Intent { action: Action::Withdraw { to: [0; 32], amount: 1 }, ..base.clone() },
        Intent { action: Action::Withdraw { to: ALICE, amount: 2 }, ..base.clone() },
        Intent { action: Action::Engage, ..base.clone() },
    ];
    for v in variants {
        assert_ne!(v.signing_bytes(), base.signing_bytes());
    }
}

#[test]
fn attester_set_rotation_needs_valid_set() {
    let mut f = fx();
    let bad = AttesterSet { threshold: 3, count: 2, keys: [[1; 32], [2; 32], [0; 32], [0; 32], [0; 32]] };
    assert_eq!(signed(&mut f, Action::SetAttesters { set: bad }, T0), Err(BunkerError::BadAttesterSet));
    engage(&mut f);
    let good = AttesterSet::new(3, &[[1; 32], [2; 32], [3; 32], [4; 32]]).unwrap();
    signed(&mut f, Action::SetAttesters { set: good }, T0).unwrap();
    assert_eq!(f.vault.attesters(), &good);
}

#[test]
fn wire_sizes_match_pqc_crates() {
    for (i, s) in SLOT_SCHEMES.iter().enumerate() {
        assert_eq!(bunker_wire::PK_LENS[i], s.pk_len());
        assert_eq!(bunker_wire::SIG_LENS[i], s.sig_len());
        assert_eq!(bunker_wire::SLOT_SCHEME_IDS[i], *s as u8);
    }
    // The context the vault hands to the on-chain FN-DSA verifier is the one every approval is signed under,
    // and the slot it verifies is the FN-DSA one.
    assert_eq!(bunker_wire::PQC_SIGN_CTX, bunker_pqc::BUNKER_CTX);
    assert_eq!(SLOT_SCHEMES[bunker_wire::FN_DSA_SLOT], bunker_pqc::Scheme::FnDsa512);
}
