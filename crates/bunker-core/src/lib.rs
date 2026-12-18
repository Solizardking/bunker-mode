//! # bunker-core (PROTOTYPE, unaudited)
//!
//! Deterministic model of a Bunker Mode cold-storage vault:
//!
//! * a **primary policy**: 3-of-3 approvals, one per slot, each slot pinned to
//!   a different PQC scheme (slot 0 ML-DSA-65, slot 1 FN-DSA-512, slot 2
//!   SLH-DSA-SHA2-128s);
//! * a separately registered **recovery policy** with the same shape, used
//!   only to start a timelocked key replacement;
//! * a classical **operator** key (authenticated by the host chain, e.g. the
//!   Ed25519 transaction signer) for day-to-day use while in `Normal`;
//! * a **bunker state machine**: while engaged, outflows and authority
//!   changes are frozen except through the PQC 3-of-3 path; leaving bunker
//!   mode is timelocked; recovery is timelocked and cancellable.
//!
//! Every PQC approval signs [`Intent::signing_bytes`], which binds the chain,
//! vault, policy epoch, nonce, expiry and the complete action. A successful
//! signed action consumes the nonce; failures change nothing.
//!
//! The crate is `no_std` so the same transition logic can later run inside an
//! on-chain program or a native builtin. `verify_quorum` does verify the three
//! PQC signatures, off-chain. The vault program does not: it checks an M-of-N
//! Ed25519 attester set and receipt hashes. See `docs/BUNKER-MODE.md`.
#![no_std]
extern crate alloc;

use alloc::vec::Vec;
use bunker_pqc::{check_public_key, verify, Scheme, BUNKER_CTX, SLOT_SCHEMES};
use sha2::{Digest, Sha256};

pub use bunker_wire::{self as wire, AttesterSet, Hash, KeyRef, Pubkey};

pub mod onchain;
pub mod registry;

use bunker_wire::WITNESS_TAG;

fn sha256(b: &[u8]) -> Hash {
    Sha256::digest(b).into()
}

// ---------------------------------------------------------------- errors

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BunkerError {
    /// Policy slot `slot` was given a key tagged with the wrong scheme.
    WrongSchemeForSlot { slot: u8 },
    /// Key bytes in `slot` don't decode as that slot's scheme.
    BadPublicKey { slot: u8 },
    /// Intent is for another chain or vault.
    WrongDomain,
    /// `now` is past the intent's expiry.
    Expired,
    /// Expiry is further out than the vault allows.
    ExpiryTooFar,
    /// Intent was signed under an older (or future) policy epoch.
    StaleEpoch,
    /// Nonce is not the vault's next nonce (replay or out of order).
    BadNonce,
    UnknownSlot { slot: u8 },
    DuplicateSigner { slot: u8 },
    MissingSigner { slot: u8 },
    /// Approval declares a scheme different from the one registered in its slot.
    WrongScheme { slot: u8 },
    InvalidSignature { slot: u8 },
    /// Action is frozen in the current state (bunker restrictions).
    Frozen,
    /// Action makes no sense in the current state.
    InvalidState,
    /// Caller is not the operator.
    NotOperator,
    InsufficientFunds,
    /// Timelock has not elapsed; `remaining` seconds left.
    TimelockActive { remaining: i64 },
    NothingToFinalize,
    Overflow,
    /// Attester set violates 1 <= M <= N <= 5 or has duplicate/zero members.
    BadAttesterSet,
}

// ---------------------------------------------------------------- keys & policy

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerKey {
    pub scheme: Scheme,
    pub pk: Vec<u8>,
}

impl SignerKey {
    /// What the chain and the signed intent see: scheme id + SHA-256 of
    /// `PK_TAG || scheme || pk`.
    pub fn key_ref(&self) -> KeyRef {
        let s = self.scheme as u8;
        KeyRef { scheme: s, key_hash: sha256(&wire::key_hash_preimage(s, &self.pk)) }
    }
}

fn check_slot(slot: usize, k: &SignerKey) -> Result<(), BunkerError> {
    if k.scheme != SLOT_SCHEMES[slot] {
        return Err(BunkerError::WrongSchemeForSlot { slot: slot as u8 });
    }
    check_public_key(k.scheme, &k.pk).map_err(|_| BunkerError::BadPublicKey { slot: slot as u8 })
}

/// 3 slots, each pinned to a distinct PQC scheme (see [`SLOT_SCHEMES`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    slots: [SignerKey; 3],
}

impl Policy {
    pub fn new(slots: [SignerKey; 3]) -> Result<Self, BunkerError> {
        for (i, k) in slots.iter().enumerate() {
            check_slot(i, k)?;
        }
        Ok(Self { slots })
    }

    pub fn slot(&self, i: usize) -> &SignerKey {
        &self.slots[i]
    }

    pub fn key_refs(&self) -> [KeyRef; 3] {
        [0, 1, 2].map(|i| self.slots[i].key_ref())
    }

    /// SHA-256 commitment to the policy's schemes and key hashes at `epoch`
    /// (`wire::policy_preimage`). The vault program recomputes the same
    /// value from the key hashes it stores.
    pub fn commitment(&self, epoch: u64) -> Hash {
        sha256(&wire::policy_preimage(epoch, &self.key_refs()))
    }
}

// ---------------------------------------------------------------- intents

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Move `amount` out of the vault.
    Withdraw { to: Pubkey, amount: u64 },
    /// Replace one primary slot's key (authority change). Bumps the epoch.
    RotateSlot { slot: u8, new_key: SignerKey },
    /// Replace the classical operator key (authority change).
    SetOperator { new_operator: Pubkey },
    /// Enter bunker mode.
    Engage,
    /// Start the disengage timelock.
    BeginDisengage,
    /// Abort a pending disengage (back to Bunker).
    CancelDisengage,
    /// Recovery quorum only: start replacing the whole primary policy.
    BeginRecovery { new_primary: [SignerKey; 3] },
    /// Primary quorum: veto a pending recovery.
    CancelRecovery,
    /// Replace the M-of-N Ed25519 attester set that co-signs approvals on-chain.
    SetAttesters { set: AttesterSet },
}

impl Action {
    /// The on-chain form: keys appear as [`KeyRef`]s.
    pub fn to_wire(&self) -> wire::Action {
        match self {
            Action::Withdraw { to, amount } => wire::Action::Withdraw { to: *to, amount: *amount },
            Action::RotateSlot { slot, new_key } => wire::Action::RotateSlot { slot: *slot, key: new_key.key_ref() },
            Action::SetOperator { new_operator } => wire::Action::SetOperator { new_operator: *new_operator },
            Action::Engage => wire::Action::Engage,
            Action::BeginDisengage => wire::Action::BeginDisengage,
            Action::CancelDisengage => wire::Action::CancelDisengage,
            Action::BeginRecovery { new_primary } => {
                wire::Action::BeginRecovery { new_primary: [0, 1, 2].map(|i| new_primary[i].key_ref()) }
            }
            Action::CancelRecovery => wire::Action::CancelRecovery,
            Action::SetAttesters { set } => wire::Action::SetAttesters { set: *set },
        }
    }

    fn needs_recovery_quorum(&self) -> bool {
        matches!(self, Action::BeginRecovery { .. })
    }
}

/// What every PQC approval signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    /// Genesis hash (or other chain identity) of the target chain.
    pub chain_id: Hash,
    pub vault: Pubkey,
    pub policy_epoch: u64,
    pub nonce: u64,
    /// Unix seconds; the intent is invalid after this.
    pub expires_at: i64,
    pub action: Action,
}

impl Intent {
    /// Canonical, versioned byte encoding (`wire::intent_preimage`).
    /// Fixed-width little-endian fields; keys appear as scheme + key hash.
    /// Every field affects the bytes. The vault program rebuilds exactly
    /// these bytes from its own state plus the submitted action.
    pub fn signing_bytes(&self) -> Vec<u8> {
        wire::intent_preimage(&self.chain_id, &self.vault, self.policy_epoch, self.nonce, self.expires_at, &self.action.to_wire())
    }

    pub fn digest(&self) -> Hash {
        Sha256::digest(self.signing_bytes()).into()
    }
}

/// One signer's approval of an intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub slot: u8,
    /// Declared scheme id; must equal the slot's registered scheme.
    pub scheme: u8,
    pub sig: Vec<u8>,
}

/// SHA-256 over the approvals in the order given (for staged-witness and
/// off-chain-verifier records).
pub fn witness_commitment(approvals: &[Approval]) -> Hash {
    let mut h = Sha256::new();
    h.update(WITNESS_TAG);
    for a in approvals {
        h.update([a.slot, a.scheme]);
        h.update((a.sig.len() as u32).to_le_bytes());
        h.update(&a.sig);
    }
    h.finalize().into()
}

/// Verify a full 3-of-3 quorum against `policy`. All three slots must be
/// present exactly once, declare the right scheme and verify.
pub fn verify_quorum(policy: &Policy, msg: &[u8], approvals: &[Approval]) -> Result<(), BunkerError> {
    let mut seen = [false; 3];
    for a in approvals {
        let slot = a.slot as usize;
        if slot >= 3 {
            return Err(BunkerError::UnknownSlot { slot: a.slot });
        }
        if seen[slot] {
            return Err(BunkerError::DuplicateSigner { slot: a.slot });
        }
        seen[slot] = true;
        let key = policy.slot(slot);
        if Scheme::from_u8(a.scheme) != Some(key.scheme) {
            return Err(BunkerError::WrongScheme { slot: a.slot });
        }
    }
    if let Some(missing) = seen.iter().position(|s| !s) {
        return Err(BunkerError::MissingSigner { slot: missing as u8 });
    }
    // Structure is valid; now the expensive part.
    for a in approvals {
        let key = policy.slot(a.slot as usize);
        verify(key.scheme, &key.pk, msg, BUNKER_CTX, &a.sig)
            .map_err(|_| BunkerError::InvalidSignature { slot: a.slot })?;
    }
    Ok(())
}

// ---------------------------------------------------------------- vault

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Normal,
    Bunker,
    DisengagePending { unlock_at: i64 },
    RecoveryPending { unlock_at: i64, new_primary: Policy },
}

impl State {
    fn frozen(&self) -> bool {
        !matches!(self, State::Normal)
    }
}

#[derive(Clone, Debug)]
pub struct VaultConfig {
    pub chain_id: Hash,
    /// On-chain: the vault PDA address.
    pub vault_id: Pubkey,
    pub operator: Pubkey,
    /// M-of-N Ed25519 attesters that co-sign verified approvals on-chain.
    pub attesters: AttesterSet,
    pub primary: Policy,
    pub recovery: Policy,
    /// Seconds between BeginDisengage and the earliest finalize.
    pub disengage_delay: i64,
    /// Seconds between BeginRecovery and the earliest finalize.
    pub recovery_delay: i64,
    /// Longest allowed gap between `now` and an intent's `expires_at`.
    pub max_intent_ttl: i64,
    pub initial_balance: u64,
}

/// Operator (classical key) actions. Authentication of `caller` is the host
/// chain's job (transaction signature); this model only checks identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorAction {
    Withdraw { to: Pubkey, amount: u64 },
    SetOperator { new_operator: Pubkey },
    /// Panic button: anyone holding the hot key can freeze the vault.
    Engage,
    /// Tightening only: stop a pending disengage.
    CancelDisengage,
}

/// Off-chain-verifier record: what an on-chain program would store as proof
/// that a specific witness for a specific intent was accepted under a
/// specific policy. Anyone holding the witness can re-verify it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutionRecord {
    pub policy_commitment: Hash,
    pub intent_digest: Hash,
    pub witness_commitment: Hash,
    pub nonce: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    Transferred { to: Pubkey, amount: u64 },
    OperatorChanged { new_operator: Pubkey },
    AttestersChanged { set: AttesterSet },
    PolicyRotated { epoch: u64 },
    StateChanged,
}

#[derive(Clone, Debug)]
pub struct Vault {
    cfg: VaultConfig,
    balance: u64,
    state: State,
    policy_epoch: u64,
    next_nonce: u64,
    /// Transfers that left the vault (for tests / event log).
    pub outflows: Vec<(Pubkey, u64)>,
}

impl Vault {
    pub fn new(cfg: VaultConfig) -> Self {
        let balance = cfg.initial_balance;
        Self { cfg, balance, state: State::Normal, policy_epoch: 0, next_nonce: 0, outflows: Vec::new() }
    }

    pub fn state(&self) -> &State {
        &self.state
    }
    pub fn balance(&self) -> u64 {
        self.balance
    }
    pub fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }
    pub fn next_nonce(&self) -> u64 {
        self.next_nonce
    }
    pub fn operator(&self) -> &Pubkey {
        &self.cfg.operator
    }
    pub fn config(&self) -> &VaultConfig {
        &self.cfg
    }
    pub fn attesters(&self) -> &AttesterSet {
        &self.cfg.attesters
    }
    pub fn primary(&self) -> &Policy {
        &self.cfg.primary
    }
    pub fn recovery(&self) -> &Policy {
        &self.cfg.recovery
    }
    pub fn chain_id(&self) -> Hash {
        self.cfg.chain_id
    }
    pub fn vault_id(&self) -> Pubkey {
        self.cfg.vault_id
    }
    pub fn primary_commitment(&self) -> Hash {
        self.cfg.primary.commitment(self.policy_epoch)
    }

    fn pay(&mut self, to: Pubkey, amount: u64) -> Result<Effect, BunkerError> {
        self.balance = self.balance.checked_sub(amount).ok_or(BunkerError::InsufficientFunds)?;
        self.outflows.push((to, amount));
        Ok(Effect::Transferred { to, amount })
    }

    fn bump_epoch(&mut self) -> Result<u64, BunkerError> {
        self.policy_epoch = self.policy_epoch.checked_add(1).ok_or(BunkerError::Overflow)?;
        // A policy change while a disengage is pending cancels it: the
        // disengage was approved under the old policy.
        if matches!(self.state, State::DisengagePending { .. }) {
            self.state = State::Bunker;
        }
        Ok(self.policy_epoch)
    }

    /// Classical operator path. Frozen outside `Normal`, except the two
    /// tightening actions.
    pub fn operator_action(&mut self, caller: &Pubkey, action: OperatorAction, _now: i64) -> Result<Effect, BunkerError> {
        if caller != &self.cfg.operator {
            return Err(BunkerError::NotOperator);
        }
        match action {
            OperatorAction::Withdraw { to, amount } => {
                if self.state.frozen() {
                    return Err(BunkerError::Frozen);
                }
                self.pay(to, amount)
            }
            OperatorAction::SetOperator { new_operator } => {
                if self.state.frozen() {
                    return Err(BunkerError::Frozen);
                }
                self.cfg.operator = new_operator;
                Ok(Effect::OperatorChanged { new_operator })
            }
            OperatorAction::Engage => match self.state {
                State::Normal => {
                    self.state = State::Bunker;
                    Ok(Effect::StateChanged)
                }
                _ => Err(BunkerError::InvalidState),
            },
            OperatorAction::CancelDisengage => match self.state {
                State::DisengagePending { .. } => {
                    self.state = State::Bunker;
                    Ok(Effect::StateChanged)
                }
                _ => Err(BunkerError::InvalidState),
            },
        }
    }

    /// PQC 3-of-3 path. Checks domain, expiry, epoch, nonce, state
    /// preconditions, then verifies all approvals, then applies the action
    /// and consumes the nonce. Nothing changes on any error.
    pub fn execute_signed(
        &mut self,
        intent: &Intent,
        approvals: &[Approval],
        now: i64,
    ) -> Result<(Effect, ExecutionRecord), BunkerError> {
        if intent.chain_id != self.cfg.chain_id || intent.vault != self.cfg.vault_id {
            return Err(BunkerError::WrongDomain);
        }
        if now > intent.expires_at {
            return Err(BunkerError::Expired);
        }
        if intent.expires_at.saturating_sub(now) > self.cfg.max_intent_ttl {
            return Err(BunkerError::ExpiryTooFar);
        }
        if intent.policy_epoch != self.policy_epoch {
            return Err(BunkerError::StaleEpoch);
        }
        if intent.nonce != self.next_nonce {
            return Err(BunkerError::BadNonce);
        }
        self.check_precondition(&intent.action)?;

        let policy = if intent.action.needs_recovery_quorum() { &self.cfg.recovery } else { &self.cfg.primary };
        let policy_commitment = policy.commitment(self.policy_epoch);
        let msg = intent.signing_bytes();
        verify_quorum(policy, &msg, approvals)?;

        let record = ExecutionRecord {
            policy_commitment,
            intent_digest: Sha256::digest(&msg).into(),
            witness_commitment: witness_commitment(approvals),
            nonce: intent.nonce,
        };
        let effect = self.apply(&intent.action, now)?;
        self.next_nonce = self.next_nonce.checked_add(1).ok_or(BunkerError::Overflow)?;
        Ok((effect, record))
    }

    /// Reject before signature verification if the action can't apply.
    /// `apply` must not fail after this passes (except arithmetic overflow).
    fn check_precondition(&self, action: &Action) -> Result<(), BunkerError> {
        use State::*;
        match (action, &self.state) {
            (Action::Withdraw { amount, .. }, _) if *amount > self.balance => Err(BunkerError::InsufficientFunds),
            (Action::Withdraw { .. }, _) | (Action::SetOperator { .. }, _) => Ok(()),
            (Action::SetAttesters { set }, _) => {
                if set.is_valid() {
                    Ok(())
                } else {
                    Err(BunkerError::BadAttesterSet)
                }
            }
            (Action::RotateSlot { slot, new_key }, _) => {
                if *slot >= 3 {
                    return Err(BunkerError::UnknownSlot { slot: *slot });
                }
                check_slot(*slot as usize, new_key)
            }
            (Action::Engage, Normal | DisengagePending { .. }) => Ok(()),
            (Action::BeginDisengage, Bunker) => Ok(()),
            (Action::CancelDisengage, DisengagePending { .. }) => Ok(()),
            (Action::BeginRecovery { new_primary }, Normal | Bunker | DisengagePending { .. }) => {
                for (i, k) in new_primary.iter().enumerate() {
                    check_slot(i, k)?;
                }
                Ok(())
            }
            (Action::CancelRecovery, RecoveryPending { .. }) => Ok(()),
            _ => Err(BunkerError::InvalidState),
        }
    }

    fn apply(&mut self, action: &Action, now: i64) -> Result<Effect, BunkerError> {
        match action {
            Action::Withdraw { to, amount } => self.pay(*to, *amount),
            Action::SetOperator { new_operator } => {
                self.cfg.operator = *new_operator;
                Ok(Effect::OperatorChanged { new_operator: *new_operator })
            }
            Action::SetAttesters { set } => {
                self.cfg.attesters = *set;
                Ok(Effect::AttestersChanged { set: *set })
            }
            Action::RotateSlot { slot, new_key } => {
                self.cfg.primary.slots[*slot as usize] = new_key.clone();
                Ok(Effect::PolicyRotated { epoch: self.bump_epoch()? })
            }
            Action::Engage | Action::CancelDisengage | Action::CancelRecovery => {
                self.state = State::Bunker;
                Ok(Effect::StateChanged)
            }
            Action::BeginDisengage => {
                let unlock_at = now.checked_add(self.cfg.disengage_delay).ok_or(BunkerError::Overflow)?;
                self.state = State::DisengagePending { unlock_at };
                Ok(Effect::StateChanged)
            }
            Action::BeginRecovery { new_primary } => {
                let unlock_at = now.checked_add(self.cfg.recovery_delay).ok_or(BunkerError::Overflow)?;
                let new_primary = Policy::new(new_primary.clone())?;
                self.state = State::RecoveryPending { unlock_at, new_primary };
                Ok(Effect::StateChanged)
            }
        }
    }

    /// Permissionless crank. Completes a timelocked transition once its
    /// delay has elapsed.
    ///
    /// * DisengagePending -> Normal.
    /// * RecoveryPending -> Bunker with the new primary policy and a bumped
    ///   epoch. The vault stays bunkered: the new keyholders must disengage
    ///   (itself timelocked) to return to Normal.
    pub fn finalize(&mut self, now: i64) -> Result<Effect, BunkerError> {
        match &self.state {
            State::DisengagePending { unlock_at } => {
                if now < *unlock_at {
                    return Err(BunkerError::TimelockActive { remaining: unlock_at - now });
                }
                self.state = State::Normal;
                Ok(Effect::StateChanged)
            }
            State::RecoveryPending { unlock_at, new_primary } => {
                if now < *unlock_at {
                    return Err(BunkerError::TimelockActive { remaining: unlock_at - now });
                }
                let p = new_primary.clone();
                self.cfg.primary = p;
                self.state = State::Bunker;
                let epoch = self.bump_epoch()?;
                Ok(Effect::PolicyRotated { epoch })
            }
            _ => Err(BunkerError::NothingToFinalize),
        }
    }
}
