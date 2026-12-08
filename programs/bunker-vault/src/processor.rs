//! Instruction processing. Byte formats live in `bunker-wire`.

use bunker_wire::{
    fndsa_verify_ix_data, intent_preimage, key_hash_preimage, pk_range, policy_preimage, sig_range, slots_well_formed,
    witness_entry_header, Action, Approved, InitParams, KeyRef, ReceiptHeader, VaultAccount, VaultInstruction, FN_DSA_SLOT,
    MAX_ATTESTERS, NO_VERIFIER, PAYLOAD_LEN, PQC_SIGN_CTX, RECEIPT_CONSUMED, RECEIPT_OPEN, RECEIPT_SEED, SIG_LENS,
    SLOT_SCHEME_IDS, STATE_BUNKER, STATE_DISENGAGE_PENDING, STATE_NORMAL, STATE_RECOVERY_PENDING, VAULT_SEED, WITNESS_TAG,
};
use solana_account_info::MAX_PERMITTED_DATA_INCREASE;
use solana_account_info::AccountInfo;
use solana_address::Address;
use solana_clock::Clock;
use solana_cpi::{invoke, invoke_signed};
use solana_instruction::Instruction;
use solana_msg::msg;
use solana_program_error::{ProgramError, ProgramResult};
use solana_get_sysvar::GetSysvar as _;
use solana_rent::Rent;
use solana_sha256_hasher::{hash, hashv};
use solana_system_interface::instruction as system_instruction;

/// Program errors, returned as `ProgramError::Custom(code)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum VaultError {
    BadInstruction = 0,
    AlreadyInitialized = 1,
    BadVaultAddress = 2,
    BadSlotSchemes = 3,
    BadConfig = 4,
    NotOperator = 5,
    NotAttester = 6,
    Frozen = 7,
    InvalidState = 8,
    InsufficientFunds = 9,
    TimelockActive = 10,
    NothingToFinalize = 11,
    StaleKeyVersion = 12,
    BadNonce = 13,
    Expired = 14,
    ExpiryTooFar = 15,
    IntentDigestMismatch = 16,
    PolicyMismatch = 17,
    DestinationMismatch = 18,
    UnknownSlot = 19,
    Overflow = 20,
    BadAccount = 21,
    BadAttesterSet = 22,
    NotEnoughAttesters = 23,
    DuplicateAttester = 24,
    UnknownAttester = 25,
    BadReceipt = 26,
    ReceiptIncomplete = 27,
    ReceiptMismatch = 28,
    WitnessMismatch = 29,
    KeyHashMismatch = 30,
    ChunkOutOfOrder = 31,
    NotOpener = 32,
    /// The vault has an on-chain verifier and the account passed in its place
    /// is not that program (or is not executable).
    BadVerifier = 33,
}

impl From<VaultError> for ProgramError {
    fn from(e: VaultError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

fn h(b: &[u8]) -> [u8; 32] {
    hash(b).to_bytes()
}

fn next<'a, 'b>(it: &mut core::slice::Iter<'a, AccountInfo<'b>>) -> Result<&'a AccountInfo<'b>, ProgramError> {
    it.next().ok_or(ProgramError::NotEnoughAccountKeys)
}

pub fn process(program_id: &Address, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let ix = VaultInstruction::unpack(data).map_err(|_| VaultError::BadInstruction)?;
    let it = &mut accounts.iter();
    match ix {
        VaultInstruction::Initialize(p) => initialize(program_id, it, &p),
        VaultInstruction::OperatorEngage => operator(program_id, it, |st, _, _| {
            if st.state != STATE_NORMAL {
                return Err(VaultError::InvalidState.into());
            }
            enter_bunker(st)
        }),
        VaultInstruction::OperatorWithdraw { amount } => operator(program_id, it, |st, vault, it| {
            if st.state != STATE_NORMAL {
                return Err(VaultError::Frozen.into());
            }
            let dest = next(it)?;
            pay(vault, dest, amount)
        }),
        VaultInstruction::OperatorSetOperator { new_operator } => operator(program_id, it, |st, _, _| {
            if st.state != STATE_NORMAL {
                return Err(VaultError::Frozen.into());
            }
            st.operator = new_operator;
            Ok(())
        }),
        VaultInstruction::OperatorCancelDisengage => operator(program_id, it, |st, _, _| {
            if st.state != STATE_DISENGAGE_PENDING {
                return Err(VaultError::InvalidState.into());
            }
            st.state = STATE_BUNKER;
            st.disengage_unlock_at = 0;
            Ok(())
        }),
        VaultInstruction::SubmitApproved(a) => submit_approved(program_id, it, &a),
        VaultInstruction::OpenReceipt { nonce, intent_digest, witness_commitment } => {
            open_receipt(program_id, it, nonce, intent_digest, witness_commitment)
        }
        VaultInstruction::WriteReceiptChunk { offset, data } => write_chunk(program_id, it, offset, &data),
        VaultInstruction::Finalize => {
            let vault = next(it)?;
            let mut st = load(program_id, vault)?;
            finalize(&mut st)?;
            store(vault, &st)
        }
    }
}

fn initialize(program_id: &Address, it: &mut core::slice::Iter<AccountInfo>, p: &InitParams) -> ProgramResult {
    let payer = next(it)?;
    let vault = next(it)?;
    let system = next(it)?;
    if !payer.is_signer || !payer.is_writable || !vault.is_writable {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let (pda, bump) = Address::find_program_address(&[VAULT_SEED, &p.vault_seed], program_id);
    if vault.key != &pda {
        return Err(VaultError::BadVaultAddress.into());
    }
    if vault.lamports() != 0 || !vault.data_is_empty() {
        return Err(VaultError::AlreadyInitialized.into());
    }
    if !slots_well_formed(&p.primary) || !slots_well_formed(&p.recovery) {
        return Err(VaultError::BadSlotSchemes.into());
    }
    if !p.attesters.is_valid() {
        return Err(VaultError::BadAttesterSet.into());
    }
    if p.disengage_delay <= 0 || p.recovery_delay <= 0 || p.max_intent_ttl <= 0 {
        return Err(VaultError::BadConfig.into());
    }
    // A verifier that is this program can only ever fail (its instruction data
    // is not a vault instruction), which would lock the vault.
    if p.verifier == program_id.to_bytes() {
        return Err(VaultError::BadConfig.into());
    }
    let rent = Rent::get()?;
    let lamports = rent.minimum_balance(VaultAccount::LEN);
    invoke_signed(
        &system_instruction::create_account(payer.key, vault.key, lamports, VaultAccount::LEN as u64, program_id),
        &[payer.clone(), vault.clone(), system.clone()],
        &[&[VAULT_SEED, &p.vault_seed, &[bump]]],
    )?;
    let st = VaultAccount {
        bump,
        state: STATE_NORMAL,
        vault_seed: p.vault_seed,
        chain_id: p.chain_id,
        attesters: p.attesters,
        operator: p.operator,
        verifier: p.verifier,
        key_version: 0,
        next_nonce: 0,
        primary: p.primary,
        recovery: p.recovery,
        policy_hash: h(&policy_preimage(0, &p.primary)),
        recovery_policy_hash: h(&policy_preimage(0, &p.recovery)),
        disengage_delay: p.disengage_delay,
        recovery_delay: p.recovery_delay,
        max_intent_ttl: p.max_intent_ttl,
        ..Default::default()
    };
    msg!("bunker-vault: initialized");
    store(vault, &st)
}

fn load(program_id: &Address, vault: &AccountInfo) -> Result<VaultAccount, ProgramError> {
    if !vault.is_writable {
        return Err(VaultError::BadAccount.into());
    }
    load_ro(program_id, vault)
}

fn load_ro(program_id: &Address, vault: &AccountInfo) -> Result<VaultAccount, ProgramError> {
    if vault.owner != program_id {
        return Err(VaultError::BadAccount.into());
    }
    let st = VaultAccount::unpack(&vault.try_borrow_data()?).map_err(|_| VaultError::BadAccount)?;
    let pda = Address::create_program_address(&[VAULT_SEED, &st.vault_seed, &[st.bump]], program_id)
        .map_err(|_| VaultError::BadVaultAddress)?;
    if vault.key != &pda {
        return Err(VaultError::BadVaultAddress.into());
    }
    Ok(st)
}

fn store(vault: &AccountInfo, st: &VaultAccount) -> ProgramResult {
    vault.try_borrow_mut_data()?.copy_from_slice(&st.pack());
    Ok(())
}

fn now() -> Result<i64, ProgramError> {
    Ok(Clock::get()?.unix_timestamp)
}

fn operator(
    program_id: &Address,
    it: &mut core::slice::Iter<AccountInfo>,
    f: impl FnOnce(&mut VaultAccount, &AccountInfo, &mut core::slice::Iter<AccountInfo>) -> ProgramResult,
) -> ProgramResult {
    let op = next(it)?;
    let vault = next(it)?;
    let mut st = load(program_id, vault)?;
    if !op.is_signer || op.key.to_bytes() != st.operator {
        return Err(VaultError::NotOperator.into());
    }
    f(&mut st, vault, it)?;
    store(vault, &st)
}

fn enter_bunker(st: &mut VaultAccount) -> ProgramResult {
    st.state = STATE_BUNKER;
    st.engaged_at = now()?;
    st.disengage_unlock_at = 0;
    Ok(())
}

/// Move lamports out of the program-owned vault, never below rent exemption.
fn pay(vault: &AccountInfo, dest: &AccountInfo, amount: u64) -> ProgramResult {
    if !dest.is_writable {
        return Err(VaultError::DestinationMismatch.into());
    }
    let floor = Rent::get()?.minimum_balance(VaultAccount::LEN);
    let have = vault.lamports();
    let left = have.checked_sub(amount).ok_or(VaultError::InsufficientFunds)?;
    if left < floor {
        return Err(VaultError::InsufficientFunds.into());
    }
    **vault.try_borrow_mut_lamports()? = left;
    let mut d = dest.try_borrow_mut_lamports()?;
    **d = d.checked_add(amount).ok_or(VaultError::Overflow)?;
    Ok(())
}

fn bump_key_version(st: &mut VaultAccount) -> ProgramResult {
    st.key_version = st.key_version.checked_add(1).ok_or(VaultError::Overflow)?;
    st.policy_hash = h(&policy_preimage(st.key_version, &st.primary));
    st.recovery_policy_hash = h(&policy_preimage(st.key_version, &st.recovery));
    // A policy change cancels a pending disengage approved under the old one.
    if st.state == STATE_DISENGAGE_PENDING {
        st.state = STATE_BUNKER;
        st.disengage_unlock_at = 0;
    }
    Ok(())
}

/// Count the attester accounts: each must be a transaction signer, a member
/// of the set, and distinct. Returns the signers (for the receipt).
fn check_attesters(st: &VaultAccount, accts: &[AccountInfo]) -> Result<([[u8; 32]; MAX_ATTESTERS], u8), ProgramError> {
    let mut seen = [[0u8; 32]; MAX_ATTESTERS];
    let mut n = 0usize;
    for a in accts {
        let k = a.key.to_bytes();
        if !a.is_signer {
            return Err(VaultError::NotEnoughAttesters.into());
        }
        if !st.attesters.contains(&k) {
            return Err(VaultError::UnknownAttester.into());
        }
        if seen[..n].contains(&k) {
            return Err(VaultError::DuplicateAttester.into());
        }
        seen[n] = k;
        n += 1;
    }
    if n < st.attesters.threshold as usize {
        return Err(VaultError::NotEnoughAttesters.into());
    }
    Ok((seen, n as u8))
}

fn receipt_address(program_id: &Address, vault: &Address, nonce: u64, witness: &[u8; 32], bump: u8) -> Result<Address, ProgramError> {
    Address::create_program_address(&[RECEIPT_SEED, vault.as_ref(), &nonce.to_le_bytes(), witness, &[bump]], program_id)
        .map_err(|_| VaultError::BadReceipt.into())
}

fn submit_approved(program_id: &Address, accounts: &mut core::slice::Iter<AccountInfo>, a: &Approved) -> ProgramResult {
    let vault = next(accounts)?;
    let receipt = next(accounts)?;
    let mut st = load(program_id, vault)?;
    let dest = if matches!(a.action, Action::Withdraw { .. }) { Some(next(accounts)?) } else { None };
    // A vault with an on-chain FN-DSA verifier takes that program's account
    // next; everything after it is an attester.
    let verifier = if st.verifier != NO_VERIFIER {
        let v = next(accounts)?;
        if v.key.to_bytes() != st.verifier || !v.executable {
            return Err(VaultError::BadVerifier.into());
        }
        Some(v)
    } else {
        None
    };
    let rest = accounts.as_slice();
    let (signers, signer_count) = check_attesters(&st, rest)?;

    let t = now()?;
    if a.key_version != st.key_version {
        return Err(VaultError::StaleKeyVersion.into());
    }
    if a.nonce != st.next_nonce {
        return Err(VaultError::BadNonce.into());
    }
    if t > a.expires_at {
        return Err(VaultError::Expired.into());
    }
    if a.expires_at.saturating_sub(t) > st.max_intent_ttl {
        return Err(VaultError::ExpiryTooFar.into());
    }
    // Rebuild what the three PQC signers signed, from OUR chain id and OUR
    // address, and require the attested digest to match it.
    let pre = intent_preimage(&st.chain_id, &vault.key.to_bytes(), a.key_version, a.nonce, a.expires_at, &a.action);
    let digest = h(&pre);
    if digest != a.intent_digest {
        return Err(VaultError::IntentDigestMismatch.into());
    }
    let recovery = a.action.needs_recovery_quorum();
    let (expected_policy, keys) = if recovery { (st.recovery_policy_hash, st.recovery) } else { (st.policy_hash, st.primary) };
    if a.policy_commitment != expected_policy {
        return Err(VaultError::PolicyMismatch.into());
    }

    // The published receipt must hold exactly the attested witness, signed by
    // the registered keys, and (if the vault has a verifier) its FN-DSA
    // signature must verify over the preimage rebuilt above.
    let pqc = verifier.map(|v| (v, &pre[..]));
    check_and_consume_receipt(program_id, vault, receipt, a, &digest, &keys, expected_policy, &signers, signer_count, pqc)?;

    match a.action {
        Action::Withdraw { to, amount } => {
            let dest = dest.ok_or(ProgramError::NotEnoughAccountKeys)?;
            if dest.key.to_bytes() != to {
                return Err(VaultError::DestinationMismatch.into());
            }
            pay(vault, dest, amount)?;
        }
        Action::SetOperator { new_operator } => st.operator = new_operator,
        Action::SetAttesters { set } => {
            if !set.is_valid() {
                return Err(VaultError::BadAttesterSet.into());
            }
            st.attesters = set;
        }
        Action::RotateSlot { slot, key } => {
            let i = slot as usize;
            if i >= 3 {
                return Err(VaultError::UnknownSlot.into());
            }
            let mut next_primary = st.primary;
            next_primary[i] = key;
            if !slots_well_formed(&next_primary) {
                return Err(VaultError::BadSlotSchemes.into());
            }
            st.primary = next_primary;
            bump_key_version(&mut st)?;
        }
        Action::Engage => match st.state {
            STATE_NORMAL | STATE_DISENGAGE_PENDING => enter_bunker(&mut st)?,
            _ => return Err(VaultError::InvalidState.into()),
        },
        Action::BeginDisengage => {
            if st.state != STATE_BUNKER {
                return Err(VaultError::InvalidState.into());
            }
            st.state = STATE_DISENGAGE_PENDING;
            st.disengage_unlock_at = t.checked_add(st.disengage_delay).ok_or(VaultError::Overflow)?;
        }
        Action::CancelDisengage => {
            if st.state != STATE_DISENGAGE_PENDING {
                return Err(VaultError::InvalidState.into());
            }
            st.state = STATE_BUNKER;
            st.disengage_unlock_at = 0;
        }
        Action::BeginRecovery { new_primary } => {
            if st.state == STATE_RECOVERY_PENDING {
                return Err(VaultError::InvalidState.into());
            }
            if !slots_well_formed(&new_primary) {
                return Err(VaultError::BadSlotSchemes.into());
            }
            st.state = STATE_RECOVERY_PENDING;
            st.disengage_unlock_at = 0;
            st.pending_primary = new_primary;
            st.recovery_unlock_at = t.checked_add(st.recovery_delay).ok_or(VaultError::Overflow)?;
        }
        Action::CancelRecovery => {
            if st.state != STATE_RECOVERY_PENDING {
                return Err(VaultError::InvalidState.into());
            }
            st.state = STATE_BUNKER;
            st.pending_primary = Default::default();
            st.recovery_unlock_at = 0;
        }
    }
    st.last_intent_hash = digest;
    st.last_witness_hash = a.witness_commitment;
    st.next_nonce = st.next_nonce.checked_add(1).ok_or(VaultError::Overflow)?;
    msg!("bunker-vault: approval {} applied ({} attesters)", a.nonce, signer_count);
    store(vault, &st)
}

#[allow(clippy::too_many_arguments)]
fn check_and_consume_receipt(
    program_id: &Address,
    vault: &AccountInfo,
    receipt: &AccountInfo,
    a: &Approved,
    digest: &[u8; 32],
    keys: &[KeyRef; 3],
    policy_hash: [u8; 32],
    signers: &[[u8; 32]; MAX_ATTESTERS],
    signer_count: u8,
    pqc: Option<(&AccountInfo, &[u8])>,
) -> ProgramResult {
    if receipt.owner != program_id || !receipt.is_writable {
        return Err(VaultError::BadReceipt.into());
    }
    let mut data = receipt.try_borrow_mut_data()?;
    let mut rh = ReceiptHeader::unpack(&data).map_err(|_| VaultError::BadReceipt)?;
    if receipt.key != &receipt_address(program_id, vault.key, rh.nonce, &rh.witness_commitment, rh.bump)? {
        return Err(VaultError::BadReceipt.into());
    }
    if rh.status != RECEIPT_OPEN {
        return Err(VaultError::BadReceipt.into());
    }
    if rh.written as usize != PAYLOAD_LEN || data.len() < ReceiptHeader::ACCOUNT_LEN {
        return Err(VaultError::ReceiptIncomplete.into());
    }
    if rh.vault != vault.key.to_bytes() || rh.nonce != a.nonce || rh.witness_commitment != a.witness_commitment || &rh.intent_digest != digest {
        return Err(VaultError::ReceiptMismatch.into());
    }
    let payload = &data[ReceiptHeader::LEN..ReceiptHeader::ACCOUNT_LEN];
    // Registered key hashes must match the published public keys.
    for (i, k) in keys.iter().enumerate() {
        let pk = &payload[pk_range(i)];
        let pre = key_hash_preimage(k.scheme, pk);
        if h(&pre) != k.key_hash {
            return Err(VaultError::KeyHashMismatch.into());
        }
    }
    // Recompute the witness commitment over the published signatures.
    let hdrs: [[u8; 6]; 3] = [0, 1, 2].map(|i| witness_entry_header(i as u8, SLOT_SCHEME_IDS[i], SIG_LENS[i] as u32));
    let w = hashv(&[
        WITNESS_TAG,
        &hdrs[0],
        &payload[sig_range(0)],
        &hdrs[1],
        &payload[sig_range(1)],
        &hdrs[2],
        &payload[sig_range(2)],
    ])
    .to_bytes();
    if w != a.witness_commitment {
        return Err(VaultError::WitnessMismatch.into());
    }
    // The FN-DSA slot is the one signature checked on-chain. Its public key
    // was bound to the registered key hash above and its signature to the
    // witness commitment, so this verifies exactly the bytes the attesters
    // vouched for, over the intent this program rebuilt itself. An invalid
    // signature fails the verifier and with it the whole transaction, whatever
    // the attesters signed.
    if let Some((verifier, msg)) = pqc {
        if keys[FN_DSA_SLOT].scheme != SLOT_SCHEME_IDS[FN_DSA_SLOT] {
            return Err(VaultError::BadSlotSchemes.into());
        }
        verify_fn_dsa_on_chain(verifier, &payload[pk_range(FN_DSA_SLOT)], &payload[sig_range(FN_DSA_SLOT)], msg)?;
    }
    // Seal it with everything a watcher needs to re-verify offline.
    let mut action = alloc_action(&a.action);
    rh.status = RECEIPT_CONSUMED;
    rh.key_version = a.key_version;
    rh.policy_hash = policy_hash;
    rh.expires_at = a.expires_at;
    rh.action_len = action.len() as u8;
    action.resize(Action::MAX_LEN, 0);
    rh.action.copy_from_slice(&action);
    for i in 0..3 {
        rh.schemes[i] = keys[i].scheme;
        rh.key_hashes[i] = keys[i].key_hash;
    }
    rh.signer_count = signer_count;
    rh.signers = *signers;
    data[..ReceiptHeader::LEN].copy_from_slice(&rh.pack());
    Ok(())
}

/// CPI into the FN-DSA-512 verifier (no accounts; see
/// `bunker_wire::fndsa_verify_ix_data`). It succeeds only for a valid
/// signature. A failed CPI aborts the transaction, so the verifier's own
/// custom error (`Examples.FnDsa512Verify`: 2 layout, 3 key, 4 signature
/// encoding, 5 norm, 7 hash fuel) is what the client sees, from the verifier's
/// program id in the logs.
#[inline(never)]
fn verify_fn_dsa_on_chain(verifier: &AccountInfo, pk: &[u8], sig: &[u8], msg: &[u8]) -> ProgramResult {
    let ix = Instruction {
        program_id: *verifier.key,
        accounts: Vec::new(),
        data: fndsa_verify_ix_data(pk, sig, PQC_SIGN_CTX, msg),
    };
    invoke(&ix, core::slice::from_ref(verifier))
}

fn alloc_action(a: &Action) -> Vec<u8> {
    let mut v = Vec::with_capacity(Action::MAX_LEN);
    a.put(&mut v);
    v
}

fn open_receipt(
    program_id: &Address,
    it: &mut core::slice::Iter<AccountInfo>,
    nonce: u64,
    intent_digest: [u8; 32],
    witness_commitment: [u8; 32],
) -> ProgramResult {
    let opener = next(it)?;
    let vault = next(it)?;
    let receipt = next(it)?;
    let system = next(it)?;
    if !opener.is_signer || !opener.is_writable || !receipt.is_writable {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let st = load_ro(program_id, vault)?;
    if nonce < st.next_nonce {
        return Err(VaultError::BadNonce.into());
    }
    let nonce_le = nonce.to_le_bytes();
    let (pda, bump) = Address::find_program_address(&[RECEIPT_SEED, vault.key.as_ref(), &nonce_le, &witness_commitment], program_id);
    if receipt.key != &pda {
        return Err(VaultError::BadReceipt.into());
    }
    if receipt.lamports() != 0 || !receipt.data_is_empty() {
        return Err(VaultError::AlreadyInitialized.into());
    }
    // A CPI create is capped at 10 KiB; prefund rent for the full size and
    // grow the account on the first chunk write that needs it.
    let lamports = Rent::get()?.minimum_balance(ReceiptHeader::ACCOUNT_LEN);
    let space = ReceiptHeader::ACCOUNT_LEN.min(MAX_PERMITTED_DATA_INCREASE);
    invoke_signed(
        &system_instruction::create_account(opener.key, receipt.key, lamports, space as u64, program_id),
        &[opener.clone(), receipt.clone(), system.clone()],
        &[&[RECEIPT_SEED, vault.key.as_ref(), &nonce_le, &witness_commitment, &[bump]]],
    )?;
    let rh = ReceiptHeader {
        bump,
        status: RECEIPT_OPEN,
        vault: vault.key.to_bytes(),
        chain_id: st.chain_id,
        nonce,
        intent_digest,
        witness_commitment,
        opener: opener.key.to_bytes(),
        ..Default::default()
    };
    receipt.try_borrow_mut_data()?[..ReceiptHeader::LEN].copy_from_slice(&rh.pack());
    Ok(())
}

fn write_chunk(program_id: &Address, it: &mut core::slice::Iter<AccountInfo>, offset: u32, chunk: &[u8]) -> ProgramResult {
    let opener = next(it)?;
    let receipt = next(it)?;
    if receipt.owner != program_id || !receipt.is_writable {
        return Err(VaultError::BadReceipt.into());
    }
    let mut rh = ReceiptHeader::unpack(&receipt.try_borrow_data()?).map_err(|_| VaultError::BadReceipt)?;
    if !opener.is_signer || opener.key.to_bytes() != rh.opener {
        return Err(VaultError::NotOpener.into());
    }
    if rh.status != RECEIPT_OPEN {
        return Err(VaultError::BadReceipt.into());
    }
    let start = rh.written as usize;
    if offset as usize != start {
        return Err(VaultError::ChunkOutOfOrder.into());
    }
    let end = start.checked_add(chunk.len()).ok_or(VaultError::Overflow)?;
    if end > PAYLOAD_LEN {
        return Err(VaultError::ChunkOutOfOrder.into());
    }
    let need = ReceiptHeader::LEN + end;
    if receipt.data_len() < need {
        receipt.resize(ReceiptHeader::ACCOUNT_LEN)?;
    }
    let mut data = receipt.try_borrow_mut_data()?;
    data[ReceiptHeader::LEN + start..need].copy_from_slice(chunk);
    rh.written = end as u32;
    data[..ReceiptHeader::LEN].copy_from_slice(&rh.pack());
    Ok(())
}

fn finalize(st: &mut VaultAccount) -> ProgramResult {
    let t = now()?;
    match st.state {
        STATE_DISENGAGE_PENDING => {
            if t < st.disengage_unlock_at {
                return Err(VaultError::TimelockActive.into());
            }
            st.state = STATE_NORMAL;
            st.disengage_unlock_at = 0;
            Ok(())
        }
        STATE_RECOVERY_PENDING => {
            if t < st.recovery_unlock_at {
                return Err(VaultError::TimelockActive.into());
            }
            st.primary = st.pending_primary;
            st.pending_primary = Default::default();
            st.recovery_unlock_at = 0;
            st.state = STATE_BUNKER;
            st.engaged_at = t;
            bump_key_version(st)
        }
        _ => Err(VaultError::NothingToFinalize.into()),
    }
}
