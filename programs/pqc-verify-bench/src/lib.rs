//! Measurement-only SBF program. Account 0 holds a "witness" blob:
//!
//! `[scheme: u8][msg_len: u16 LE][pk][sig][msg]`
//!
//! The program verifies it with `bunker-pqc` (the same code the vault model
//! uses) and fails the transaction if the signature is invalid. The witness
//! lives in account data, mirroring the staged-witness design: the inputs do
//! not fit in a transaction (see docs/BUNKER-MODE.md).
#![allow(unexpected_cfgs)]

use bunker_pqc::{verify, Scheme, BUNKER_CTX};
use solana_account_info::AccountInfo;
use solana_address::Address;
use solana_program_error::{ProgramError, ProgramResult};

/// Largest heap a transaction may request via ComputeBudget RequestHeapFrame.
pub const BENCH_HEAP_LEN: usize = 256 * 1024;

#[cfg(all(target_os = "solana", feature = "custom-heap"))]
#[global_allocator]
static ALLOC: solana_program_entrypoint::BumpAllocator = unsafe {
    solana_program_entrypoint::BumpAllocator::with_fixed_address_range(
        solana_program_entrypoint::HEAP_START_ADDRESS as usize,
        BENCH_HEAP_LEN,
    )
};

#[cfg(not(feature = "no-entrypoint"))]
solana_program_entrypoint::entrypoint!(process);

pub fn process(_program_id: &Address, accounts: &[AccountInfo], _data: &[u8]) -> ProgramResult {
    let acct = accounts.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    let data = acct.try_borrow_data()?;
    if data.len() < 3 {
        return Err(ProgramError::InvalidAccountData);
    }
    let scheme = Scheme::from_u8(data[0]).ok_or(ProgramError::InvalidInstructionData)?;
    let msg_len = u16::from_le_bytes([data[1], data[2]]) as usize;
    let (pk_len, sig_len) = (scheme.pk_len(), scheme.sig_len());
    let need = 3 + pk_len + sig_len + msg_len;
    if data.len() < need {
        return Err(ProgramError::InvalidAccountData);
    }
    let pk = &data[3..3 + pk_len];
    let sig = &data[3 + pk_len..3 + pk_len + sig_len];
    let m = &data[3 + pk_len + sig_len..need];
    match verify(scheme, pk, m, BUNKER_CTX, sig) {
        Ok(()) => {
            solana_msg::msg!("bunker-bench: {} OK", scheme.name());
            Ok(())
        }
        Err(_) => {
            solana_msg::msg!("bunker-bench: {} INVALID", scheme.name());
            Err(ProgramError::InvalidArgument)
        }
    }
}
