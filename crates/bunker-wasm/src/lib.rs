//! # bunker-wasm (PROTOTYPE, unaudited)
//!
//! Bunker Mode for browser wallets: derive the three slot key pairs from
//! host-held seeds, sign intents under the Bunker context, and build the
//! exact byte formats the vault program and `bunker-core` use.
//!
//! Plain C ABI, no `wasm-bindgen`: the host copies inputs into memory from
//! [`bunker_alloc`], calls a function, and reads the result from
//! [`bunker_out_ptr`] / [`bunker_out_len`]. Every call returns `0` on success
//! or a negative error code. The module never reads a clock and has no RNG of
//! its own; the host passes `crypto.getRandomValues` output in.
//!
//! Secrets cross the boundary only as the 32-byte slot seed; the expanded
//! secret keys live inside a single call and are zeroized on drop. The output
//! buffer only ever holds public data (public keys, signatures, hashes,
//! preimages).

use bunker_pqc::seeded::{keypair_from_seed, sign_from_seed, SIGN_RAND_LEN, SLOT_SEED_LEN};
use bunker_pqc::{verify, Scheme, BUNKER_CTX};
use bunker_wire as wire;
use sha2::{Digest, Sha256};
use std::cell::RefCell;

pub const OK: i32 = 0;
pub const ERR_SCHEME: i32 = -1;
pub const ERR_LENGTH: i32 = -2;
pub const ERR_SIGN: i32 = -3;
pub const ERR_VERIFY: i32 = -4;
pub const ERR_ACTION: i32 = -5;

thread_local! {
    static OUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn set_out(v: Vec<u8>) -> i32 {
    OUT.with(|o| *o.borrow_mut() = v);
    OK
}

/// # Safety
/// `ptr` must point to `len` readable bytes (or `len == 0`).
unsafe fn slice<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        core::slice::from_raw_parts(ptr, len)
    }
}

fn scheme(id: u32) -> Option<Scheme> {
    u8::try_from(id).ok().and_then(Scheme::from_u8)
}

#[no_mangle]
pub extern "C" fn bunker_abi_version() -> u32 {
    1
}

#[no_mangle]
pub extern "C" fn bunker_alloc(len: usize) -> *mut u8 {
    let mut v = vec![0u8; len];
    let p = v.as_mut_ptr();
    core::mem::forget(v);
    p
}

/// Frees and zeroes a buffer from [`bunker_alloc`]. Hosts should free seed
/// buffers right after use.
///
/// # Safety
/// `ptr`/`len` must come from one `bunker_alloc` call.
#[no_mangle]
pub unsafe extern "C" fn bunker_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    let mut v = Vec::from_raw_parts(ptr, len, len);
    for b in v.iter_mut() {
        core::ptr::write_volatile(b, 0);
    }
    drop(v);
}

#[no_mangle]
pub extern "C" fn bunker_out_ptr() -> *const u8 {
    OUT.with(|o| o.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn bunker_out_len() -> usize {
    OUT.with(|o| o.borrow().len())
}

/// Public key for `scheme` derived from a 32-byte slot seed.
///
/// # Safety
/// `seed` must point to 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn bunker_public_key(scheme_id: u32, seed: *const u8) -> i32 {
    let Some(s) = scheme(scheme_id) else { return ERR_SCHEME };
    match keypair_from_seed(s, slice(seed, SLOT_SEED_LEN)) {
        Ok(kp) => set_out(kp.public_key.clone()),
        Err(_) => ERR_LENGTH,
    }
}

/// Sign `msg` under the Bunker context with the key derived from `seed`.
/// `rand` must be 32 fresh random bytes from the host CSPRNG.
///
/// # Safety
/// Pointers must cover their stated lengths (seed 32, rand 32).
#[no_mangle]
pub unsafe extern "C" fn bunker_sign(scheme_id: u32, seed: *const u8, msg: *const u8, msg_len: usize, rand: *const u8) -> i32 {
    let Some(s) = scheme(scheme_id) else { return ERR_SCHEME };
    match sign_from_seed(s, slice(seed, SLOT_SEED_LEN), slice(msg, msg_len), slice(rand, SIGN_RAND_LEN)) {
        Ok(sig) => set_out(sig),
        Err(_) => ERR_SIGN,
    }
}

/// Verify a Bunker-context signature. Returns `0` if valid.
///
/// # Safety
/// Pointers must cover their stated lengths.
#[no_mangle]
pub unsafe extern "C" fn bunker_verify(
    scheme_id: u32,
    pk: *const u8,
    pk_len: usize,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    let Some(s) = scheme(scheme_id) else { return ERR_SCHEME };
    match verify(s, slice(pk, pk_len), slice(msg, msg_len), BUNKER_CTX, slice(sig, sig_len)) {
        Ok(()) => OK,
        Err(_) => ERR_VERIFY,
    }
}

/// `SHA-256(PK_TAG || scheme || pk)`: the key hash the vault stores.
///
/// # Safety
/// `pk` must cover `pk_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn bunker_key_hash(scheme_id: u32, pk: *const u8, pk_len: usize) -> i32 {
    let Some(s) = scheme(scheme_id) else { return ERR_SCHEME };
    let pk = slice(pk, pk_len);
    if pk.len() != s.pk_len() {
        return ERR_LENGTH;
    }
    set_out(Sha256::digest(wire::key_hash_preimage(s as u8, pk)).to_vec())
}

fn key_ref(s: Scheme, pk: &[u8]) -> wire::KeyRef {
    wire::KeyRef { scheme: s as u8, key_hash: Sha256::digest(wire::key_hash_preimage(s as u8, pk)).into() }
}

/// Policy commitment `SHA-256(policy_preimage(key_version, keyrefs))` for
/// the three slot public keys (ML-DSA-65, FN-DSA-512, SLH-DSA-SHA2-128s).
///
/// # Safety
/// Each pointer must cover that scheme's public-key length.
#[no_mangle]
pub unsafe extern "C" fn bunker_policy_hash(key_version: u64, pk0: *const u8, pk1: *const u8, pk2: *const u8) -> i32 {
    let s = bunker_pqc::SLOT_SCHEMES;
    let refs = [
        key_ref(s[0], slice(pk0, s[0].pk_len())),
        key_ref(s[1], slice(pk1, s[1].pk_len())),
        key_ref(s[2], slice(pk2, s[2].pk_len())),
    ];
    set_out(Sha256::digest(wire::policy_preimage(key_version, &refs)).to_vec())
}

/// The canonical intent preimage every slot signs. `action` is the encoded
/// action (as `wire::Action::put` writes it); it is decoded first so a
/// malformed action is refused rather than signed.
///
/// # Safety
/// `chain_id` and `vault` must point to 32 bytes; `action` to `action_len`.
#[no_mangle]
pub unsafe extern "C" fn bunker_intent_preimage(
    chain_id: *const u8,
    vault: *const u8,
    key_version: u64,
    nonce: u64,
    expires_at: i64,
    action: *const u8,
    action_len: usize,
) -> i32 {
    let Ok(a) = wire::Action::decode(slice(action, action_len)) else { return ERR_ACTION };
    let mut c = [0u8; 32];
    let mut v = [0u8; 32];
    c.copy_from_slice(slice(chain_id, 32));
    v.copy_from_slice(slice(vault, 32));
    set_out(wire::intent_preimage(&c, &v, key_version, nonce, expires_at, &a))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out() -> Vec<u8> {
        OUT.with(|o| o.borrow().clone())
    }

    #[test]
    fn abi_roundtrip_all_slots() {
        let seeds = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let mut pks = Vec::new();
        for (i, s) in bunker_pqc::SLOT_SCHEMES.iter().enumerate() {
            unsafe {
                assert_eq!(bunker_public_key(*s as u32, seeds[i].as_ptr()), OK);
                let pk = out();
                assert_eq!(pk.len(), s.pk_len());
                let msg = b"intent";
                assert_eq!(bunker_sign(*s as u32, seeds[i].as_ptr(), msg.as_ptr(), msg.len(), [5u8; 32].as_ptr()), OK);
                let sig = out();
                assert_eq!(bunker_verify(*s as u32, pk.as_ptr(), pk.len(), msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len()), OK);
                assert_eq!(bunker_verify(*s as u32, pk.as_ptr(), pk.len(), b"x".as_ptr(), 1, sig.as_ptr(), sig.len()), ERR_VERIFY);
                pks.push(pk);
            }
        }
        unsafe {
            assert_eq!(bunker_policy_hash(1, pks[0].as_ptr(), pks[1].as_ptr(), pks[2].as_ptr()), OK);
        }
        assert_eq!(out().len(), 32);
        assert_eq!(unsafe { bunker_public_key(9, seeds[0].as_ptr()) }, ERR_SCHEME);
    }

    #[test]
    fn intent_matches_wire_and_rejects_bad_action() {
        let a = wire::Action::Withdraw { to: [4u8; 32], amount: 7 };
        let mut enc = Vec::new();
        a.put(&mut enc);
        let (c, v) = ([1u8; 32], [2u8; 32]);
        unsafe {
            assert_eq!(bunker_intent_preimage(c.as_ptr(), v.as_ptr(), 3, 4, 5, enc.as_ptr(), enc.len()), OK);
        }
        assert_eq!(out(), wire::intent_preimage(&c, &v, 3, 4, 5, &a));
        let bad = [99u8];
        assert_eq!(unsafe { bunker_intent_preimage(c.as_ptr(), v.as_ptr(), 3, 4, 5, bad.as_ptr(), 1) }, ERR_ACTION);
        let trailing = [4u8, 0];
        assert_eq!(unsafe { bunker_intent_preimage(c.as_ptr(), v.as_ptr(), 3, 4, 5, trailing.as_ptr(), 2) }, ERR_ACTION);
    }
}
