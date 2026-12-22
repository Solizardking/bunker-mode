//! # bunker-pqc (PROTOTYPE, unaudited)
//!
//! Scheme-tagged signature verification for the three post-quantum schemes
//! used by Bunker Mode's 3-of-3 cold-storage policy. Each slot uses a
//! different NIST PQC family so that a break of one mathematical assumption
//! alone does not let an attacker satisfy the policy:
//!
//! | id | scheme | family | standard status (Dec 2026) |
//! |----|--------|--------|----------------------------|
//! | 1 | ML-DSA-65 (Dilithium) | module lattice | FIPS 204 final |
//! | 2 | FN-DSA-512, `fn-dsa` 0.4.0 format | NTRU lattice | FIPS 206 pending; pre-standard |
//! | 3 | SLH-DSA-SHA2-128s (SPHINCS+) | stateless hash-based | FIPS 205 final |
//!
//! Scheme 2 is exactly the format of `fn-dsa` 0.4.0 ([`Scheme::profile`]). It is not
//! Falcon round-3: the lengths match, but the key and signature encodings and the
//! message hash differ, and each side rejects the other's keys. It is not FIPS 206
//! either, which is not final. A different format gets a new scheme id and new keys;
//! keys are never converted.
//!
//! ML-DSA and FN-DSA are both lattice schemes; SLH-DSA depends only on hash
//! function security. The diversity is real but partial.
//!
//! All cryptography is delegated to maintained crates: RustCrypto `ml-dsa`
//! and `slh-dsa`, and Thomas Pornin's `fn-dsa`. This crate only checks
//! lengths, binds a context string and maps results.
//!
//! `no_std` (with `alloc` from the underlying crates) so the same code can be
//! compiled to SBF for compute measurements. The `signer` feature (key
//! generation and signing) is for tests and owner-device tools. It is not a
//! default feature and on-chain programs do not enable it. This crate's own
//! unit tests compile that module via `cfg(test)` and dev-dependencies, so
//! `cargo test --workspace` exercises the schemes without turning `signer` on
//! for the vault program.
#![cfg_attr(not(any(feature = "std", test)), no_std)]

#[cfg(any(feature = "signer", test))]
pub mod signer;

/// Seeded key derivation and signing with host-supplied entropy (browser /
/// wasm hosts). Not enabled by on-chain programs.
#[cfg(any(feature = "seeded", test))]
pub mod seeded;

/// FIPS 204/205 context string and FN-DSA domain context used for every
/// Bunker Mode approval. Versioned so a future encoding can't be confused
/// with this one.
pub const BUNKER_CTX: &[u8] = b"ZOLANA-BUNKER-MODE-V1";

/// Scheme identifiers. The numeric values are part of the signed intent
/// encoding and the on-chain policy layout; never renumber.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Scheme {
    MlDsa65 = 1,
    FnDsa512 = 2,
    SlhDsaSha2_128s = 3,
}

/// The three schemes in canonical slot order (slot 0, 1, 2).
pub const SLOT_SCHEMES: [Scheme; 3] = [Scheme::MlDsa65, Scheme::FnDsa512, Scheme::SlhDsaSha2_128s];

const FN_DSA_LOGN: u32 = fn_dsa_vrfy::FN_DSA_LOGN_512;

impl Scheme {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::MlDsa65),
            2 => Some(Self::FnDsa512),
            3 => Some(Self::SlhDsaSha2_128s),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ML-DSA-65",
            Self::FnDsa512 => "FN-DSA-512 (fn-dsa 0.4.0, pre-standard)",
            Self::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
        }
    }

    /// The signature profile behind the scheme id, named as in Crust and PQai.
    /// Descriptive only: it is not part of any signed or on-chain bytes.
    pub const fn profile(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-fips204",
            Self::FnDsa512 => "fn-dsa-draft-0.4.0",
            Self::SlhDsaSha2_128s => "slh-dsa-fips205",
        }
    }

    /// Encoded public key length in bytes.
    pub const fn pk_len(self) -> usize {
        match self {
            Self::MlDsa65 => 1952,
            Self::FnDsa512 => fn_dsa_vrfy::vrfy_key_size(FN_DSA_LOGN),
            Self::SlhDsaSha2_128s => 32,
        }
    }

    /// Encoded signature length in bytes (fixed-size encodings only).
    pub const fn sig_len(self) -> usize {
        match self {
            Self::MlDsa65 => 3309,
            Self::FnDsa512 => fn_dsa_vrfy::signature_size(FN_DSA_LOGN),
            Self::SlhDsaSha2_128s => 7856,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    PublicKeyLength,
    SignatureLength,
    PublicKeyEncoding,
    SignatureEncoding,
    ContextTooLong,
    BadSignature,
}

/// Verify `sig` over `msg` under `pk` for `scheme`, bound to `ctx`.
///
/// Returns `Ok(())` only if the signature is valid. Length checks run first
/// so a key or signature from a different scheme is rejected before any
/// decoding.
pub fn verify(scheme: Scheme, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    if pk.len() != scheme.pk_len() {
        return Err(VerifyError::PublicKeyLength);
    }
    if sig.len() != scheme.sig_len() {
        return Err(VerifyError::SignatureLength);
    }
    if ctx.len() > 255 {
        return Err(VerifyError::ContextTooLong);
    }
    match scheme {
        Scheme::MlDsa65 => verify_ml_dsa_65(pk, msg, ctx, sig),
        Scheme::FnDsa512 => verify_fn_dsa_512(pk, msg, ctx, sig),
        Scheme::SlhDsaSha2_128s => verify_slh_dsa_sha2_128s(pk, msg, ctx, sig),
    }
}

/// Check that `pk` decodes as a public key of `scheme` (used at policy
/// registration time, before any signature exists).
pub fn check_public_key(scheme: Scheme, pk: &[u8]) -> Result<(), VerifyError> {
    if pk.len() != scheme.pk_len() {
        return Err(VerifyError::PublicKeyLength);
    }
    match scheme {
        Scheme::MlDsa65 => {
            // ML-DSA public-key decoding is total over correctly sized input.
            Ok(())
        }
        Scheme::FnDsa512 => {
            use fn_dsa_vrfy::{VerifyingKey, VerifyingKeyStandard};
            // The 897-byte length check above already pins logn = 9 (512).
            VerifyingKeyStandard::decode(pk).map(|_| ()).ok_or(VerifyError::PublicKeyEncoding)
        }
        Scheme::SlhDsaSha2_128s => slh_dsa::VerifyingKey::<slh_dsa::Sha2_128s>::try_from(pk)
            .map(|_| ())
            .map_err(|_| VerifyError::PublicKeyEncoding),
    }
}

#[inline(never)]
fn verify_ml_dsa_65(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
    let enc_vk = EncodedVerifyingKey::<MlDsa65>::try_from(pk).map_err(|_| VerifyError::PublicKeyLength)?;
    let enc_sig = EncodedSignature::<MlDsa65>::try_from(sig).map_err(|_| VerifyError::SignatureLength)?;
    let vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);
    let sig = Signature::<MlDsa65>::decode(&enc_sig).ok_or(VerifyError::SignatureEncoding)?;
    if vk.verify_with_context(msg, ctx, &sig) {
        Ok(())
    } else {
        Err(VerifyError::BadSignature)
    }
}

#[inline(never)]
fn verify_fn_dsa_512(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    use fn_dsa_vrfy::{DomainContext, VerifyingKey, VerifyingKeyStandard, HASH_ID_RAW};
    // pk length (897) was checked by the caller, which pins logn = 9.
    let vk = VerifyingKeyStandard::decode(pk).ok_or(VerifyError::PublicKeyEncoding)?;
    if vk.verify(sig, &DomainContext(ctx), &HASH_ID_RAW, msg) {
        Ok(())
    } else {
        Err(VerifyError::BadSignature)
    }
}

#[inline(never)]
fn verify_slh_dsa_sha2_128s(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    use slh_dsa::{Sha2_128s, Signature, VerifyingKey};
    let vk = VerifyingKey::<Sha2_128s>::try_from(pk).map_err(|_| VerifyError::PublicKeyEncoding)?;
    let sig = Signature::<Sha2_128s>::try_from(sig).map_err(|_| VerifyError::SignatureEncoding)?;
    vk.try_verify_with_context(msg, ctx, &sig).map_err(|_| VerifyError::BadSignature)
}
