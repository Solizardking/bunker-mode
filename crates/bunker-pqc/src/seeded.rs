//! Deterministic key derivation and signing from caller-supplied entropy
//! (feature `seeded`).
//!
//! This exists for environments with no OS RNG reachable from Rust, such as
//! `wasm32-unknown-unknown` inside a browser extension: the host passes bytes
//! from its own CSPRNG (`crypto.getRandomValues`) in, and nothing here reads
//! a clock or global state. Same schemes and context as [`crate::signer`].
//!
//! PROTOTYPE, unaudited. FN-DSA signing uses floating-point Gaussian
//! sampling; on wasm it is not claimed to be constant-time.

extern crate alloc;

use crate::{Scheme, BUNKER_CTX};
use alloc::vec::Vec;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use slh_dsa::signature::Keypair as _;
use zeroize::Zeroizing;

/// Domain tag for per-scheme key derivation from a 32-byte slot seed.
pub const SLOT_KDF_TAG: &[u8] = b"ZOLANA-BUNKER-SLOT-KDF-V1";

/// Length of the per-slot seed the host stores (encrypted) and passes in.
pub const SLOT_SEED_LEN: usize = 32;

/// Length of the fresh randomness the host passes for each FN-DSA signature.
pub const SIGN_RAND_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeededError {
    SeedLength,
    RandLength,
    SecretKey,
    Context,
}

fn kdf(scheme: Scheme, label: u8, seed: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(SLOT_KDF_TAG);
    h.update([scheme as u8, label]);
    h.update(seed);
    Zeroizing::new(h.finalize().into())
}

/// A key pair derived from a slot seed. Secret bytes are zeroized on drop.
pub struct SeededKeypair {
    pub scheme: Scheme,
    pub secret_key: Zeroizing<Vec<u8>>,
    pub public_key: Vec<u8>,
}

impl core::fmt::Debug for SeededKeypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SeededKeypair").field("scheme", &self.scheme).finish_non_exhaustive()
    }
}

/// Derive the key pair for `scheme` from a 32-byte slot seed. The same seed
/// always yields the same key pair, so the host only stores the seed.
pub fn keypair_from_seed(scheme: Scheme, seed: &[u8]) -> Result<SeededKeypair, SeededError> {
    if seed.len() != SLOT_SEED_LEN {
        return Err(SeededError::SeedLength);
    }
    Ok(match scheme {
        Scheme::MlDsa65 => {
            let xi = kdf(scheme, 0, seed);
            let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_dsa::B32::from(*xi));
            let pk = sk.expanded_key().verifying_key().encode().to_vec();
            SeededKeypair { scheme, secret_key: Zeroizing::new(xi.to_vec()), public_key: pk }
        }
        Scheme::FnDsa512 => {
            use fn_dsa::{sign_key_size, vrfy_key_size, KeyPairGenerator, KeyPairGeneratorStandard, FN_DSA_LOGN_512};
            let mut rng = ChaCha20Rng::from_seed(*kdf(scheme, 0, seed));
            let mut kg = KeyPairGeneratorStandard::default();
            let mut sk = Zeroizing::new(alloc::vec![0u8; sign_key_size(FN_DSA_LOGN_512)]);
            let mut pk = alloc::vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
            kg.keygen(FN_DSA_LOGN_512, &mut rng, &mut sk, &mut pk);
            SeededKeypair { scheme, secret_key: sk, public_key: pk }
        }
        Scheme::SlhDsaSha2_128s => {
            let (a, b, c) = (kdf(scheme, 0, seed), kdf(scheme, 1, seed), kdf(scheme, 2, seed));
            let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(&a[..16], &b[..16], &c[..16]);
            let pk = sk.verifying_key().to_bytes().to_vec();
            SeededKeypair { scheme, secret_key: Zeroizing::new(sk.to_bytes().to_vec()), public_key: pk }
        }
    })
}

/// Sign `msg` under [`BUNKER_CTX`] with the key derived from `seed`.
/// `rand` is fresh host randomness; ML-DSA and SLH-DSA sign
/// deterministically and ignore it, FN-DSA uses it to seed its sampler.
pub fn sign_from_seed(scheme: Scheme, seed: &[u8], msg: &[u8], rand: &[u8]) -> Result<Vec<u8>, SeededError> {
    sign_from_seed_with_ctx(scheme, seed, msg, BUNKER_CTX, rand)
}

pub fn sign_from_seed_with_ctx(scheme: Scheme, seed: &[u8], msg: &[u8], ctx: &[u8], rand: &[u8]) -> Result<Vec<u8>, SeededError> {
    if rand.len() != SIGN_RAND_LEN {
        return Err(SeededError::RandLength);
    }
    let kp = keypair_from_seed(scheme, seed)?;
    match scheme {
        Scheme::MlDsa65 => {
            let xi = ml_dsa::B32::try_from(&kp.secret_key[..]).map_err(|_| SeededError::SecretKey)?;
            let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&xi);
            Ok(sk.expanded_key().sign_deterministic(msg, ctx).map_err(|_| SeededError::Context)?.encode().to_vec())
        }
        Scheme::FnDsa512 => {
            use fn_dsa::{signature_size, DomainContext, SigningKey, SigningKeyStandard, HASH_ID_RAW};
            let mut seed32 = Zeroizing::new([0u8; 32]);
            seed32.copy_from_slice(rand);
            let mut rng = ChaCha20Rng::from_seed(*seed32);
            let mut sk = SigningKeyStandard::decode(&kp.secret_key).ok_or(SeededError::SecretKey)?;
            let mut sig = alloc::vec![0u8; signature_size(sk.get_logn())];
            sk.sign(&mut rng, &DomainContext(ctx), &HASH_ID_RAW, msg, &mut sig).ok_or(SeededError::Context)?;
            Ok(sig)
        }
        Scheme::SlhDsaSha2_128s => {
            let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::try_from(&kp.secret_key[..]).map_err(|_| SeededError::SecretKey)?;
            Ok(sk.try_sign_with_context(msg, ctx, None).map_err(|_| SeededError::Context)?.to_bytes().to_vec())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{verify, SLOT_SCHEMES};

    #[test]
    fn deterministic_keys_and_valid_signatures() {
        for s in SLOT_SCHEMES {
            let seed = [7u8; 32];
            let a = keypair_from_seed(s, &seed).unwrap();
            let b = keypair_from_seed(s, &seed).unwrap();
            assert_eq!(a.public_key, b.public_key, "{}", s.name());
            assert_eq!(a.public_key.len(), s.pk_len());
            let other = keypair_from_seed(s, &[8u8; 32]).unwrap();
            assert_ne!(a.public_key, other.public_key);
            let sig = sign_from_seed(s, &seed, b"intent", &[1u8; 32]).unwrap();
            assert_eq!(sig.len(), s.sig_len());
            assert_eq!(verify(s, &a.public_key, b"intent", BUNKER_CTX, &sig), Ok(()));
            assert!(verify(s, &other.public_key, b"intent", BUNKER_CTX, &sig).is_err());
            assert!(verify(s, &a.public_key, b"other", BUNKER_CTX, &sig).is_err());
        }
    }

    #[test]
    fn schemes_derive_independent_material() {
        // The same seed must not yield related secrets across schemes.
        let seed = [9u8; 32];
        let k: Vec<_> = SLOT_SCHEMES.iter().map(|s| kdf(*s, 0, &seed)).collect();
        assert_ne!(*k[0], *k[1]);
        assert_ne!(*k[1], *k[2]);
    }

    #[test]
    fn length_errors() {
        assert_eq!(keypair_from_seed(Scheme::MlDsa65, &[0u8; 31]).unwrap_err(), SeededError::SeedLength);
        assert_eq!(sign_from_seed(Scheme::MlDsa65, &[0u8; 32], b"m", &[0u8; 31]).unwrap_err(), SeededError::RandLength);
    }

    #[test]
    fn debug_does_not_leak_secret() {
        let kp = keypair_from_seed(Scheme::FnDsa512, &[3u8; 32]).unwrap();
        assert!(!format!("{kp:?}").contains("secret"));
    }
}
