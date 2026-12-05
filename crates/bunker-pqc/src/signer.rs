//! Key generation and signing for tests and tooling (feature `signer`).
//!
//! Keys are generated at runtime from the OS RNG and held only in memory.
//! Nothing here is meant to persist or export secret keys. On a real
//! deployment, signing happens on separate offline owner devices.

use crate::{Scheme, BUNKER_CTX};
use slh_dsa::signature::Keypair as _;
use zeroize::Zeroizing;

/// An in-memory signer for one scheme. Secret material is zeroized on drop.
pub struct TestSigner {
    scheme: Scheme,
    sk: Zeroizing<Vec<u8>>,
    pk: Vec<u8>,
}

impl core::fmt::Debug for TestSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print secret material.
        f.debug_struct("TestSigner").field("scheme", &self.scheme).finish_non_exhaustive()
    }
}

fn os_random<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut b = Zeroizing::new([0u8; N]);
    getrandom::getrandom(&mut b[..]).expect("OS RNG unavailable");
    b
}

impl TestSigner {
    pub fn generate(scheme: Scheme) -> Self {
        match scheme {
            Scheme::MlDsa65 => {
                // FIPS 204 seed form: 32-byte xi.
                let seed = os_random::<32>();
                let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_dsa::B32::from(*seed));
                let pk = sk.expanded_key().verifying_key().encode().to_vec();
                Self { scheme, sk: Zeroizing::new(seed.to_vec()), pk }
            }
            Scheme::FnDsa512 => {
                use fn_dsa::{sign_key_size, vrfy_key_size, KeyPairGenerator, KeyPairGeneratorStandard, FN_DSA_LOGN_512};
                let mut kg = KeyPairGeneratorStandard::default();
                let mut sk = Zeroizing::new(vec![0u8; sign_key_size(FN_DSA_LOGN_512)]);
                let mut pk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
                kg.keygen(FN_DSA_LOGN_512, &mut rand_core06::OsRng, &mut sk, &mut pk);
                Self { scheme, sk, pk }
            }
            Scheme::SlhDsaSha2_128s => {
                // FIPS 205 slh_keygen_internal with fresh OS randomness.
                let (a, b, c) = (os_random::<16>(), os_random::<16>(), os_random::<16>());
                let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(&a[..], &b[..], &c[..]);
                let pk = sk.verifying_key().to_bytes().to_vec();
                Self { scheme, sk: Zeroizing::new(sk.to_bytes().to_vec()), pk }
            }
        }
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn public_key(&self) -> &[u8] {
        &self.pk
    }

    /// Sign `msg` under the Bunker Mode context.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sign_with_ctx(msg, BUNKER_CTX)
    }

    pub fn sign_with_ctx(&self, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        match self.scheme {
            Scheme::MlDsa65 => {
                let seed = ml_dsa::B32::try_from(&self.sk[..]).expect("seed length");
                let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed);
                sk.expanded_key().sign_deterministic(msg, ctx).expect("ctx <= 255").encode().to_vec()
            }
            Scheme::FnDsa512 => {
                use fn_dsa::{signature_size, DomainContext, SigningKey, SigningKeyStandard, HASH_ID_RAW};
                let mut sk = SigningKeyStandard::decode(&self.sk).expect("valid FN-DSA signing key");
                let mut sig = vec![0u8; signature_size(sk.get_logn())];
                sk.sign(&mut rand_core06::OsRng, &DomainContext(ctx), &HASH_ID_RAW, msg, &mut sig)
                    .expect("FN-DSA signing failed");
                sig
            }
            Scheme::SlhDsaSha2_128s => {
                let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::try_from(&self.sk[..]).expect("valid SLH-DSA key");
                sk.try_sign_with_context(msg, ctx, None).expect("ctx <= 255").to_bytes().to_vec()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{verify, VerifyError, SLOT_SCHEMES};

    #[test]
    fn sizes_match_encodings() {
        for s in SLOT_SCHEMES {
            let t = TestSigner::generate(s);
            assert_eq!(t.public_key().len(), s.pk_len(), "{}", s.name());
            assert_eq!(t.sign(b"m").len(), s.sig_len(), "{}", s.name());
        }
    }

    #[test]
    fn roundtrip_and_rejections_each_scheme() {
        for s in SLOT_SCHEMES {
            let t = TestSigner::generate(s);
            let msg = b"zolana bunker test message";
            let sig = t.sign(msg);
            assert_eq!(verify(s, t.public_key(), msg, BUNKER_CTX, &sig), Ok(()), "{}", s.name());
            // wrong message
            assert!(verify(s, t.public_key(), b"other", BUNKER_CTX, &sig).is_err());
            // wrong context (domain separation)
            assert!(verify(s, t.public_key(), msg, b"OTHER-CTX", &sig).is_err());
            // bit flip in signature
            let mut bad = sig.clone();
            bad[sig.len() / 2] ^= 0x01;
            assert!(verify(s, t.public_key(), msg, BUNKER_CTX, &bad).is_err());
            // a different key of the same scheme
            let other = TestSigner::generate(s);
            assert!(verify(s, other.public_key(), msg, BUNKER_CTX, &sig).is_err());
        }
    }

    #[test]
    fn cross_scheme_keys_and_sigs_rejected() {
        let signers: Vec<_> = SLOT_SCHEMES.iter().map(|s| TestSigner::generate(*s)).collect();
        for a in &signers {
            let sig = a.sign(b"m");
            for b in SLOT_SCHEMES {
                if b == a.scheme() {
                    continue;
                }
                let e = verify(b, a.public_key(), b"m", BUNKER_CTX, &sig).unwrap_err();
                assert!(matches!(e, VerifyError::PublicKeyLength | VerifyError::SignatureLength));
            }
        }
    }

    #[test]
    fn debug_does_not_leak_secret() {
        let t = TestSigner::generate(Scheme::FnDsa512);
        let s = format!("{t:?}");
        assert!(!s.contains("sk"));
    }
}
