//! Falcon round-3 and `fn-dsa` 0.4.0 share key and signature lengths and nothing
//! else. A published round-3 key must never enter a policy or verify anything.
use bunker_pqc::{check_public_key, verify, Scheme, VerifyError, BUNKER_CTX};

fn field(name: &str) -> Vec<u8> {
    let line = include_str!("data/falcon512-round3-kat0.txt").lines().find_map(|l| l.strip_prefix(name)).unwrap();
    (0..line.len()).step_by(2).map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn round3_key_and_signature_are_refused() {
    let s = Scheme::FnDsa512;
    let (pk, msg, nonce, esig) = (field("pk = "), field("msg = "), field("nonce = "), field("esig = "));
    let mut sig = [&esig[..1], &nonce, &esig[1..]].concat();
    sig.resize(s.sig_len(), 0);
    // Length alone cannot tell the formats apart.
    assert_eq!(pk.len(), s.pk_len());
    assert_eq!(check_public_key(s, &pk), Err(VerifyError::PublicKeyEncoding));
    for ctx in [&b""[..], BUNKER_CTX] {
        assert_eq!(verify(s, &pk, &msg, ctx, &sig), Err(VerifyError::PublicKeyEncoding));
    }
}

#[test]
fn profiles_are_distinct_and_ids_unchanged() {
    assert_eq!(Scheme::FnDsa512 as u8, 2);
    assert_eq!(Scheme::FnDsa512.profile(), "fn-dsa-draft-0.4.0");
}
