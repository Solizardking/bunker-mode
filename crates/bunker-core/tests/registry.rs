//! Bunker roots against vectors produced by Solana's own
//! `solana-pq-key-registry-keys` crate (copied from
//! Solizardking/solana-os-pq `vectors/upstream-pq-key-registry-v1.json`).

use bunker_core::registry::{bunker_root, key_file_json, root, RegistryError};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Pulls every `"field":"value"` string out of the vector file in order.
fn strings(doc: &str, field: &str) -> Vec<String> {
    let pat = format!("\"{field}\": \"");
    doc.match_indices(&pat)
        .map(|(i, _)| {
            let rest = &doc[i + pat.len()..];
            rest[..rest.find('"').unwrap()].to_string()
        })
        .collect()
}

fn parse_key_set(s: &str) -> Vec<(u16, u8)> {
    s.split(',')
        .map(|p| {
            let (id, n) = p.split_once('=').unwrap();
            (u16::from_str_radix(&id[2..], 16).unwrap(), n.parse().unwrap())
        })
        .collect()
}

#[test]
fn roots_match_solana_reference_implementation() {
    let doc = include_str!("data/upstream-pq-key-registry-v1.json");
    let wallets = strings(doc, "walletHex");
    let key_sets = strings(doc, "keySet");
    let roots = strings(doc, "rootHex");
    assert_eq!(wallets.len(), 3);
    // publicKeysHex arrays, in order.
    let mut pk_groups = Vec::new();
    for (i, _) in doc.match_indices("\"publicKeysHex\": [") {
        let rest = &doc[i..];
        let body = &rest[rest.find('[').unwrap() + 1..rest.find(']').unwrap()];
        pk_groups.push(body.split(',').map(|s| unhex(s.trim().trim_matches('"'))).collect::<Vec<_>>());
    }
    for i in 0..3 {
        let w: [u8; 32] = unhex(&wallets[i]).try_into().unwrap();
        let pks: Vec<&[u8]> = pk_groups[i].iter().map(Vec::as_slice).collect();
        let r = root(&w, &parse_key_set(&key_sets[i]), &pks).unwrap();
        assert_eq!(r.to_vec(), unhex(&roots[i]), "case {i}");
    }
}

#[test]
fn bunker_root_and_key_file_agree() {
    let wallet = [9u8; 32];
    let ml44 = vec![1u8; 1312];
    let (a, b, c) = (vec![2u8; 1952], vec![3u8; 897], vec![4u8; 32]);
    let r = bunker_root(&wallet, &ml44, [&a, &b, &c]).unwrap();
    let r2 = root(&wallet, &[(0x0101, 1), (0x0102, 1), (0x0301, 1)], &[&ml44, &a, &c]).unwrap();
    assert_eq!(r, r2);
    let address = "cGfHiC6Kgg3FpFZvgwGcswsCRtp4aBP2fzuXRQPizuN";
    let json = key_file_json(&wallet, address, &ml44, [&a, &b, &c]).unwrap();
    assert_eq!(json, include_str!("data/bunkr-keyfile.json").trim_end());
    for bad in ["dummy", "11111111111111111111111111111111", "cGfHiC6Kgg3FpFZvgwGcswsCRtp4aBP2fzuXRQPizuM", "cGfHiC6Kgg3FpFZvgwGcswsCRtp4aBP2fzuXRQPizu\""] {
        assert_eq!(key_file_json(&wallet, bad, &ml44, [&a, &b, &c]), Err(RegistryError::WalletAddressMismatch));
    }
    assert!(key_file_json(&[0; 32], "11111111111111111111111111111111", &ml44, [&a, &b, &c]).is_ok());
    assert!(json.starts_with("{\"format\":\"solana-pq-key-registry/v1/keys\""));
    assert!(json.contains("\"keySet\":\"0x0101=1,0x0102=1,0x0301=1\""));
    assert_eq!(json.matches("\"imported\":true").count(), 3);
}

/// Slot 1 keys are in the fn-dsa 0.4.0 format. Filing one as Falcon round-3 would
/// commit a wallet to a key nobody could spend with under that id.
#[test]
fn draft_fn_dsa_key_cannot_be_filed_as_round3() {
    use bunker_core::registry::is_falcon512_round3_key;
    use bunker_pqc::{signer::TestSigner, Scheme};
    let ml44 = vec![1u8; 1312];
    let set = [(0x0101, 1), (0x0201, 1)];
    for _ in 0..8 {
        let k = TestSigner::generate(Scheme::FnDsa512);
        assert!(!is_falcon512_round3_key(k.public_key()));
        assert_eq!(root(&[9; 32], &set, &[&ml44, k.public_key()]), Err(RegistryError::NotFalconRound3 { index: 1 }));
    }
    let kat = include_str!("../../bunker-pqc/tests/data/falcon512-round3-kat0.txt");
    let round3 = unhex(kat.lines().find_map(|l| l.strip_prefix("pk = ")).unwrap());
    assert!(root(&[9; 32], &set, &[&ml44, &round3]).is_ok());
}
