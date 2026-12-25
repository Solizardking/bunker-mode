//! The files in `data/` came from Crust. See this crate's README for the commands.
use bunker_bitcoin::{check_artifact, check_receipt, Vault, VaultError};
use serde_json::{json, Value};

const ARTIFACT: &str = include_str!("data/vault.bitcoin.json");
const RECEIPT: &str = include_str!("data/vault.proof.json");
const CASES: &str = include_str!("data/crust-cases.json");

fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn changed(text: &str, pointer: &str, value: Value) -> String {
    let mut file: Value = serde_json::from_str(text).unwrap();
    *file.pointer_mut(pointer).unwrap() = value;
    file.to_string()
}

#[test]
fn crusts_proved_vault_is_the_one_rebuilt_here() {
    let vault = check_artifact(ARTIFACT).unwrap();
    check_receipt(ARTIFACT, RECEIPT, &vault).unwrap();
    assert_eq!(vault.backup_can_spend_from(1000), 1144);
}

#[test]
fn every_wait_length_matches_crust() {
    let file: Value = serde_json::from_str(CASES).unwrap();
    let (owner, backup) = (
        unhex(&file["keys"]["owner"]),
        unhex(&file["keys"]["backup"]),
    );
    let cases = file["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 13);
    for case in cases {
        let wait = case["wait_blocks"].as_u64().unwrap() as u16;
        let vault = Vault::new(&owner, &backup, wait).unwrap();
        assert_eq!(
            vault.witness_script(),
            unhex(&case["witness_script"]),
            "{wait}"
        );
        assert_eq!(vault.regtest_address(), case["address"], "{wait}");
    }
    // The first case is the vault that Crust ran in Bitcoin Core.
    assert_eq!(cases[0]["address"], file["bitcoin_core_vault_address"]);
}

#[test]
fn altered_artifacts_are_refused() {
    use VaultError::*;
    let other = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    let owner = json!("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    for (pointer, value, error) in [
        ("/keys/backup", json!(other), Mismatch("witness_script")),
        ("/keys/backup", owner, SameKey),
        ("/keys/owner", json!("11".repeat(32)), LooksLikePrivateKey),
        (
            "/keys/owner",
            json!(format!("02{}", "ff".repeat(32))),
            BadPublicKey,
        ),
        ("/keys/owner", json!("é".repeat(33)), BadPublicKey),
        (
            "/spends/1/after_blocks",
            json!(1),
            Mismatch("witness_script"),
        ),
        ("/spends/1/after_blocks", json!(0), BadWait),
        ("/spends/1/after_blocks", json!(65536), BadWait),
        ("/spends/1/sequence", json!(1), Mismatch("spends")),
        ("/spends/0/keys/0", json!("backup"), Mismatch("spends")),
        (
            "/witness_script_bytes",
            json!(77),
            Mismatch("witness_script_bytes"),
        ),
        ("/script_pubkey", json!("0020"), Mismatch("script_pubkey")),
        ("/address", json!("bcrt1q"), Mismatch("address")),
        (
            "/network",
            json!("mainnet"),
            BadFile("only regtest is supported"),
        ),
        ("/schema", json!("other"), BadFile("unknown schema")),
    ] {
        assert_eq!(
            check_artifact(&changed(ARTIFACT, pointer, value)),
            Err(error),
            "{pointer}"
        );
    }
    assert_eq!(check_artifact("{"), Err(BadFile("not JSON")));
}

#[test]
fn receipts_for_something_else_are_refused() {
    let vault = check_artifact(ARTIFACT).unwrap();
    for field in [
        "status",
        "keys",
        "source_sha256",
        "address",
        "witness_script_sha256",
    ] {
        let receipt = changed(RECEIPT, &format!("/{field}"), json!("not proved"));
        assert_eq!(
            check_receipt(ARTIFACT, &receipt, &vault),
            Err(VaultError::Mismatch(field))
        );
    }
}
