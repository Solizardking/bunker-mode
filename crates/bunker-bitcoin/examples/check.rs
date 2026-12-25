//! `cargo run -p bunker-bitcoin --example check -- vault.bitcoin.json vault.proof.json`
use bunker_bitcoin::{check_artifact, check_receipt};
use std::{env, error::Error, fs};

fn main() -> Result<(), Box<dyn Error>> {
    let paths: Vec<String> = env::args().skip(1).collect();
    let [artifact, receipt] = paths.as_slice() else {
        return Err("usage: check ARTIFACT RECEIPT".into());
    };
    let (artifact, receipt) = (fs::read_to_string(artifact)?, fs::read_to_string(receipt)?);
    let vault = check_artifact(&artifact)?;
    check_receipt(&artifact, &receipt, &vault)?;
    println!("Matches: the script and address rebuilt from the two public keys are the ones in both files.");
    println!("Regtest address: {}", vault.regtest_address());
    println!(
        "The owner can spend now. The backup can spend {} blocks after the coin confirms.",
        vault.backup_can_spend_from(0)
    );
    println!(
        "Not post-quantum, unaudited, and not for real coins. The proof itself was not rerun."
    );
    Ok(())
}
