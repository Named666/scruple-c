use scruple::params::Network;
use scruple::wallet::{VaultBackupConfig, Wallet};
use std::io::{self, Read};

fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    let request: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let mut wallet: Wallet = serde_json::from_value(request["wallet"].clone()).unwrap();
    let backup: VaultBackupConfig = serde_json::from_value(request["backup"].clone()).unwrap();
    wallet.upsert_multisig_vault(backup.into_validated_vault(Network::Devnet).unwrap()).unwrap();
    println!("{}", serde_json::to_string(&wallet.multisig_vaults).unwrap());
}
