use scruple::params::Network;
use scruple::wallet::Wallet;
use std::path::Path;

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let password = std::env::var("SCRUPLE_PASSPHRASE").ok();
    let wallet = Wallet::load(Path::new(&path), password.as_deref()).unwrap();
    assert_eq!(wallet.multisig_vaults.len(), 1);
    let vault = &wallet.multisig_vaults[0];
    vault.validate().unwrap();
    println!("{}", vault.address_bech32m(Network::Devnet).unwrap());
}
