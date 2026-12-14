use scruple::params::Network;
use scruple::multisig_qr::CosignerRole;
use scruple::wallet::{MultisigVault, VaultBackupConfig};

fn main() {
    let keys: Vec<[u8; 83]> = std::env::args().skip(1)
        .map(|arg| hex::decode(arg).unwrap().try_into().unwrap()).collect();
    assert_eq!(keys.len(), 3);
    let vault = MultisigVault::new_with_pools(
        "Synthetic backup".into(), 1, 3,
        vec![("Fixture".into(), CosignerRole::OfflineBackup, keys[..2].to_vec(), Some(vec![keys[2]]))],
        0,
    ).unwrap();
    let cfg = VaultBackupConfig::from_vault(Network::Devnet, &vault).unwrap();
    assert_eq!(cfg.clone().into_validated_vault(Network::Devnet).unwrap(), vault);
    println!("{} {} {} {}", vault.id, cfg.security_code, cfg.checksum_hex,
        vault.address_bech32m(Network::Devnet).unwrap());
}
