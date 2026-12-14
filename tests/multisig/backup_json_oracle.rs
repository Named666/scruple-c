use scruple::multisig_qr::CosignerRole;
use scruple::params::Network;
use scruple::wallet::{MultisigVault, VaultBackupConfig};
use std::io::{self, Read};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() == 1 || (args.len() == 2 && ["export", "addresses"].contains(&args[1].as_str())) {
        let mut json = String::new();
        io::stdin().read_to_string(&mut json).unwrap();
        let network = match args[0].as_str() {
            "0" => Network::Mainnet,
            "1" => Network::Testnet,
            "2" => Network::Devnet,
            _ => panic!("unexpected network"),
        };
        if args.len() == 2 && args[1] == "addresses" {
            let vault: MultisigVault = serde_json::from_str(&json).unwrap();
            for idx in 0..vault.pool_size() {
                println!("{} {}", hex::encode(vault.addr_hash_at(idx).unwrap()),
                         vault.address_bech32m_at(network, idx).unwrap());
            }
            return;
        }
        if args.len() == 2 {
            let result = serde_json::from_str::<MultisigVault>(&json).ok()
                .and_then(|vault| VaultBackupConfig::from_vault(network, &vault).ok())
                .and_then(|cfg| cfg.to_json_pretty().ok());
            println!("{}", result.as_deref().unwrap_or("invalid"));
            return;
        }
        match VaultBackupConfig::from_json(&json).and_then(|cfg| cfg.into_validated_vault(network)) {
            Ok(vault) => println!("{} {} {} {} {} {}",
                vault.address_bech32m(network).unwrap(), vault.security_code(network).unwrap(),
                vault.threshold, vault.cosigners.len(), vault.account, vault.pool_size()),
            Err(_) => println!("invalid"),
        }
        return;
    }
    assert_eq!(args.len(), 4);
    let keys: Vec<[u8; 83]> = args[1..].iter()
        .map(|key| hex::decode(key).unwrap().try_into().unwrap()).collect();
    let (account, active, reserve) = if args[0] == "legacy" {
        (0, keys[..1].to_vec(), None)
    } else if args[0] == "rotate_three" {
        (23, keys.clone(), None)
    } else {
        (23, keys[..2].to_vec(), Some(keys[2..].to_vec()))
    };
    let vault = if args[0] == "two" {
        MultisigVault::new("Two signers".into(), 2, vec![
            ("Desktop".into(), CosignerRole::Desktop, keys[0]),
            ("Phone".into(), CosignerRole::Phone, keys[1]),
        ], 42).unwrap()
    } else {
        MultisigVault::new_with_pools("Synthetic".into(), 1, account,
            vec![("Paper".into(), CosignerRole::OfflineBackup, active, reserve)], 42).unwrap()
    };
    let config = VaultBackupConfig::from_vault(Network::Devnet, &vault).unwrap();
    println!("{}", config.to_json_pretty().unwrap());
}
