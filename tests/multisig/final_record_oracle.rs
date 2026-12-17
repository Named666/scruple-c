use scruple::crypto::generate_keypair_from_seed;
use scruple::multisig_qr::{CosignerRole, FinalVaultPayload, VaultCosignerEntry};
use scruple::params::Network;
use scruple::wallet::MultisigVault;

fn main() {
    let keys: Vec<_> = (1..13).map(|n| generate_keypair_from_seed([n; 32]).0).collect();
    for network in [Network::Mainnet, Network::Testnet, Network::Devnet] {
        for variant in 0..4 {
            let count = variant + 1;
            let name = match variant {
                0 => "\u{3000} ",
                1 => "  Vault \"quote\" \\ 🌐  ",
                2 => "",
                _ => "Rotating draft",
            };
            let cosigners = (0..count).map(|i| {
                let role = CosignerRole::from_wire(i as u8).unwrap();
                let text = if i % 2 == 0 { "\u{3000} " } else { "  É\" \\ 🪶  " };
                let mut c = VaultCosignerEntry::single(role, text.into(), keys[i]);
                if variant >= 2 {
                    c.extra_pubkeys = vec![keys[i+4]];
                    if i % 2 == 0 { c.backup_reserve = vec![keys[i+8]]; }
                }
                c
            }).collect();
            let v = FinalVaultPayload::new_with_account(network, [6;8], if count > 1 {2} else {1},
                name.into(), if variant % 2 == 0 {0} else {u32::MAX}, cosigners).unwrap();
            let timestamp = [0, 147, 1_700_000_000, u64::MAX][variant];
            let record = MultisigVault::from_final_payload(&v, timestamp).unwrap();
            println!("{timestamp}\n{}\n{}", v.encode().unwrap(), serde_json::to_string(&record).unwrap());
        }
    }
}
