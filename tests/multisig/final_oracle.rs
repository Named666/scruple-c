use scruple::crypto::generate_keypair_from_seed;
use scruple::multisig_qr::{base64url_encode, compute_integrity_tag, CosignerRole, FinalVaultPayload,
    MultisigQrMessage, VaultCosignerEntry};
use scruple::params::Network;
use std::io::{self, BufRead};

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    if ["parse", "inspect", "tag"].contains(&mode.as_str()) {
        for line in io::stdin().lock().lines() {
            let line = line.unwrap();
            if mode == "tag" {
                let mut raw = hex::decode(line).unwrap();
                let tag = compute_integrity_tag(b'v', &raw);
                raw.extend_from_slice(&tag);
                println!("xslms1:v:{}", base64url_encode(&raw));
            } else if let Ok(MultisigQrMessage::FinalVault(vault)) = MultisigQrMessage::decode(&line) {
                if mode == "inspect" {
                    if vault.validate_pubkeys().is_ok() {
                        println!("{} {} {}", vault.bech32m_address().unwrap(),
                            vault.security_code().unwrap(), vault.cosigners.len()-1);
                    } else {
                        println!("invalid");
                    }
                } else {
                    println!("{}", vault.encode().unwrap());
                }
            } else {
                println!("invalid");
            }
        }
        return;
    }
    let keys: Vec<[u8; 83]> = (1..13).map(|n| generate_keypair_from_seed([n; 32]).0).collect();
    for network in [Network::Mainnet, Network::Testnet, Network::Devnet] {
        for mode in 0..4 {
            let count = mode as usize + 1;
            let rotating = mode >= 2;
            let cosigners = (0..count).map(|i| {
                let role = CosignerRole::from_wire(i as u8).unwrap();
                let mut c = VaultCosignerEntry::single(role, format!("Signer {i} 🔒"), keys[i]);
                if rotating {
                    c.extra_pubkeys = vec![keys[i+4]];
                    if i % 2 == 0 {
                        c.backup_reserve = vec![keys[i+8]];
                    }
                }
                c
            }).collect();
            let v = FinalVaultPayload::new_with_account(network, if mode == 0 { [0; 8] } else { [5; 8] },
                if count > 1 { 2 } else { 1 }, "Vault 🌐".into(), if mode == 1 { 8 } else { 0 }, cosigners)
                .unwrap();
            println!("{}", v.encode().unwrap());
        }
    }
}
