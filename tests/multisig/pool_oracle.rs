use scruple::multisig_qr::{network_from_wire, CosignerRole};
use scruple::wallet::{
    compute_vault_backup_checksum, pack_pubkey_pool_b64, MultisigCosigner, MultisigDescriptor,
    MultisigVault,
};

fn main() {
    for i in 0..501usize {
        let n = 1 + i % 15;
        let threshold = (1 + i / 5 % n) as u8;
        let active = 1 + (i / 7) % 11;
        let mut index0 = Vec::new();
        let cosigners = (0..n)
            .map(|k| {
                let pool: Vec<[u8; 83]> = (0..active)
                    .map(|j| std::array::from_fn(|b| {
                        if b == 0 {
                            (if j == 0 { k + 1 } else { n - k }) as u8
                        } else {
                            (i * 13 + k * 11 + j * 17 + b) as u8
                        }
                    }))
                    .collect();
                let reserve: Vec<[u8; 83]> = (0..(i + k) % 5)
                    .map(|j| std::array::from_fn(|b| (i + k * 7 + j * 13 + b) as u8))
                    .collect();
                index0.push(pool[0]);
                MultisigCosigner {
                    label: format!("Public test key {k}"),
                    role: CosignerRole::Other,
                    pubkey_hex: hex::encode(pool[0]),
                    pubkey_pool_b64: Some(pack_pubkey_pool_b64(&pool)),
                    backup_reserve_b64: (!reserve.is_empty()).then(|| pack_pubkey_pool_b64(&reserve)),
                }
            })
            .collect();
        // Synthetic public byte arrays exercise structural compatibility;
        // they do not assert that these fixtures are valid SQIsign curves.
        let id = hex::encode(MultisigDescriptor::new(threshold, index0).unwrap().addr_hash().unwrap());
        let vault = MultisigVault {
            id, name: "Public test vault".into(), threshold, cosigners, created_at: 0,
            account: (i * 1234) as u32, next_receive_index: 0, next_change_index: 1,
        };
        let network = network_from_wire((i % 3) as u8).unwrap();
        let checksum = compute_vault_backup_checksum(network, &vault).unwrap();
        let address = vault.address_bech32m_at(network, (active - 1) as u32).unwrap();
        println!("{checksum} {address}");
    }
}
