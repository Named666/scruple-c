use scruple::params::Network;
use scruple::wallet::{pack_pubkey_pool_b64, MultisigCosigner, MultisigVault};
use scruple::multisig_qr::CosignerRole;
use std::collections::HashSet;

fn main() {
    for i in 0u32..1001 {
        let n = 1 + (i % 19);
        let keys: Vec<[u8; 83]> = (0..n).map(|k| [k as u8 + 1; 83]).collect();
        let receive = if i % 11 == 0 { u32::MAX } else { (i * 3) % 29 };
        let change = if i % 13 == 0 { u32::MAX } else { (i * 11) % 27 };
        let gap = if i % 17 == 0 { u32::MAX } else { i % 6 };
        let highest = match i % 9 {0 => None, 1 => Some(u32::MAX), _ => Some((i * 17) % 41)};
        let mut vault = MultisigVault {
            id: String::new(), name: "Synthetic rotating".into(), threshold: 1,
            cosigners: vec![MultisigCosigner {
                label: "fixture".into(), role: CosignerRole::Other,
                pubkey_hex: hex::encode(keys[0]), pubkey_pool_b64: Some(pack_pubkey_pool_b64(&keys)),
                backup_reserve_b64: None,
            }],
            created_at: 0, account: 0, next_receive_index: receive, next_change_index: change,
        };
        vault.id = hex::encode(vault.addr_hash().unwrap());
        vault.validate().unwrap();
        let used: HashSet<_> = (0..n).filter(|k| i % 7 == 0 || (i + k * 3) % 5 < 3)
            .map(|k| vault.addr_hash_at(k).unwrap()).collect();
        let r = vault.next_unused_receive_index(&used).unwrap();
        let c = vault.next_unused_change_index(&used).unwrap();
        let saved = (receive & !1).min(if (receive & !1) < n {u32::MAX} else {0});
        println!("{} {} {} {} {} {} {}", i, vault.scan_window_end(highest,gap), r, c,
            vault.address_bech32m_at(Network::Devnet,saved).unwrap(),
            vault.address_bech32m_at(Network::Devnet,r).unwrap(),
            vault.address_bech32m_at(Network::Devnet,c).unwrap());
    }
}
