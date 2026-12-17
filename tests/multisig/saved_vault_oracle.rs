use scruple::multisig_qr::CosignerRole;
use scruple::params::Network;
use scruple::wallet::MultisigVault;
use std::io::{self, Read};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if !args.is_empty() {
        let keys: Vec<[u8; 83]> = args.iter()
            .map(|key| hex::decode(key).unwrap().try_into().unwrap()).collect();
        let vault = MultisigVault::new_with_pools("Saved fixture".into(), 1, 27,
            vec![("Operator".into(), CosignerRole::Desktop, keys, None)], 0).unwrap();
        println!("{}", serde_json::to_string(&vault).unwrap());
        return;
    }
    let mut json = Vec::new();
    io::stdin().read_to_end(&mut json).unwrap();
    let vault: MultisigVault = serde_json::from_slice(&json).unwrap();
    vault.validate().unwrap();
    let (index, address) = {
        let desired = vault.next_receive_index & !1;
        match vault.address_bech32m_at(Network::Devnet, desired) {
            Ok(address) => (desired, address),
            Err(_) => (0, vault.address_bech32m(Network::Devnet).unwrap()),
        }
    };
    println!("{} {} {} {} {} {}", vault.address_bech32m(Network::Devnet).unwrap(),
        address, index, vault.next_receive_index, vault.next_change_index, vault.pool_size());
}
