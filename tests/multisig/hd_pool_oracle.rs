use bip39::Mnemonic;
use scruple::crypto::{derive_multisig_pubkey, derive_multisig_pubkey_pool_cancellable, format_address_bech32m};
use scruple::multisig_qr::CosignerRole;
use scruple::params::Network;
use scruple::wallet::{MultisigVault, Wallet};
use std::path::Path;
use std::sync::atomic::AtomicBool;

fn main() {
    let seed = Mnemonic::from_entropy(&[0; 16]).unwrap().to_seed("");
    let args: Vec<_> = std::env::args().collect();
    if args.len() == 3 {
        let primary = derive_multisig_pubkey(&seed, 41, 0);
        let wanted = derive_multisig_pubkey(&seed, 41, 2);
        let mut local: Vec<_> = (0..3).map(|i| derive_multisig_pubkey(&seed, 41, i)).collect();
        assert_eq!(local[0], primary);
        if args[1] == "wrong-slot" { local[2] = derive_multisig_pubkey(&seed, 41, 3); }
        else { assert_eq!(args[1], "owned-slot"); }
        let remote: Vec<_> = (0..3).map(|i| derive_multisig_pubkey(&seed, 42, i)).collect();
        let vault = MultisigVault::new_with_pools("Disposable HD owner fixture".into(), 2, 41,
            vec![("Local".into(), CosignerRole::Desktop, local, None),
                 ("Remote".into(), CosignerRole::Phone, remote, None)], 42).unwrap();
        let desc = vault.descriptor_at(2).unwrap();
        let mask = desc.pubkeys.iter().position(|k| *k == wanted).map_or(0u16, |i| 1u16 << i);
        let address = format_address_bech32m(Network::Devnet, 2, &desc.addr_hash().unwrap());
        let mut wallet = Wallet::default();
        wallet.master_seed_hex = Some(hex::encode(seed));
        wallet.multisig_vaults.push(vault);
        wallet.save_encrypted(Path::new(&args[2]), "fixture").unwrap();
        println!("{address} {mask}");
        return;
    }
    assert_eq!(args.len(), 1);
    for (acct, start, count) in [(0, 0, 2), (41, 0, 5), (u32::MAX, u32::MAX-1, 5)] {
        let pk = derive_multisig_pubkey_pool_cancellable(&seed, acct, start, count,
            &AtomicBool::new(false), |_, _| {}).unwrap();
        for key in pk { println!("{}", hex::encode(key)); }
    }
    for (acct, index) in [(0, 0), (41, 4), (u32::MAX, u32::MAX)] {
        println!("{}", hex::encode(derive_multisig_pubkey(&seed, acct, index)));
    }
}
