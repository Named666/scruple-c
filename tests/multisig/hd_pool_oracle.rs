use bip39::Mnemonic;
use scruple::crypto::derive_multisig_pubkey_pool_cancellable;
use std::sync::atomic::AtomicBool;

fn main() {
    let seed = Mnemonic::from_entropy(&[0; 16]).unwrap().to_seed("");
    for (acct, start, count) in [(0, 0, 2), (41, 0, 5), (u32::MAX, u32::MAX-1, 5)] {
        let pk = derive_multisig_pubkey_pool_cancellable(&seed, acct, start, count,
            &AtomicBool::new(false), |_, _| {}).unwrap();
        for key in pk { println!("{}", hex::encode(key)); }
    }
}
