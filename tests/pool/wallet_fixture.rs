// Generate disposable, internally consistent HD wallet records for pool tests.
use scruple::wallet::Wallet;
use std::{env, path::PathBuf};

fn main() {
    let root = PathBuf::from(env::args_os().nth(1).expect("fixture directory"));
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let mut mixed = Wallet::from_mnemonic(phrase, 0).expect("fixture mnemonic");
    let mut change = mixed.clone();
    assert!(mixed.try_next_change_address().unwrap().is_change());
    assert!(!mixed.try_next_receive_address().unwrap().is_change());
    mixed.save(&root.join("change-first.json")).unwrap();
    assert!(change.try_next_change_address().unwrap().is_change());
    assert!(change.try_next_change_address().unwrap().is_change());
    change.save(&root.join("all-change.json")).unwrap();
}
