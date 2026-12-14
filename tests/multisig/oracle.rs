use scruple::crypto::format_address;
use scruple::multisig_qr::{network_from_wire, vault_identity_summary};
use scruple::wallet::MultisigDescriptor;
use std::io::{self, BufRead};

fn evaluate(line: &str) -> Option<String> {
    let mut words = line.split_whitespace();
    let network = network_from_wire(words.next()?.parse().ok()?).ok()?;
    let threshold = words.next()?.parse().ok()?;
    let count: usize = words.next()?.parse().ok()?;
    let keys: Vec<String> = words.map(str::to_string).collect();
    if keys.len() != count {
        return None;
    }
    let descriptor = MultisigDescriptor::from_hex(threshold, &keys).ok()?;
    let (hash, address, code) = vault_identity_summary(network, &descriptor).ok()?;
    let legacy = format_address(2, &hash);
    Some(format!("{} {address} {code} {}", &legacy[5..], descriptor.auth_encoded_len()))
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.expect("public descriptor fixture");
        println!("{}", evaluate(&line).as_deref().unwrap_or("invalid"));
    }
}
