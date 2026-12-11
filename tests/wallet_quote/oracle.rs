use scruple::types::{OutPoint, Output, Utxo};
use scruple::wallet::{KeyRecord, Wallet};
use std::io::{self, BufRead};

fn hash(i: u16) -> [u8; 32] {
    let mut hash = [0; 32];
    hash[..2].copy_from_slice(&i.to_le_bytes());
    hash
}

fn main() {
    // Synthetic ownership only. This preview must not read key material.
    let mut wallet = Wallet::default();
    wallet.keys = (0..1024)
        .map(|i| KeyRecord {
            index: None,
            address: String::new(),
            addr_hash_hex: hex::encode(hash(i)),
            pubkey_hex: String::new(),
            secret_key_hex: String::new(),
        })
        .collect();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut data = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let version = data.next().unwrap() as u8;
        let fixed = data.next().unwrap() == 1;
        let amount = data.next().unwrap();
        let fee_rate = data.next().unwrap();
        let fee_override = data.next().unwrap();
        let count = data.next().unwrap();
        let inputs: Vec<_> = (0..count)
            .map(|_| {
                let point = OutPoint {
                    height: data.next().unwrap(),
                    tx_index: data.next().unwrap() as u32,
                    out_index: data.next().unwrap() as u32,
                };
                let signer = hash(data.next().unwrap() as u16);
                let kind = data.next().unwrap() as u8;
                let value = data.next().unwrap();
                (
                    point,
                    Utxo {
                        txid: [0; 32],
                        output: Output::new(kind, signer, value),
                        is_coinbase: false,
                    },
                )
            })
            .collect();
        assert!(data.next().is_none());
        match wallet.preview_coin_control_tx(
            &inputs,
            version,
            [0x81; 32],
            fixed.then_some(amount),
            fee_rate,
            Some(fee_override),
        ) {
            Ok(q) => println!(
                "{} {} {} {} {} {} {}",
                q.exact_bytes, q.fee, q.send_amount, q.change_amount, q.change_absorbed_as_fee,
                q.input_count, q.output_count
            ),
            Err(_) => println!("error"),
        }
    }
}
