use scruple::multisig_qr::{encode_chunked_qr, ChunkedQrAssembler, MultisigQrError};
use std::io::{self, BufRead};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut assembler = ChunkedQrAssembler::new();
    for raw in io::stdin().lock().lines() {
        let Ok(bytes) = hex::decode(raw.unwrap()) else { println!("invalid"); continue; };
        let Ok(value) = String::from_utf8(bytes) else { println!("invalid"); continue; };
        if args[0] == "emit" {
            match encode_chunked_qr(&value, args[1].parse().unwrap()) {
                Ok(frames) => for frame in frames { println!("{}", hex::encode(frame)); },
                Err(_) => println!("invalid"),
            }
        } else {
            match assembler.feed(&value) {
                Ok(progress) => println!("{} {} {} {}", hex::encode(progress.transfer_id),
                    progress.received, progress.total, progress.completed.as_deref()
                        .map(hex::encode).unwrap_or_else(|| "-".to_owned())),
                Err(MultisigQrError::IntegrityTagMismatch) => println!("integrity"),
                Err(_) => println!("invalid"),
            }
        }
    }
}
