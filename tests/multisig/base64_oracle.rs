use scruple::multisig_qr::{base64url_decode_strict, base64url_encode};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        match base64url_decode_strict(&line.unwrap()) {
            Ok(bytes) => println!("{}", base64url_encode(&bytes)),
            Err(_) => println!("!"),
        }
    }
}
