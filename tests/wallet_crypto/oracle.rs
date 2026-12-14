// Rust test oracle only. Build as an example of the pinned upstream Scruple
// package, preserving its Cargo.lock. This creates a keyless synthetic Wallet.
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{aead::{Aead, Payload}, ChaCha20Poly1305, KeyInit};
use scruple::wallet::Wallet;
use std::{env, fs, path::Path};
use zeroize::Zeroizing;

const PASS: &str = "scruple-wallet-test-π\0fixture";

fn main() {
    let args: Vec<_> = env::args().collect();
    let path = Path::new(&args[2]);
    let wallet = Wallet::default();
    let expected = serde_json::to_vec(&wallet).unwrap();
    match args[1].as_str() {
        "vault-fixture" => {
            // Only the synthetic keyless public-vault wallet supplied by the test.
            let fixture = Wallet::load(Path::new(&args[3]), None).unwrap();
            fixture.save_encrypted(path, "scruple-cosign-fixture-only").unwrap();
        }
        "make" => {
            wallet.save_encrypted(path, PASS).unwrap();
            // The synthetic fixture has no keys, seeds, or wallet addresses.
            println!("{}", hex::encode(expected));
        }
        "advanced" => {
            // Exercise the pinned Rust loader's variable costs and preservation
            // of original hex case when building AAD.
            let lanes = 3;
            let memory = 77;
            let time = 2;
            let salt = [0xab; 16];
            let nonce = [0xcd; 12];
            let salt_hex = hex::encode_upper(salt);
            let params = Params::new(memory, time, lanes, Some(32)).unwrap();
            let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            let mut key = Zeroizing::new([0; 32]);
            argon.hash_password_into(PASS.as_bytes(), &salt, key.as_mut()).unwrap();
            let aad = format!("scruple-wallet-v1:argon2id:{memory}:{time}:{lanes}:{salt_hex}");
            let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref()).unwrap();
            let ciphertext = cipher.encrypt((&nonce).into(), Payload {
                msg: &expected, aad: aad.as_bytes()
            }).unwrap();
            let envelope = serde_json::json!({
                "version": 1, "encrypted": true, "kdf": "argon2id",
                "kdf_m_cost": memory, "kdf_t_cost": time, "kdf_p_cost": lanes,
                "salt_hex": salt_hex, "nonce_hex": hex::encode_upper(nonce),
                "ciphertext_hex": hex::encode(ciphertext)
            });
            fs::write(path, serde_json::to_vec(&envelope).unwrap()).unwrap();
            let loaded = Wallet::load_encrypted(path, PASS).unwrap();
            assert_eq!(expected, serde_json::to_vec(&loaded).unwrap());
            println!("{}", hex::encode(expected));
        }
        "check" => {
            let loaded = Wallet::load_encrypted(path, PASS).unwrap();
            assert_eq!(expected, serde_json::to_vec(&loaded).unwrap());
        }
        _ => panic!("expected make, advanced, or check"),
    }
}
