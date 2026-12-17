use scruple::crypto::generate_keypair_from_seed;
use scruple::multisig_qr::{base64url_encode, compute_integrity_tag, network_from_wire,
    network_to_wire, CosignerRole, KeySharePayload, MultisigQrError, MultisigQrMessage};
use std::io::{self, BufRead};

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("tag") => {
            for line in io::stdin().lock().lines() {
                let mut raw = hex::decode(line.unwrap()).unwrap();
                let tag = compute_integrity_tag(b'k', &raw);
                raw.extend_from_slice(&tag);
                println!("xslms1:k:{}", base64url_encode(&raw));
            }
        }
        Some("parse") => {
            for line in io::stdin().lock().lines() {
                match MultisigQrMessage::decode(&line.unwrap()) {
                    Ok(MultisigQrMessage::KeyShare(share)) =>
                        println!("{}", share.encode().unwrap()),
                    _ => println!("invalid"),
                }
            }
        }
        None => {
            for i in 0..12_u8 {
                let net = network_from_wire(i%3).unwrap();
                let (key, secret) = generate_keypair_from_seed([i+1; 32]);
                let signed = KeySharePayload::create_signed(net,
                    CosignerRole::from_wire(i%4).unwrap(), format!("Test {i} é🪶"),
                    key, &secret).unwrap();
                for j in 0..5 {
                    let mut share = signed.clone();
                    let mut expected = net;
                    match j {
                        1 => expected = network_from_wire((i+1)%3).unwrap(),
                        2 => share.cosigner_pubkey = [255; 83],
                        3 => share.pop_sig[3] ^= 1,
                        4 => {
                            share.cosigner_role = CosignerRole::from_wire((i+1)%4).unwrap();
                            share.cosigner_label = "é".repeat(16);
                        },
                        _ => {}
                    }
                    let status = match share.verify_for_network(expected) {
                        Ok(()) => 0,
                        Err(MultisigQrError::NetworkMismatch {..}) => 2,
                        Err(MultisigQrError::InvalidPublicKeyCurve) => 4,
                        Err(MultisigQrError::InvalidProofOfPossession) => 5,
                        Err(err) => panic!("{err}"),
                    };
                    println!("{} {status} {}", network_to_wire(expected), share.encode().unwrap());
                }
            }
        }
        _ => unreachable!(),
    }
}
