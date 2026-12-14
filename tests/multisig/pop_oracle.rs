use scruple::crypto::generate_keypair_from_seed;
use scruple::multisig_qr::{
    base64url_encode, compute_integrity_tag, key_share_pop_digest, response_pop_digest, response_pop_digest_v2,
    CosignerRole, MultisigQrError, MultisigQrMessage, PairingResponse,
};
use scruple::params::Network;
use std::io::{self, BufRead};

fn proof_cases(wire: bool) {
    let (initiator, _) = generate_keypair_from_seed([1; 32]);
    let (key, sk) = generate_keypair_from_seed([2; 32]);
    let (a, _) = generate_keypair_from_seed([3; 32]);
    let (b, _) = generate_keypair_from_seed([4; 32]);
    let (other, _) = generate_keypair_from_seed([5; 32]);
    for net in [Network::Mainnet, Network::Testnet, Network::Devnet] {
        for pool in [Vec::new(), vec![a,b]] {
            let response = PairingResponse::create_signed_with_pool(
                net, [7; 8], &initiator, CosignerRole::Phone, "fixture".into(), key, &sk, pool,
            ).unwrap();
            if wire {
                println!("{}", response.encode().unwrap());
                continue;
            }
            for case in 0..10 {
                let mut p = response.clone();
                let mut expected = net;
                let mut session = p.session_id;
                let mut original_initiator = initiator;
                match case {
                    1 => expected = if net == Network::Mainnet { Network::Testnet } else { Network::Mainnet },
                    2 => session[1] ^= 32,
                    3 => original_initiator = other,
                    4 => p.pop_sig[0] ^= 1,
                    5 => p.extra_pubkeys.push(other),
                    6 => p.extra_pubkeys.reverse(),
                    7 => p.cosigner_pubkey = [255; 83],
                    8 => p.session_id = [0; 8],
                    _ => (),
                }
                let result = p.verify_for_session(expected, &session, &original_initiator);
                let status = if case == 9 { assert!(result.is_ok()); 6 } else { match result {
                    Ok(_) => 0,
                    Err(MultisigQrError::NetworkMismatch { .. }) => 2,
                    Err(MultisigQrError::SessionMismatch) => 3,
                    Err(MultisigQrError::InvalidPublicKeyCurve) => 4,
                    Err(MultisigQrError::InvalidProofOfPossession) => 5,
                    Err(MultisigQrError::InvalidParams(_)) => 1,
                    Err(e) => panic!("unexpected result: {e}"),
                }};
                use scruple::multisig_qr::network_to_wire;
                let extra = if p.extra_pubkeys.is_empty() { "-".into() }
                    else { p.extra_pubkeys.iter().map(hex::encode).collect::<String>() };
                println!("{status} {} {} {} {} {} {} {} {} {extra}", network_to_wire(p.network),
                    network_to_wire(expected), u8::from(case == 9), hex::encode(p.session_id),
                    hex::encode(session), hex::encode(original_initiator), hex::encode(p.cosigner_pubkey),
                    hex::encode(p.pop_sig));
            }
        }
    }
}

fn main() {
    if let Some(mode) = std::env::args().nth(1) {
        match mode.as_str() {
            "wire" => proof_cases(true),
            "verify" => proof_cases(false),
            "decode" | "tag" => {
                for line in io::stdin().lock().lines() {
                    let line = line.unwrap();
                    if mode == "tag" {
                        let mut decoded = hex::decode(line).unwrap();
                        let tag = compute_integrity_tag(b'r', &decoded);
                        decoded.extend_from_slice(&tag);
                        println!("xslms1:r:{}", base64url_encode(&decoded));
                    } else {
                        let canonical = match MultisigQrMessage::decode(&line) {
                            Ok(MultisigQrMessage::Response(response)) => response.encode().ok(),
                            _ => None,
                        };
                        println!("{}", canonical.as_deref().unwrap_or("invalid"));
                    }
                }
            }
            _ => panic!("unknown fixture mode"),
        }
        return;
    }
    let networks = [Network::Mainnet, Network::Testnet, Network::Devnet];
    let extra: Vec<[u8; 83]> = (0..19999).map(|key| {
        std::array::from_fn(|byte| (key * 84 + byte) as u8)
    }).collect();
    for fixture in 0usize..1024 {
        let network = networks[fixture % 3];
        let session = [fixture as u8; 8];
        let initiator = [(fixture * 3) as u8; 83];
        let cosigner = [(fixture * 5) as u8; 83];
        let count = if fixture == 1023 { 19999 } else { fixture % 9 };
        let digest = if count == 0 {
            response_pop_digest(network, &session, &initiator, &cosigner)
        } else {
            response_pop_digest_v2(network, &session, &initiator, &cosigner, &extra[..count])
        };
        let key = key_share_pop_digest(network, &cosigner);
        println!("{} {}", hex::encode(digest), hex::encode(key));
    }
}
