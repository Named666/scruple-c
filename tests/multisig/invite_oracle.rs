use scruple::multisig_qr::{
    base64url_encode, compute_integrity_tag, CosignerRole, MultisigQrMessage, PairingInvite,
};
use scruple::params::Network;
use std::io::{self, BufRead};

fn main() {
    if let Some(mode) = std::env::args().nth(1) {
        for line in io::stdin().lock().lines() {
            let line = line.unwrap();
            if mode == "tag" {
                let mut raw = hex::decode(line).unwrap();
                let tag = compute_integrity_tag(b'i', &raw);
                raw.extend_from_slice(&tag);
                println!("xslms1:i:{}", base64url_encode(&raw));
            } else {
                let result = match MultisigQrMessage::decode(&line) {
                    Ok(MultisigQrMessage::Invite(invite)) => invite.encode().ok(),
                    _ => None,
                };
                println!("{}", result.as_deref().unwrap_or("invalid"));
            }
        }
        return;
    }
    let names = [
        "", "Wallet snow 雪", "子🔒", "12345678901234567890123456789012",
        "123456789012345678901234567890123", "tab\t", "\x7f", "😃", "éñàö", " a ",
    ];
    let urls = [
        "", "http://10.3.4.5:1024/pair", "http://172.31.255.255:65535/pair",
        "http://192.168.1.2:8080/pair", "http://172.32.1.1:1024/pair", "http://10.03.4.5:1024/pair",
        "http://10.3.4.5:01024/pair", "http://10.3.4.5:65536/pair",
        "http://127.0.0.1:1024/pair", "https://10.3.4.5:1024/pair", "http://10.3.4.5:1023/pair",
    ];
    for i in 0usize..1001 {
        let mut session_id = [0; 8];
        if i % 47 != 0 {
            session_id[0] = i as u8;
            session_id[7] = 254;
        }
        let invite = PairingInvite {
            network: [Network::Mainnet, Network::Testnet, Network::Devnet][i % 3],
            session_id,
            threshold: (1 + i % 3) as u8,
            total_keys: (1 + i % 15) as u8,
            vault_name: names[i % 10].to_string(),
            initiator_role: CosignerRole::from_wire((i % 4) as u8).unwrap(),
            initiator_label: names[if i % 5 == 1 { 2 } else { i % 5 + 5 }].to_string(),
            initiator_pubkey: std::array::from_fn(|key| (i + key) as u8),
            callback_url: Some(urls[i % 11].to_string()),
            account: if i % 7 == 0 { u32::MAX } else if i % 7 == 1 { i as u32 } else { 0 },
            pool_size: [0, 20000, 20001, 17, 2, 1][i % 6],
        };
        println!("{}", invite.encode().as_deref().unwrap_or("invalid"));
    }
}
