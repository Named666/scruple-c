use scruple::crypto::generate_keypair_from_seed;
use scruple::multisig_qr::{CosignerRole, FinalVaultPayload, KeySharePayload,
    PairingInvite, PairingResponse, VaultCosignerEntry};
use scruple::params::Network;

fn main() {
    let keys: Vec<_> = (1..12).map(|i| generate_keypair_from_seed([i; 32])).collect();
    let session = [7; 8];
    let net = Network::Devnet;
    for i in [0, 1, 2, 3] { println!("{}", hex::encode(keys[i].0)); }
    println!("{}", PairingInvite { network: net, session_id: session, threshold: 2, total_keys: 3,
        vault_name: "Test vault".into(), initiator_role: CosignerRole::Desktop,
        initiator_label: "Test desktop".into(), initiator_pubkey: keys[0].0,
        callback_url: None, account: 9, pool_size: 3 }.encode().unwrap());
    let make = |network, id, init, k: usize, indexes: &[usize], label: &str| {
        PairingResponse::create_signed_with_pool(network, id, init, CosignerRole::Phone,
            label.into(), keys[k].0, &keys[k].1, indexes.iter().map(|i| keys[*i].0).collect())
            .unwrap().encode().unwrap()
    };
    for (network, id, initiator, k, extras, label) in [
        (net, session, &keys[0].0, 4, &[5,6][..], "\u{3000}é Phone\u{2000}"),
        (net, session, &keys[0].0, 7, &[8,9][..], ""),
        (net, session, &keys[0].0, 7, &[][..], ""),
        (net, session, &keys[0].0, 7, &[1,9][..], "local collision"),
        (net, session, &keys[0].0, 7, &[5,9][..], "remote collision"),
        (net, session, &keys[0].0, 7, &[8][..], "wrong pool"),
        (net, session, &keys[0].0, 4, &[][..], "duplicate root"),
        (net, [8;8], &keys[0].0, 7, &[8,9][..], "wrong session"),
        (Network::Testnet, session, &keys[0].0, 7, &[8,9][..], "wrong network"),
        (net, session, &keys[10].0, 7, &[8,9][..], "wrong initiator"),
    ] { println!("{}", make(network, id, initiator, k, extras, label)); }
    println!("{}", KeySharePayload::create_signed(net, CosignerRole::Phone, "".into(),
        keys[7].0, &keys[7].1).unwrap().encode().unwrap());
    let records = [(0, "Test desktop", CosignerRole::Desktop, [1,2]),
        (4, "é Phone", CosignerRole::Phone, [5,6]), (7, "Phone", CosignerRole::Phone, [8,9])];
    for (rotating, compact) in [(true,false), (true,true), (false,true)] {
        let cosigners = records.iter().map(|(i,name,role,extras)| {
            let mut c = VaultCosignerEntry::single(*role, name.to_string(), keys[*i].0);
            if rotating {
                c.extra_pubkeys = extras.iter().map(|i| keys[*i].0).collect();
                if *i == 0 && !compact { c.backup_reserve = vec![keys[3].0]; }
            }
            c
        }).collect();
        let v = FinalVaultPayload::new_with_account(net, session, 2, "Test vault".into(), 9,
            cosigners).unwrap();
        println!("{}", v.encode().unwrap());
    }
}
