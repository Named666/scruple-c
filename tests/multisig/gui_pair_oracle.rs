use bip39::Mnemonic;
use scruple::crypto::{derive_multisig_pubkey, generate_keypair_from_seed};
use scruple::multisig_qr::{encode_chunked_qr, DEFAULT_QR_CHUNK_CHARS, MAX_SINGLE_QR_CHARS};
use scruple::multisig_qr::{CosignerRole, FinalVaultPayload, KeySharePayload, MultisigQrMessage, PairingResponse, VaultCosignerEntry};

fn main() {
    let arg = std::env::args().nth(1).unwrap();
    if arg == "read" {
        let path = std::env::args().nth(2).unwrap();
        let wallet = scruple::wallet::Wallet::load(std::path::Path::new(&path), Some("fixture")).unwrap();
        assert_eq!(wallet.multisig_vaults.len(), 1);
        let vault = &wallet.multisig_vaults[0];
        assert_eq!(vault.next_receive_index, 0);
        assert_eq!(vault.next_change_index, 1);
        vault.validate().unwrap();
        println!("{}", vault.address_bech32m(scruple::params::Network::Devnet).unwrap());
        return;
    }
    let invite = match MultisigQrMessage::decode(&arg).unwrap() {
        MultisigQrMessage::Invite(i) => i,
        _ => panic!("expected invite"),
    };
    assert!(invite.callback_url.is_none());
    let mode = std::env::args().nth(2);
    let rotating = mode.as_deref() == Some("rotating");
    let raw = mode.as_deref() == Some("paper-hex");
    let paper = raw || mode.as_deref() == Some("paper");
    let seed = Mnemonic::from_entropy(&[0; 16]).unwrap().to_seed("");
    assert_eq!(invite.initiator_pubkey, derive_multisig_pubkey(&seed, invite.account, 0));
    let remote_extra: Vec<_> = if rotating {
        (1..invite.pool_size).map(|i| generate_keypair_from_seed([i as u8+101; 32]).0).collect()
    } else { Vec::new() };
    let (key, secret) = generate_keypair_from_seed([101; 32]);
    let mut incorrect = invite.session_id;
    incorrect[0] ^= 1;
    if incorrect == [0; 8] { incorrect[1] = 2; }
    if raw {
        let invalid = [255; scruple::crypto::PK_LEN];
        assert!(scruple::crypto::validate_public_key_curve(&invalid).is_err());
        scruple::crypto::validate_public_key_curve(&key).unwrap();
        println!("{}\n{}", hex::encode(invalid), hex::encode_upper(key));
    } else if paper {
        for net in [scruple::params::Network::Testnet, invite.network] {
            let share = KeySharePayload::create_signed(net, CosignerRole::Phone,
                "Untrusted label".into(), key, &secret).unwrap();
            println!("{}", share.encode().unwrap());
        }
    } else {
        for session in [incorrect, invite.session_id] {
            let response = PairingResponse::create_signed_with_pool(
                invite.network, session, &invite.initiator_pubkey, CosignerRole::Phone, "Fixture phone".into(),
                key, &secret, remote_extra.clone(),
            ).unwrap();
            println!("{}", response.encode().unwrap());
        }
    }
    let mut local = VaultCosignerEntry::single(invite.initiator_role,
        invite.initiator_label, invite.initiator_pubkey);
    let mut remote = if paper {
        VaultCosignerEntry::single(CosignerRole::OfflineBackup, "Paper Backup".into(), key)
    } else {
        VaultCosignerEntry::single(CosignerRole::Phone, "Fixture phone".into(), key)
    };
    if rotating {
        local.extra_pubkeys = (1..invite.pool_size)
            .map(|i| derive_multisig_pubkey(&seed, invite.account, i as u32)).collect();
        remote.extra_pubkeys = remote_extra;
    }
    let final_vault = FinalVaultPayload::new_with_account(invite.network, invite.session_id,
        invite.threshold, invite.vault_name, invite.account, vec![local, remote]).unwrap();
    println!("{}\n{}", final_vault.bech32m_address().unwrap(), final_vault.security_code().unwrap());
    let payload = final_vault.encode().unwrap();
    println!("{payload}");
    if payload.len() <= MAX_SINGLE_QR_CHARS { println!("{payload}"); }
    else {
        for frame in encode_chunked_qr(&payload, DEFAULT_QR_CHUNK_CHARS).unwrap() {
            println!("{frame}");
        }
    }
}
