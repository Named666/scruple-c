use scruple::crypto::generate_keypair_from_seed;
use scruple::multisig_qr::{CosignerRole, FinalVaultPayload, MultisigQrMessage, PairingResponse, VaultCosignerEntry};

fn main() {
    let invite = match MultisigQrMessage::decode(&std::env::args().nth(1).unwrap()).unwrap() {
        MultisigQrMessage::Invite(i) => i,
        _ => panic!("expected invite"),
    };
    assert!(invite.callback_url.is_none());
    let (key, secret) = generate_keypair_from_seed([101; 32]);
    let mut incorrect = invite.session_id;
    incorrect[0] ^= 1;
    if incorrect == [0; 8] { incorrect[1] = 2; }
    for session in [incorrect, invite.session_id] {
        let response = PairingResponse::create_signed_with_pool(
            invite.network, session, &invite.initiator_pubkey, CosignerRole::Phone, "Fixture phone".into(),
            key, &secret, Vec::new(),
        ).unwrap();
        println!("{}", response.encode().unwrap());
    }
    let final_vault = FinalVaultPayload::new_with_account(invite.network, invite.session_id,
        invite.threshold, invite.vault_name, invite.account, vec![
            VaultCosignerEntry::single(invite.initiator_role, invite.initiator_label, invite.initiator_pubkey),
            VaultCosignerEntry::single(CosignerRole::Phone, "Fixture phone".into(), key),
        ]).unwrap();
    println!("{}\n{}", final_vault.bech32m_address().unwrap(), final_vault.security_code().unwrap());
}
