use scruple::crypto::{address_hash_from_pubkey, format_address, generate_keypair_from_seed, sign_message};
use scruple::multisig_qr::{network_to_wire, CosignRequestPayload};
use scruple::params::Network;
use scruple::types::{OutPoint, Output, Utxo};
use scruple::wallet::{MultisigDescriptor, PartialInput, PartialSig, PartialTx};

fn spent(height: u64, output: Output) -> PartialInput {
    PartialInput { outpoint: OutPoint { height, tx_index: 3, out_index: 4 },
        utxo: Utxo { txid:[height as u8;32], output, is_coinbase: height==2 } }
}

fn main() {
    let mut keys: Vec<_> = (1..7).map(|n| generate_keypair_from_seed([n;32])).collect();
    keys[..3].sort_by_key(|(k,_)| *k);
    let d = MultisigDescriptor::new(2, keys[..3].iter().map(|(k,_)| *k).collect()).unwrap();
    let multi = d.addr_hash().unwrap();
    let single = address_hash_from_pubkey(&keys[3].0);
    let second = MultisigDescriptor::new(2, [0,1,4].iter().map(|&i| keys[i].0).collect()).unwrap();
    let other = second.addr_hash().unwrap();

    for net in [Network::Mainnet, Network::Testnet, Network::Devnet] {
        for variant in 0..10 {
            let mut p = PartialTx { spent_inputs: vec![spent(2,Output::new_v2(multi,50000)),
                spent(3,Output::new_v1(single,20000)),spent(4,Output::new_v2(multi,70000))],
                outputs: vec![Output::new_v1([44;32],5870),Output::new_v2(multi,77890)],
                multisig_descriptors: vec![d.clone()], signatures: vec![] };
            if variant == 9 {
                p.spent_inputs.push(spent(5, Output::new_v2(other, 15000)));
                p.multisig_descriptors.push(second.clone());
            }
            let digest = p.sighash().unwrap();
            let sign = |index:usize, hash:[u8;32], corrupt:bool| {
                let (key, sk) = &keys[index];
                let mut sig = sign_message(sk,&digest).unwrap();
                if corrupt { sig[23] ^= 1; }
                PartialSig { addr_hash_hex:hex::encode(hash), pubkey_hex:hex::encode(key), sig_hex:hex::encode(sig) }
            };
            if variant != 0 { p.signatures.push(sign(2,multi,false)); }
            if variant >= 2 && variant != 5 { p.signatures.push(sign(1,multi,variant==3)); }
            if variant >= 3 { p.signatures.push(sign(3,single,false)); }
            if variant >= 4 { p.signatures.push(sign(0,multi,variant!=5 && variant!=8)); }
            if variant == 5 { p.signatures.push(sign(4,multi,false)); }
            if variant == 9 { p.signatures.push(sign(0,other,false)); }
            if variant == 6 { p.spent_inputs[0].utxo.txid[17] ^= 1; }
            if variant == 7 { p.outputs[0].amount += 1; }
            let tx = p.finalize().ok().map(|tx| hex::encode(tx.to_bytes())).unwrap_or("-".into());
            let progress = p.signature_progress().unwrap().into_iter()
                .map(|(address, valid, needed)| {
                    let (hash, pubkeys) = if address == format_address(1, &single) {
                        (single, vec![keys[3].0])
                    } else if address == format_address(2, &other) {
                        (other, second.pubkeys.clone())
                    } else {
                        assert_eq!(address, format_address(2, &multi));
                        (multi, d.pubkeys.clone())
                    };
                    // Keep all inputs: changing their order or contents changes
                    // the digest. Only filter signatures by their claimed owner.
                    let mut owner = p.clone();
                    owner.signatures.retain(|s| s.addr_hash_hex == hex::encode(hash));
                    let (_, eligible) = owner.signature_progress_and_signers().unwrap();
                    let mask = pubkeys.iter().enumerate().fold(0u16, |mask, (i, k)| {
                        mask | (u16::from(eligible.contains(&hex::encode(k))) << i)
                    });
                    assert_eq!(mask.count_ones() as usize, valid);
                    format!("{address},{valid},{needed},{},{mask}", pubkeys.len())
                })
                .collect::<Vec<_>>().join(" ");
            println!("{} {} {} {} {} {}", network_to_wire(net),hex::encode(p.txid()),hex::encode(p.sighash().unwrap()),tx,
                CosignRequestPayload::new(net,p).unwrap().encode().unwrap(),progress);
        }
    }
}
