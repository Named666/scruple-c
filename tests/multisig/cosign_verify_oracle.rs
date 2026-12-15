use scruple::crypto::{address_hash_from_pubkey, format_address, generate_keypair_from_seed, sign_message, verify_signature};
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

    if std::env::args().nth(1).as_deref() == Some("reviewed-sign-input") {
        let (pk, sk) = generate_keypair_from_seed([1;32]);
        for (seed, owner, stale) in [(1, multi, false), (1, multi, true), (4, single, false)] {
            let mut q = PartialTx {
                spent_inputs: vec![spent(2,Output::new_v2(multi,50000)),spent(3,Output::new_v1(single,20000))],
                outputs: vec![Output::new_v1([44;32],5870)],
                multisig_descriptors: vec![d.clone()], signatures: vec![],
            };
            let digest = q.sighash().unwrap();
            if stale {
                let mut signature = sign_message(&sk, &digest).unwrap();
                signature[23] ^= 1;
                q.signatures.push(PartialSig { addr_hash_hex: hex::encode(owner), pubkey_hex: hex::encode(pk),
                    sig_hex: hex::encode(signature) });
            }
            println!("{seed} {} {} {}",hex::encode(owner),hex::encode(digest),
                CosignRequestPayload::new(Network::Devnet,q).unwrap().encode().unwrap());
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("reviewed-sign-check") {
        use scruple::multisig_qr::MultisigQrMessage;
        use std::io::{self, BufRead};
        let mut total = 0;
        for line in io::stdin().lock().lines() {
            let line = line.unwrap();
            let mut tokens = line.split_whitespace();
            let seed: u8 = tokens.next().unwrap().parse().unwrap();
            let owner = tokens.next().unwrap();
            let digest = tokens.next().unwrap();
            let parse = |code| match MultisigQrMessage::decode(code).unwrap() {
                MultisigQrMessage::CosignRequest(q) => q.partial_tx,
                _ => panic!("expected cosign request"),
            };
            let mut old = parse(tokens.next().unwrap());
            let signed = parse(tokens.next().unwrap());
            assert!(tokens.next().is_none());
            let hash = signed.sighash().unwrap();
            assert_eq!(hex::encode(hash),digest);
            let sig = &signed.signatures[0];
            let pk = generate_keypair_from_seed([seed;32]).0;
            assert_eq!(signed.signatures.len(),1);
            assert_eq!(sig.addr_hash_hex,owner);
            assert_eq!(sig.pubkey_hex,hex::encode(pk));
            let raw = hex::decode(&sig.sig_hex).unwrap().try_into().unwrap();
            verify_signature(&pk,&hash,&raw).unwrap();
            assert_eq!(old.merge_signatures(&signed).unwrap(),1);
            assert_eq!(old,signed);
            assert_eq!(old.merge_signatures(&signed).unwrap(),0);
            total += 1;
        }
        assert_eq!(total,3);
        println!("Rust verified three C reviewed approvals: vault, stale replacement, and single-owner.");
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("merge") {
        let net = Network::Devnet;
        let template = PartialTx { spent_inputs: vec![spent(2,Output::new_v2(multi,50000)),
            spent(3,Output::new_v1(single,20000))], outputs: vec![Output::new_v1([44;32],5870)],
            multisig_descriptors: vec![d.clone()], signatures: vec![] };
        let digest = template.sighash().unwrap();
        let sign = |index: usize, hash: [u8;32], corrupt: bool| {
            let (key, secret) = &keys[index];
            let mut signature = sign_message(secret,&digest).unwrap();
            if corrupt { signature[23] ^= 1; }
            PartialSig { addr_hash_hex: hex::encode(hash), pubkey_hex: hex::encode(key),
                sig_hex: hex::encode(signature) }
        };
        let a = sign(0,multi,false);
        let a_bad = sign(0,multi,true);
        let b = sign(1,multi,false);
        let direct = sign(3,single,false);
        let unrelated = sign(4,multi,false);
        let wrong_owner = sign(1,single,false);
        let cases = [
            (vec![], vec![a.clone(),b.clone(),direct.clone()], 0, Some(3)),
            (vec![a_bad,unrelated.clone(),direct.clone()], vec![a.clone(),b.clone()], 0, Some(2)),
            (vec![a.clone(),unrelated.clone()], vec![a.clone(),wrong_owner], 0, Some(0)),
            (vec![b.clone()], vec![a.clone(),direct.clone(),unrelated], 0, Some(2)),
            (vec![], vec![sign(2,multi,true)], 0, Some(0)),
            (vec![a.clone()], vec![b.clone()], 1, None), // Same txid, different digest.
            (vec![a.clone()], vec![b.clone()], 2, None), // Different output.
            (vec![a], vec![b.clone()], 3, Some(1)),      // Keep base coinbase flag.
            (vec![], vec![b.clone()], 4, None),          // Different outpoint.
            (vec![], vec![b], 5, None),                  // Different spent amount.
        ];
        for (left,right,change,expected) in cases {
            let mut base = template.clone();
            let mut other = template.clone();
            base.signatures = left;
            other.signatures = right;
            match change {
                1 => other.spent_inputs[0].utxo.txid[9] ^= 1,
                2 => other.outputs[0].amount += 1,
                3 => other.spent_inputs[0].utxo.is_coinbase ^= true,
                4 => other.spent_inputs[0].outpoint.out_index += 1,
                5 => other.spent_inputs[0].utxo.output.amount += 1,
                _ => (),
            }
            let encode = |tx| CosignRequestPayload::new(net,tx).unwrap().encode().unwrap();
            let lhs = encode(base.clone());
            let rhs = encode(other.clone());
            assert_eq!(base.merge_signatures(&other).ok(),expected);
            if let Some(count) = expected { println!("{lhs} {rhs} {count} {}",encode(base)); }
            else { println!("{lhs} {rhs} -"); }
        }
        return;
    }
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
