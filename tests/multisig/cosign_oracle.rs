use scruple::multisig_qr::{base64url_encode, compute_integrity_tag, network_to_wire, CosignRequestPayload, MultisigQrMessage};
use scruple::params::Network;
use scruple::types::{OutPoint, Output, Utxo};
use scruple::wallet::{MultisigDescriptor, PartialInput, PartialSig, PartialTx};
use std::io::{self, BufRead};

fn input(height: u64, output: Output) -> PartialInput {
    PartialInput { outpoint: OutPoint {height, tx_index: 128, out_index: 0},
        utxo: Utxo {txid:[0x11;32], output, is_coinbase: height % 2 == 0} }
}

fn sample(case: usize) -> PartialTx {
    if case == 0 {
        return PartialTx { spent_inputs: vec![input(2, Output::new_v1([3;32],20000))],
            outputs: vec![Output::new_v1([4;32],9000)], signatures:vec![], multisig_descriptors:vec![] };
    }
    let threshold = 1 + (case % 3) as u8;
    let desc = MultisigDescriptor::new(threshold, vec![[1;83],[2;83],[3;83]]).unwrap();
    let addr = desc.addr_hash().unwrap();
    let mut spent = vec![input(2,Output::new_v2(addr, 990000)),
        input(3,Output::new_v1([3;32], 21000)), input(4,Output::new_v2(addr, 990000))];
    if case == 9 || case == 10 { spent = (0..(if case == 9 { 350 } else { 380 })).map(|i| {
        let mut h = [3;32]; h[..8].copy_from_slice(&(i as u64).to_le_bytes());
        input(i as u64,Output::new_v1(h, 250000))
    }).collect(); }
    let mut signatures = vec![];
    if case % 2 == 0 && case < 9 {
        signatures.push(PartialSig { addr_hash_hex:hex::encode(addr),pubkey_hex:hex::encode([2;83]),sig_hex:hex::encode([4;176]) });
        signatures.push(PartialSig { addr_hash_hex:hex::encode([3;32]),pubkey_hex:hex::encode([9;83]),sig_hex:hex::encode([5;176]) });
    }
    let mut outputs = vec![Output::new_v1([4;32], 5870),Output::new_v2(addr, 7890)];
    if case == 7 { outputs = (0..64).map(|i|Output::new_v1([2;32],5000+i)).collect(); }
    let mut descriptors=vec![desc.clone()];
    if case % 3 == 0 { descriptors.push(desc); }
    PartialTx { spent_inputs:spent, outputs, signatures, multisig_descriptors:descriptors }
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    if mode == "inspect" || mode == "tag" {
        for line in io::stdin().lock().lines() {
            let line = line.unwrap();
            if mode == "tag" {
                let mut b=hex::decode(line).unwrap();
                let tag=compute_integrity_tag(b'p',&b);
                b.extend_from_slice(&tag);
                println!("xslms1:p:{}",base64url_encode(&b));
            } else if let Ok(MultisigQrMessage::CosignRequest(q)) = MultisigQrMessage::decode(&line) {
                let p=q.partial_tx;
                let ins=p.spent_inputs.iter().map(|i|i.utxo.output.amount).sum::<u64>();
                let outs=p.outputs.iter().map(|i|i.amount).sum::<u64>();
                let coinbase=p.spent_inputs.iter().filter(|i|i.utxo.is_coinbase).count();
                println!("{} {} {} {} {} {} {} {} {} {}",network_to_wire(q.network),
                    p.spent_inputs.len(),p.outputs.len(),p.multisig_descriptors.len(),p.signatures.len(),
                    coinbase,ins,outs,ins-outs,p.estimated_final_tx_bytes().unwrap());
            } else { println!("invalid"); }
        }
        return;
    }
    for net in [Network::Mainnet,Network::Testnet,Network::Devnet] {
        for case in 0..11 {
            if let Ok(p)=CosignRequestPayload::new(net,sample(case)) { println!("{}",p.encode().unwrap()); }
        }
    }
    assert!(sample(10).validate().is_err());
}
