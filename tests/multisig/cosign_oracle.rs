use scruple::crypto::{derive_multisig_pubkey, format_address, format_address_bech32m, generate_keypair_from_seed, sign_message};
use scruple::multisig_qr::CosignerRole;
use scruple::multisig_qr::{base64url_encode, compute_integrity_tag, encode_chunked_qr, network_to_wire, CosignRequestPayload, MultisigQrMessage};
use scruple::params::Network;
use scruple::types::{OutPoint, Output, Utxo};
use scruple::wallet::{KeyRecord, Wallet, MultisigVault, MultisigDescriptor, PartialInput, PartialSig, PartialTx};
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

fn live_descriptor() -> MultisigDescriptor {
    live_vault(0).descriptor_at(2).unwrap()
}

fn live_vault(offset: u8) -> MultisigVault {
    let keys = (1..=3).map(|i| {
        let pool = (0..=2).map(|slot| {
            if i == 1 && offset == 0 { derive_multisig_pubkey(&[7;64], 0, slot as u32) }
            else { generate_keypair_from_seed([offset + i + slot * 10;32]).0 }
        }).collect();
        (format!("Fixture {i}"), CosignerRole::Desktop, pool, None)
    }).collect();
    MultisigVault::new_with_pools("Disposable review fixture".into(), 2, 0, keys, 42).unwrap()
}

fn legacy_stored_vault() -> MultisigVault {
    let cosigners = (22..=24).map(|i| {
        let (key, _) = generate_keypair_from_seed([i; 32]);
        (format!("Stored fixture {i}"), CosignerRole::Desktop, key)
    }).collect();
    MultisigVault::new("Disposable legacy vault".into(), 2, cosigners, 42).unwrap()
}

fn stored_record(i: u8) -> KeyRecord {
    let (pubkey, secret) = generate_keypair_from_seed([i; 32]);
    let hash = scruple::crypto::address_hash_from_pubkey(&pubkey);
    KeyRecord {index:None, address:format_address(1,&hash), addr_hash_hex:hex::encode(hash),
        pubkey_hex:hex::encode(pubkey), secret_key_hex:hex::encode(secret)}
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    if mode == "encode-index-limit" {
        let descriptors: Vec<_> = (0u16..=256).map(|i| {
            let mut key = [42;83];
            key[..2].copy_from_slice(&i.to_le_bytes());
            MultisigDescriptor::new(1, vec![key]).unwrap()
        }).collect();
        let mut inputs = Vec::new();
        let mut outputs = Vec::new();
        let mut signatures = Vec::new();
        for idx in [255usize,256] {
            let d = &descriptors[idx];
            let hash = d.addr_hash().unwrap();
            inputs.push(input(idx as u64, Output::new_v2(hash, 990000)));
            outputs.push(Output::new_v2(hash, 980000));
            signatures.push(PartialSig { addr_hash_hex: hex::encode(hash), pubkey_hex: hex::encode(d.pubkeys[0]),
                sig_hex: hex::encode([12;176]) });
        }
        outputs.sort_by_key(|o| o.addr_hash);
        let tx = PartialTx { spent_inputs: inputs, outputs, signatures, multisig_descriptors: descriptors };
        println!("{}", CosignRequestPayload::new(Network::Devnet, tx).unwrap().encode().unwrap());
        return;
    }
    if mode == "fee-flags" {
        let d = live_descriptor();
        let vault = d.addr_hash().unwrap();
        for (total, external, fee) in [
            (10_000_000,10_000_000,499_999),(10_000_000,10_000_000,500_000),
            (10_000_000,10_000_000,500_001),(20_000_000,20_000_000,1_000_000),
            (30_000_000,30_000_000,1_000_001),(10_000_001,10_000_001,500_001),
            (10_000_001,10_000_001,500_000),(10_000_000,500_000,25_000),
            (10_000_000,500_000,25_001),(10_000_000,0,500_000),(10_000_000,0,500_001),
            (12_000_000,3_000_000,1_000_001),
        ] {
            let mut outputs = Vec::new();
            if external != 0 { outputs.push(Output::new_v1([44;32],external)); }
            if total > external { outputs.push(Output::new_v2(vault,total-external)); }
            let p = PartialTx { spent_inputs: vec![input(2,Output::new_v2(vault,total+fee))],
                outputs, signatures: vec![], multisig_descriptors: vec![d.clone()] };
            let summary = p.format_inspection_summary(Network::Devnet,None).unwrap();
            let warning = summary.lines().find(|s| s.contains("HIGH FEE DETECTED")).unwrap_or("");
            let absolute = warning.split("grains) ").nth(1).is_some_and(|reason| reason.contains("0.01000000 XSL"));
            let relative = warning.contains("% of spend");
            println!("{total} {external} {fee} {}", (absolute as u8) + 2 * (relative as u8));
        }
        return;
    }
    if mode == "live-frames" {
        for line in io::stdin().lock().lines() {
            for frame in encode_chunked_qr(&line.unwrap(), 64).unwrap() { println!("{frame}"); }
        }
        return;
    }
    if mode == "live-recipient" {
        println!("{}", format_address_bech32m(Network::Devnet, 1, &[44;32]));
        return;
    }
    if mode == "live-vault-address" {
        println!("{}", format_address(2, &live_descriptor().addr_hash().unwrap()));
        return;
    }
    if mode == "live-stored-wallet" || mode == "legacy-stored-wallet" {
        let vault = if mode == "live-stored-wallet" { live_vault(0) } else { legacy_stored_vault() };
        let mut args = std::env::args().skip(2);
        let path = args.next().unwrap();
        let variant = args.next().unwrap();
        let primary = stored_record(22);
        println!("{}", primary.pubkey_hex);
        println!("{}", format_address(2,&vault.addr_hash_at(0).unwrap()));
        let mut wallet = Wallet::default();
        wallet.multisig_vaults.push(vault);
        wallet.keys = match variant.as_str() {
            "exact" => vec![primary],
            "unrelated" => vec![stored_record(71)],
            "ambiguous" => vec![primary.clone(),primary],
            _ => panic!("invalid stored fixture"),
        };
        wallet.save_encrypted(std::path::Path::new(&path),"fixture").unwrap();
        return;
    }
    if mode == "check-live-stored-approval" {
        let codes: Vec<_> = io::stdin().lock().lines().map(Result::unwrap).collect();
        assert_eq!(codes.len(),2);
        let decode = |code| match MultisigQrMessage::decode(code).unwrap() {
            MultisigQrMessage::CosignRequest(q) => q.partial_tx,
            _ => panic!("not a cosign request"),
        };
        let base = decode(codes[0].as_str());
        let signed = decode(codes[1].as_str());
        let stored = stored_record(22);
        let mut rust = base.clone();
        let mut wallet = Wallet::default();
        wallet.keys.push(stored.clone());
        assert_eq!(rust.sign_with_wallet(&wallet).unwrap(),1);
        let mut verified = base;
        assert_eq!(verified.merge_signatures(&signed).unwrap(),1);
        assert_eq!(verified,signed);
        assert_eq!(signed.sighash().unwrap(),rust.sighash().unwrap());
        let (progress, keys) = signed.signature_progress_and_signers().unwrap();
        assert_eq!((progress[0].1,progress[0].2),(1,2));
        assert_eq!(signed.signatures[0].pubkey_hex,rust.signatures[0].pubkey_hex);
        assert!(keys.contains(&stored.pubkey_hex));
        println!("verified");
        return;
    }
    if mode == "live-hd-wallet" || mode == "wrong-hd-wallet" {
        let mut wallet = Wallet::default();
        wallet.master_seed_hex = Some(hex::encode(if mode == "live-hd-wallet" { [7;64] } else { [8;64] }));
        wallet.multisig_vaults.push(live_vault(0));
        let path = std::env::args().nth(2).unwrap();
        wallet.save_encrypted(std::path::Path::new(&path), "fixture").unwrap();
        return;
    }
    if mode == "live-wallet" || mode == "unrelated-wallet" {
        let vault = live_vault(if mode == "live-wallet" { 0 } else { 40 });
        println!("{}", serde_json::json!({"keys": [], "multisig_vaults": [vault]}));
        return;
    }
    if mode == "check-live-hd-approval" {
        let codes: Vec<_> = io::stdin().lock().lines().map(Result::unwrap).collect();
        assert_eq!(codes.len(),2);
        let parse = |code| match MultisigQrMessage::decode(code).unwrap() {
            MultisigQrMessage::CosignRequest(q) => q.partial_tx,
            _ => panic!("not a cosign request"),
        };
        let mut base = parse(codes[0].as_str());
        let signed = parse(codes[1].as_str());
        assert_eq!(signed.signatures.len(),1);
        assert_eq!(base.sighash().unwrap(),signed.sighash().unwrap());
        assert_eq!(base.merge_signatures(&signed).unwrap(),1);
        assert_eq!(base,signed);
        let (progress, verified) = signed.signature_progress_and_signers().unwrap();
        assert_eq!((progress[0].1,progress[0].2),(1,2));
        assert!(verified.contains(&hex::encode(derive_multisig_pubkey(&[7;64],0,2))));
        assert!(signed.finalize().is_err());
        println!("verified");
        return;
    }
    if mode == "live-return" || mode == "live-return-approved" || mode == "live-return-complete" {
        let vault = live_vault(0);
        let line = io::stdin().lock().lines().next().unwrap().unwrap();
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        let utxo: Utxo = serde_json::from_value(value["utxo"].clone()).unwrap();
        let outpoint: OutPoint = serde_json::from_value(value["outpoint"].clone()).unwrap();
        let amount = utxo.output.amount;
        let fee = amount / 200;
        let external = amount / 20;
        let change = amount - external - fee;
        let returned = vault.addr_hash_at(1).unwrap();
        assert_eq!(utxo.output.addr_hash, vault.addr_hash_at(2).unwrap());
        let mut tx = PartialTx { spent_inputs: vec![PartialInput { outpoint, utxo }],
            outputs: vec![Output::new_v1([44;32], external), Output::new_v2(returned, change)],
            signatures: vec![], multisig_descriptors: vec![vault.descriptor_at(2).unwrap()] };
        if mode != "live-return" {
            // Only an in-memory, deterministic devnet fixture. Never load an actual
            // wallet or submit a spend. Leave the 2-of-3 request incomplete.
            let mut wallet = Wallet::default();
            wallet.master_seed_hex = Some(hex::encode([7;64]));
            wallet.multisig_vaults.push(vault.clone());
            assert_eq!(tx.sign_with_wallet(&wallet).unwrap(), 1);
            let (progress, verified) = tx.signature_progress_and_signers().unwrap();
            assert_eq!((progress[0].1, progress[0].2), (1, 2));
            assert!(verified.contains(&hex::encode(derive_multisig_pubkey(&[7;64], 0, 2))));
            assert!(tx.finalize().is_err());
        }
        if mode == "live-return-complete" {
            let (key, secret) = generate_keypair_from_seed([22;32]);
            let signature = sign_message(&secret,&tx.sighash().unwrap()).unwrap();
            tx.signatures.push(PartialSig { addr_hash_hex: hex::encode(vault.addr_hash_at(2).unwrap()),
                pubkey_hex: hex::encode(key), sig_hex: hex::encode(signature) });
            let final_tx = tx.finalize().unwrap();
            println!("{}",CosignRequestPayload::new(Network::Devnet,tx).unwrap().encode().unwrap());
            println!("{}",hex::encode(final_tx.to_bytes()));
            return;
        }
        let vault_hashes = (0..vault.pool_size()).map(|i| vault.addr_hash_at(i).unwrap()).collect();
        let inspect = tx.format_inspection_summary(Network::Devnet, Some(&vault_hashes)).unwrap();
        assert!(inspect.lines().any(|line| line.contains("HIGH FEE DETECTED") && line.contains("% of spend")));
        assert!(fee <= 1_000_000 && fee <= (external + change) / 20);
        println!("{} {} {}", change, external, format_address_bech32m(Network::Devnet, 2, &returned));
        println!("{} {} {} {} {} 1 {} {} 2 {}", hex::encode(tx.txid()), hex::encode(tx.sighash().unwrap()),
            fee, tx.estimated_final_tx_bytes().unwrap(), external, hex::encode([44;32]), change, hex::encode(returned));
        println!("{}", CosignRequestPayload::new(Network::Devnet,tx).unwrap().encode().unwrap());
        return;
    }
    if mode == "live" {
        for line in io::stdin().lock().lines() {
            let value: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
            let mut utxo: Utxo = serde_json::from_value(value["utxo"].clone()).unwrap();
            let outpoint: OutPoint = serde_json::from_value(value["outpoint"].clone()).unwrap();
            let output_amount = utxo.output.amount / 2;
            match value["variant"].as_str().unwrap() {
                "txid" => utxo.txid[0] ^= 1,
                "amount" => utxo.output.amount += 1,
                "exact" | "mainnet" | "large" | "legacy" => (),
                _ => panic!("invalid fixture variant"),
            }
            let outputs = if value["variant"] == "large" {
                (0..64).map(|i| Output::new_v1([i;32], output_amount / 64)).collect::<Vec<_>>()
            } else { vec![Output::new_v1([44;32], output_amount)] };
            let fee = utxo.output.amount - outputs.iter().map(|o| o.amount).sum::<u64>();
            let multisig_descriptors = if value["variant"] == "legacy" {
                vec![legacy_stored_vault().descriptor().unwrap()]
            } else if utxo.output.addr_version == 2 { vec![live_descriptor()] } else { vec![] };
            let p = PartialTx { spent_inputs: vec![PartialInput { outpoint, utxo }],
                outputs, signatures: vec![], multisig_descriptors };
            let net = if value["variant"] == "mainnet" { Network::Mainnet } else { Network::Devnet };
            let summary = format!("{} {} {} {} {} {} {}",hex::encode(p.txid()),hex::encode(p.sighash().unwrap()),
                fee,p.estimated_final_tx_bytes().unwrap(),output_amount,1,hex::encode([44;32]));
            println!("{}\n{}", CosignRequestPayload::new(net,p).unwrap().encode().unwrap(),summary);
        }
        return;
    }
    if mode == "encode-json-max" {
        let mut q = sample(0);
        q.spent_inputs[0].outpoint = OutPoint { height: u64::MAX, tx_index: u32::MAX, out_index: u32::MAX };
        q.spent_inputs[0].utxo.txid = [255;32];
        q.spent_inputs[0].utxo.output.amount = u64::MAX;
        q.outputs[0].amount = u64::MAX - 1;
        println!("{}", CosignRequestPayload::new(Network::Devnet,q).unwrap().encode().unwrap());
        return;
    }
    if mode == "import-json" {
        for line in io::stdin().lock().lines() {
            let line = line.unwrap();
            let result = serde_json::from_str::<PartialTx>(line.trim()).ok()
                .and_then(|tx| CosignRequestPayload::new(Network::Devnet,tx).ok())
                .and_then(|req| req.encode().ok());
            println!("{}", result.as_deref().unwrap_or("invalid"));
        }
        return;
    }
    if mode == "export-pretty-json-hex" {
        for line in io::stdin().lock().lines() {
            match MultisigQrMessage::decode(&line.unwrap()) {
                Ok(MultisigQrMessage::CosignRequest(q)) =>
                    println!("{}", hex::encode(serde_json::to_vec_pretty(&q.partial_tx).unwrap())),
                _ => println!("invalid"),
            }
        }
        return;
    }
    if mode == "export-json" {
        for line in io::stdin().lock().lines() {
            let line = line.unwrap();
            if let Ok(MultisigQrMessage::CosignRequest(q)) = MultisigQrMessage::decode(&line) {
                let json = serde_json::to_string(&q.partial_tx).unwrap();
                let decoded: PartialTx = serde_json::from_str(&json).unwrap();
                assert_eq!(decoded, q.partial_tx);
                println!("{json}");
            } else { println!("invalid"); }
        }
        return;
    }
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
