use scruple::{
    chain::{genesis_block, ChainState},
    codec::{CodecError, Decoder},
    params::{Network, NetworkParams},
    pow::{bits_to_target, genesis_randomx_seed, next_target_bits, randomx_seed_height, target_to_bits, work_from_bits, RandomXEngine, U256},
    types::{Block, BlockHeader, OutPoint, Output, Transaction, TxAuth, Utxo},
};
use std::io::{self, BufRead};

fn describe(error: CodecError) -> String {
    match error {
        CodecError::UnexpectedEof => "eof",
        CodecError::NonCanonicalVarint => "noncanonical",
        CodecError::VarintOverflow => "overflow",
        CodecError::TrailingBytes(_) => "trailing",
        CodecError::OutOfBounds(_) => "bounds",
    }
    .to_string()
}

fn run(rx: &mut RandomXEngine, mode: &str, input: &str) -> Result<String, CodecError> {
    if mode == "invalid_version_block" {
        let mut chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let (mut block, seed, _) = chain.build_block_template([0x11; 32]);
        let invalid_version = block.header.version.wrapping_add(1);
        block.header.version = invalid_version;
        while !rx.verify_header(seed, &block.header).unwrap() {
            block.header.nonce = block.header.nonce.wrapping_add(1);
        }
        match chain.add_block(block.clone(), rx) {
            Err(scruple::chain::ChainError::BadVersion(actual)) if actual == invalid_version => {}
            Err(error) => panic!("invalid-version fixture rejected for wrong Rust reason: {error}"),
            Ok(_) => panic!("Rust accepted an invalid-version block"),
        }
        return Ok(format!("bad-version {} {}", invalid_version, hex::encode(block.to_bytes())));
    }
    if mode == "headers_devnet" {
        let mut chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let mut snapshots = Vec::new();
        for action in input.split(';') {
            let (kind, raw) = action.split_once(':').unwrap();
            let bytes = hex::decode(raw).unwrap();
            if kind == "header" {
                let mut decoder = Decoder::new(&bytes);
                let header = BlockHeader::decode(&mut decoder)?;
                decoder.ensure_eof()?;
                chain.add_header(header, rx).unwrap();
            } else {
                assert_eq!(kind, "submit");
                chain.add_block(Block::from_bytes(&bytes)?, rx).unwrap();
            }
            let missing = chain.missing_blocks_on_best_header_chain(64).iter()
                .map(hex::encode).collect::<Vec<_>>().join(",");
            snapshots.push(format!("{},{}:{},{}:{}", chain.header_height(),
                hex::encode(chain.best_header_hash()), chain.height(), hex::encode(chain.tip_hash()), missing));
        }
        return Ok(snapshots.join(";"));
    }
    if matches!(mode, "rbf_policy_fixture" | "dsproof_fixture" | "rbf_network_fixture") {
        use scruple::crypto::{address_hash_from_pubkey, generate_keypair_from_seed, multisig_address_hash, sign_message};
        use scruple::types::{rbf_shrink_sighash, DoubleSpendProof, RbfShrinkProof, TxBump};
        let (sender, sender_secret) = generate_keypair_from_seed([0x42; 32]);
        let (recipient, recipient_secret) = generate_keypair_from_seed([0x43; 32]);
        let sender_hash = address_hash_from_pubkey(&sender);
        let multisig = matches!(input, "multisig_authorized" | "multisig_forged");
        let cosigners = if multisig {
            let mut keys = vec![generate_keypair_from_seed([0x44; 32]),
                                generate_keypair_from_seed([0x45; 32]),
                                generate_keypair_from_seed([0x46; 32])];
            keys.sort_by_key(|(public, _)| *public);
            keys
        } else { Vec::new() };
        let public_keys: Vec<_> = cosigners.iter().map(|(public, _)| *public).collect();
        let recipient_hash = if multisig { multisig_address_hash(2, &public_keys).unwrap() }
                             else { address_hash_from_pubkey(&recipient) };
        let pay = |amount| Output::new(if multisig { 2 } else { 1 }, recipient_hash, amount);
        let mut chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        for _ in 0..3 { chain.mine_one_block(sender_hash, rx).expect("fund fixture wallet"); }
        let point = |height| OutPoint { height, tx_index: 0, out_index: 0 };
        let coins: Vec<Utxo> = [1, 2].into_iter().map(|h| chain.get_utxo(&point(h)).unwrap()).collect();
        let signed = |inputs: Vec<OutPoint>, outputs: Vec<Output>, spent: &[Utxo]| {
            let mut tx = Transaction { coinbase_height: None, inputs, outputs, auth: Vec::new() };
            tx.outputs.sort();
            let sig = sign_message(&sender_secret, &tx.sighash(spent)).unwrap();
            tx.auth.push(TxAuth::SingleSig { pubkey: sender.clone(), sig });
            tx
        };
        let old_value = 99_990_000u64;
        let pressure = matches!(input, "capacity_pressure" | "capacity_missing_priority");
        let multi = pressure || matches!(input, "absolute" | "multiset" | "multi_authorized" |
                                           "multi_forged" | "mixed_priority");
        let old = signed(vec![point(1)], vec![pay(old_value)], &coins[..1]);
        let second = signed(vec![point(2)], vec![pay(if pressure { 99_700_000 } else { old_value })],
                            &coins[1..]);
        let old_id = old.txid();
        let second_id = second.txid();
        let (inputs, outputs, spent) = if input == "absolute" {
            (vec![point(1), point(2)], vec![pay(199_986_000)], &coins[..])
        } else if matches!(input, "multiset" | "multi_authorized" | "multi_forged") {
            (vec![point(1), point(2)],
             vec![pay(old_value),
                  Output::new_v1(sender_hash, 99_950_000)], &coins[..])
        } else if input == "mixed_priority" {
            (vec![point(1), point(2)], vec![Output::new_v1(sender_hash, 199_950_000)], &coins[..])
        } else if pressure {
            (vec![point(1)], vec![pay(49_975_000), Output::new_v1(sender_hash, 49_975_000)], &coins[..1])
        } else if matches!(input, "preserved" | "capacity") {
            (vec![point(1), point(2)],
             vec![pay(old_value),
                  Output::new_v1(sender_hash, 99_950_000)], &coins[..])
        } else {
            let value = if input == "below_relay" { 99_999_999 }
                        else if input == "rate" { 99_989_999 } else { 99_950_000 };
            (vec![point(1)], vec![pay(value)], &coins[..1])
        };
        let tx = signed(inputs, outputs, spent);
        let proof_id = if matches!(input, "wrong_old" | "multi_authorized" | "multi_forged") { second_id } else { old_id };
        let proof = || {
            let digest_id = if matches!(input, "forged" | "multi_forged" | "mixed_priority" | "capacity_pressure") { [0x45; 32] } else { tx.txid() };
            let message = rbf_shrink_sighash(&proof_id, &digest_id);
            if multisig {
                let a = sign_message(&cosigners[0].1, &message).unwrap();
                let invalid = rbf_shrink_sighash(&proof_id, &[0x46; 32]);
                let b = sign_message(&cosigners[2].1,
                                     if input == "multisig_forged" { &invalid } else { &message }).unwrap();
                return RbfShrinkProof { old_txid: proof_id,
                    auth: TxAuth::multisig(2, public_keys.clone(), vec![(0, a), (2, b)]) };
            }
            let (key, secret) = if input == "wrong_owner" {
                (sender.clone(), &sender_secret)
            } else {
                (recipient.clone(), &recipient_secret)
            };
            RbfShrinkProof { old_txid: proof_id, auth: TxAuth::SingleSig {
                pubkey: key, sig: sign_message(secret, &message).unwrap(),
            } }
        };
        let shrink_proofs = if matches!(input, "missing" | "preserved" | "capacity" | "capacity_missing_priority") {
            vec![]
        } else { vec![proof()] };
        let bump = TxBump { tx, shrink_proofs };
        if input != "no_conflict" {
            chain.add_to_mempool(old.clone()).expect("initial spend");
        }
        if multi {
            chain.add_to_mempool(second.clone()).expect("second initial spend");
        }
        if mode == "dsproof_fixture" {
            let mut conflicting_tx = if matches!(input, "same" | "superseded") {
                old.clone()
            } else { bump.tx.clone() };
            if input == "forged_sig" {
                let sig = sign_message(&sender_secret, &[0x88; 32]).unwrap();
                conflicting_tx.auth[0] = TxAuth::SingleSig { pubkey: sender, sig };
            }
            if input == "dead" { chain.mine_one_block(sender_hash, rx).expect("consume old input"); }
            let original_txid = if input == "wrong" { [0xa5; 32] }
                                else if input == "superseded" {
                                    chain.add_rbf_bump(bump.clone()).expect("valid fee replacement").0
                                } else { old_id };
            let proof = DoubleSpendProof { original_txid, conflicting_tx,
                outpoint: point(if input == "unbound" { 2 } else { 1 }) };
            let expected = match chain.add_dsproof(proof.clone()) {
                Ok(true) => {
                    assert!(chain.has_dsproof_for_tx(&original_txid));
                    assert!(!chain.add_dsproof(proof.clone()).unwrap());
                    "accept"
                }
                Ok(false) => "ignore",
                Err(_) => "reject",
            };
            let first = if input == "no_conflict" { "-".into() } else { hex::encode(old.to_bytes()) };
            let replacement = if input == "superseded" { hex::encode(bump.to_bytes()) } else { "-".into() };
            return Ok(format!("{} {} {} {} {} {} {}", expected, hex::encode(sender_hash),
                hex::encode(coins[0].txid), hex::encode(coins[1].txid), first, replacement,
                hex::encode(proof.to_bytes())));
        }
        if input == "capacity" || pressure {
            chain.set_max_mempool_bytes(chain.mempool_bytes());
        }
        let expected = match chain.add_rbf_bump(bump.clone()) {
            Ok((_, fee, replaced)) => {
                for id in &replaced { assert!(!chain.mempool_contains(id)); }
                format!("accept:{}:{}", fee, replaced.len())
            }
            Err(err) => {
                assert!(chain.mempool_contains(&old_id));
                if multi { assert!(chain.mempool_contains(&second_id)); }
                let message = err.to_string();
                let reason = if matches!(err, scruple::chain::ChainError::MempoolFull) { "capacity" }
                    else if message.contains("fee rate too low") { "rate" }
                    else if message.contains("transaction fee too low") { "absolute" }
                    else if message.contains("owner shrink proof") { "owner" }
                    else if message.contains("SQIsign") { "signature" }
                    else { panic!("unexpected Rust rejection: {message}") };
                format!("reject:{reason}")
            }
        };
        let initial = if multi { format!("{},{}", hex::encode(old.to_bytes()), hex::encode(second.to_bytes())) }
            else if input == "no_conflict" { "-".into() } else { hex::encode(old.to_bytes()) };
        let mut warnings = chain.dsproofs();
        warnings.sort_by_key(|proof| proof.outpoint.height);
        if mode == "rbf_network_fixture" {
            let blocks: Vec<_> = (1..=3).map(|h| hex::encode(chain.get_block_by_height(h)
                .unwrap().to_bytes())).collect();
            let alerts: Vec<_> = warnings.iter().map(|proof| hex::encode(proof.to_bytes())).collect();
            return Ok(format!("{} {} {} {} {} {} {} {}", hex::encode(chain.tip_hash()),
                blocks.join(","), hex::encode(old_id), hex::encode(second_id),
                hex::encode(bump.tx.txid()), initial,
                hex::encode(bump.to_bytes()), alerts.join(",")));
        }
        let heights = warnings.iter().map(|proof| proof.outpoint.height.to_string())
            .collect::<Vec<_>>().join(",");
        let expected = format!("{expected}:{}", if heights.is_empty() { "-" } else { &heights });
        return Ok(format!("{} {} {} {} {} {}", expected, hex::encode(sender_hash), hex::encode(coins[0].txid),
            hex::encode(coins[1].txid), initial, hex::encode(bump.to_bytes())));
    }
    if mode == "rbf_signed_fixture" {
        use scruple::crypto::{address_hash_from_pubkey, generate_keypair_from_seed, sign_message};
        use scruple::types::{rbf_shrink_sighash, RbfShrinkProof, TxBump};

        let (sender, sender_secret) = generate_keypair_from_seed([0x42; 32]);
        let (recipient, recipient_secret) = generate_keypair_from_seed([0x43; 32]);
        let received_by = address_hash_from_pubkey(&recipient);
        let consumed = Utxo {
            txid: [0x55; 32],
            output: Output::new_v1(address_hash_from_pubkey(&sender), 50_000),
            is_coinbase: false,
        };
        let signed = |amount| {
            let mut tx = Transaction {
                coinbase_height: None,
                inputs: vec![OutPoint { height: 1, tx_index: 0, out_index: 0 }],
                outputs: vec![Output::new_v1(received_by, amount)],
                auth: Vec::new(),
            };
            let sig = sign_message(&sender_secret, &tx.sighash(std::slice::from_ref(&consumed)))
                .expect("sign replacement spend");
            tx.auth.push(TxAuth::SingleSig { pubkey: sender.clone(), sig });
            tx
        };
        let old = signed(45_000);
        let tx = signed(35_000);
        let old_txid = old.txid();
        let sig = sign_message(&recipient_secret, &rbf_shrink_sighash(&old_txid, &tx.txid()))
            .expect("sign recipient authorization");
        let bump = TxBump { tx, shrink_proofs: vec![RbfShrinkProof {
            old_txid, auth: TxAuth::SingleSig { pubkey: recipient, sig }
        }] };
        return Ok(format!("{} {}", hex::encode(old.to_bytes()), hex::encode(bump.to_bytes())));
    }
    if mode == "mempool_fixture" {
        use std::collections::HashMap;
        let (amount_in, amount_out, output_count, coinbase, found) = match input {
            "valid" => (20_000u64, 10_000u64, 1usize, false, true),
            "low_fee" => (10_001, 10_000, 1, false, true),
            "dust" => (20_000, 4_999, 1, false, true),
            "zero" => (20_000, 0, 1, false, true),
            "too_many_outputs" => (500_000, 5_000, 65, false, true),
            "missing_utxo" => (20_000, 10_000, 1, false, false),
            "immature_coinbase" => (20_000, 10_000, 1, true, true),
            _ => panic!("unknown mempool fixture"),
        };
        let (pubkey, secret) = scruple::crypto::generate_keypair_from_seed([0x42; 32]);
        let owner = scruple::crypto::address_hash_from_pubkey(&pubkey);
        let point = OutPoint { height: 1, tx_index: 0, out_index: 0 };
        let spent = Utxo { txid: [0x55; 32], output: Output::new_v1(owner, amount_in),
                           is_coinbase: coinbase };
        let mut tx = Transaction { coinbase_height: None, inputs: vec![point],
            outputs: vec![Output::new_v1([0x77; 32], amount_out); output_count], auth: Vec::new() };
        let sig = scruple::crypto::sign_message(&secret, &tx.sighash(&[spent.clone()]))
            .expect("fixture signing");
        tx.auth.push(TxAuth::SingleSig { pubkey, sig });
        let mut utxos = HashMap::new();
        if found { utxos.insert(point, spent); }
        let valid = ChainState::validate_tx(&NetworkParams::for_network(Network::Devnet),
            &tx, &utxos, 2).is_ok();
        return Ok(format!("{} {} {} {} {} {}", amount_in, coinbase as u8, found as u8,
            hex::encode(owner), valid as u8, hex::encode(tx.to_bytes())));
    }
    if mode == "sqi_key_fixture" {
        let n = input.parse::<u8>().unwrap();
        let (pk, _) = scruple::crypto::generate_keypair_from_seed([n; 32]);
        return Ok(hex::encode(pk));
    }
    if mode == "sqi_curve_fixture" {
        use sqisign_rs::{Level1, PublicKey};
        use sqisign_verify::ec::basis::ec_curve_to_basis_2f_from_hint;
        let n = input.parse::<u8>().unwrap();
        let (pk, _) = scruple::crypto::generate_keypair_from_seed([n; 32]);
        let key = PublicKey::<Level1>::from_bytes(&pk).unwrap();
        let mut curve = key.inner().curve.clone();
        let basis = ec_curve_to_basis_2f_from_hint(&mut curve, 198, pk[82]).unwrap();
        let mut out = curve.a.encode().to_vec();
        for p in [&basis.p, &basis.q, &basis.pmq] {
            out.extend_from_slice(&p.x.encode());
            out.extend_from_slice(&p.z.encode());
        }
        return Ok(hex::encode(out));
    }
    if mode == "wallet_address_format" {
        let mut parts = input.split(':');
        let network = match parts.next().unwrap() {
            "0" => scruple::params::Network::Mainnet,
            "1" => scruple::params::Network::Testnet,
            "2" => scruple::params::Network::Devnet,
            _ => panic!("invalid address network"),
        };
        let version: u8 = parts.next().unwrap().parse().unwrap();
        let hash: [u8; 32] = hex::decode(parts.next().unwrap()).unwrap().try_into().unwrap();
        assert!(parts.next().is_none());
        return Ok(scruple::crypto::format_address_bech32m(network, version, &hash));
    }
    if mode == "wallet_address_parse" {
        return Ok(match scruple::crypto::parse_address_with_network(input) {
            Ok((network, version, hash)) => {
                let n = match network {
                    None => -1,
                    Some(scruple::params::Network::Mainnet) => 0,
                    Some(scruple::params::Network::Testnet) => 1,
                    Some(scruple::params::Network::Devnet) => 2,
                };
                format!("{} {} {}", n, version, hex::encode(hash))
            }
            Err(_) => "invalid".into(),
        });
    }
    if mode == "wallet_entropy_dice" {
        return Ok(match scruple::wallet::entropy_from_dice_rolls(input, false) {
            Ok(bytes) => hex::encode(bytes),
            Err(scruple::wallet::WalletError::Msg(message)) if message.contains("requires at least") => "short".into(),
            Err(_) => "invalid".into(),
        });
    }
    if mode == "wallet_entropy_coins" {
        return Ok(match scruple::wallet::entropy_from_coin_flips(input, false) {
            Ok(bytes) => hex::encode(bytes),
            Err(scruple::wallet::WalletError::Msg(message)) if message.contains("requires at least") => "short".into(),
            Err(_) => "invalid".into(),
        });
    }
    if mode == "wallet_entropy_hex" {
        return Ok(match scruple::wallet::entropy_from_hex(input, false) {
            Ok(bytes) => hex::encode(bytes),
            Err(_) => "invalid".into(),
        });
    }
    if mode == "wallet_entropy_text" {
        return Ok(match scruple::wallet::entropy_from_text(input, false) {
            Ok(bytes) => hex::encode(bytes),
            Err(scruple::wallet::WalletError::Msg(message)) if message.contains("requires at least") => "short".into(),
            Err(_) => "invalid".into(),
        });
    }
    if mode == "wallet_bip39_encode" {
        let entropy = hex::decode(input).unwrap();
        let mnemonic = bip39::Mnemonic::from_entropy(&entropy).unwrap();
        return Ok(mnemonic.to_string());
    }
    if mode == "wallet_mnemonic_key" {
        let mut parts = input.splitn(3, '|');
        let phrase = parts.next().unwrap();
        let passphrase = parts.next().unwrap();
        let index: u32 = parts.next().unwrap().parse().unwrap();
        let mnemonic = bip39::Mnemonic::parse_in(bip39::Language::English, phrase).unwrap();
        let master = mnemonic.to_seed(passphrase);
        let child = scruple::crypto::derive_child_seed(&master, index);
        let (pk, _sk) = scruple::crypto::generate_keypair_from_seed(child);
        let address = scruple::crypto::address_hash_from_pubkey(&pk);
        return Ok(format!("{} {}", hex::encode(pk), hex::encode(address)));
    }
    if mode == "wallet_bip39_seed" {
        let (phrase, passphrase) = input.split_once('|').unwrap();
        let mnemonic = bip39::Mnemonic::parse_in(bip39::Language::English, phrase).unwrap();
        return Ok(hex::encode(mnemonic.to_seed(passphrase)));
    }
    if mode == "wallet_bip39_decode" {
        let mnemonic = bip39::Mnemonic::parse_in(bip39::Language::English, input).unwrap();
        return Ok(hex::encode(mnemonic.to_entropy()));
    }
    if mode == "wallet_hd_seed" {
        let mut parts = input.split(':');
        let master: [u8; 64] = hex::decode(parts.next().unwrap()).unwrap().try_into().unwrap();
        let account: u32 = parts.next().unwrap().parse().unwrap();
        let index: u32 = parts.next().unwrap().parse().unwrap();
        assert!(parts.next().is_none());
        let single = scruple::crypto::derive_child_seed(&master, index);
        let multi = scruple::crypto::derive_multisig_child_seed(&master, account, index);
        return Ok(format!("{} {}", hex::encode(single), hex::encode(multi)));
    }
    if mode == "sqi_key_seed" {
        let seed: [u8; 32] = hex::decode(input).unwrap().try_into().unwrap();
        let (pk, _) = scruple::crypto::generate_keypair_from_seed(seed);
        return Ok(hex::encode(pk));
    }
    if mode == "sqi_sign" {
        let (sk_hex, message_hex) = input.split_once(':').expect("secret:message hex");
        let sk = hex::decode(sk_hex).unwrap();
        let message = hex::decode(message_hex).unwrap();
        let signature = scruple::crypto::sign_message(&sk, &message).unwrap();
        return Ok(hex::encode(signature));
    }
    if mode == "sqi_fixture" {
        let n = input.parse::<u8>().unwrap();
        let message = [n ^ 0x5a; 32];
        let (pk, sk) = scruple::crypto::generate_keypair_from_seed([n; 32]);
        let raw = scruple::crypto::sign_message(&sk, &message).unwrap();
        let key = sqisign_rs::PublicKey::<sqisign_rs::Level1>::from_bytes(&pk).unwrap();
        let sig = sqisign_rs::CompressedSignature::<sqisign_rs::Level1>::from_bytes(&raw).unwrap();
        let plain = sig.decompress(&key).unwrap().to_bytes();
        return Ok(format!("{} {} {}", hex::encode(pk), hex::encode(raw), hex::encode(plain)));
    }
    if mode == "genesis" {
        let network = match input {
            "0" => Network::Mainnet,
            "1" => Network::Testnet,
            "2" => Network::Devnet,
            _ => panic!("unknown network in fixture"),
        };
        let p = NetworkParams::for_network(network);
        let block = genesis_block(&p);
        return Ok(format!(
            "{} {} {}",
            hex::encode(block.to_bytes()),
            hex::encode(block.header.block_hash()),
            hex::encode(genesis_randomx_seed(&p))
        ));
    }
    let buf = hex::decode(input).unwrap();
    Ok(match mode {
        "dsproof" => {
            let proof = scruple::types::DoubleSpendProof::from_bytes(&buf)?;
            hex::encode(proof.to_bytes())
        },
        "bump" => {
            use scruple::types::{rbf_shrink_sighash, TxBump};
            let bump = TxBump::from_bytes(&buf)?;
            let id = bump.tx.txid();
            let mut result = format!("{} {} {}", bump.tx.to_bytes().len(), bump.shrink_proofs.len(),
                                     hex::encode(id));
            for proof in &bump.shrink_proofs {
                let raw = proof.to_bytes();
                result.push_str(&format!(" {}:{}:{}", hex::encode(proof.old_txid),
                    hex::encode(rbf_shrink_sighash(&proof.old_txid, &id)), hex::encode(&raw[32..])));
            }
            result
        },
        "sqi_pairing" => {
            use sqisign_rs::Level1;
            use sqisign_verify::ec::{basis::ec_curve_to_basis_2f_from_hint, EcCurve, MAX_ORDER_WORDS};
            use sqisign_verify::ec::pairing::{fp2_dlog_2e, weil};
            use sqisign_verify::fp::Fp2;
            let coefficient = Fp2::<Level1>::decode(&buf[..82]).unwrap();
            let mut curve = EcCurve::from_a(&coefficient).unwrap();
            let order = u16::from_le_bytes(buf[83..85].try_into().unwrap()) as u32;
            let b = ec_curve_to_basis_2f_from_hint(&mut curve, order, buf[82]).unwrap();
            let g = weil(order, &b.p, &b.q, &b.pmq, &mut curve);
            let mut scalar = [0u64; MAX_ORDER_WORDS];
            for (i, v) in buf[85..].iter().enumerate() {
                scalar[i / 8] |= (*v as u64) << (8 * (i % 8));
            }
            let f = g.pow_vartime(&scalar);
            let mut log = [0u64; MAX_ORDER_WORDS];
            fp2_dlog_2e(&mut log, &f, &g.inv(), order).unwrap();
            let bytes: Vec<_> = log.into_iter().flat_map(u64::to_le_bytes).collect();
            format!("{} {}", hex::encode(g.encode()), hex::encode(&bytes[..41]))
        }
        "sqi_basis" => {
            use sqisign_rs::Level1;
            use sqisign_verify::ec::{basis::ec_curve_to_basis_2f_from_hint, EcCurve};
            use sqisign_verify::fp::Fp2;
            let coefficient = Fp2::<Level1>::decode(&buf[..82]).unwrap();
            let mut curve = EcCurve::from_a(&coefficient).unwrap();
            let order = u16::from_le_bytes(buf[83..85].try_into().unwrap());
            match ec_curve_to_basis_2f_from_hint(&mut curve, order as u32, buf[82]) {
                Some(b) => {
                    let mut out = String::new();
                    for mut p in [b.p, b.q, b.pmq] {
                        if bool::from(p.is_zero()) {
                            out.push_str("infinity;");
                        } else {
                            p.normalize();
                            out.push_str(&hex::encode(p.x.encode()));
                            out.push(';');
                        }
                    }
                    out
                }
                None => "bounds".into(),
            }
        }
        "sqi_curve" => {
            use sqisign_rs::Level1;
            use sqisign_verify::ec::{EcCurve, EcPoint};
            use sqisign_verify::ec::point::{ec_dbl, ec_ladder3pt, ec_mul, xadd};
            use sqisign_verify::fp::Fp2;
            let get = |i: usize| Fp2::<Level1>::decode(&buf[1+82*i..1+82*(i+1)]).unwrap();
            let mut curve = EcCurve::from_a(&get(0)).unwrap();
            let p = EcPoint::new(get(1), get(2));
            let q = EcPoint::new(get(3), get(4));
            let pq = EcPoint::new(get(5), get(6));
            let mut k = [0u64; 3];
            for (i, b) in buf[575..].chunks_exact(8).enumerate() {
                k[i] = u64::from_le_bytes(b.try_into().unwrap());
            }
            let mut result = match buf[0] {
                0 => ec_dbl(&p, &curve),
                1 => xadd(&p, &q, &pq),
                2 => ec_mul(&p, &k, 192, &mut curve),
                3 => { curve.normalize_a24(); ec_ladder3pt(&k, &p, &q, &pq, &curve).unwrap() },
                _ => panic!("unknown curve fixture operation")
            };
            if bool::from(result.is_zero()) {
                "infinity".into()
            } else {
                result.normalize();
                hex::encode(result.x.encode())
            }
        }
        "fp" => {
            use sqisign_rs::Level1;
            use sqisign_verify::fp::Fp;
            let op = buf[0];
            let a = Fp::<Level1>::decode(&buf[1..42]);
            let b = Fp::<Level1>::decode(&buf[42..83]);
            match (a,b) {
                (Some(a),Some(b)) => {
                    let result = match op {
                        0 => a, 1 => a.add(&b), 2 => a.sub(&b), 3 => a.mul(&b),
                        4 => a.inv(), 5 if bool::from(a.is_square()) => a.sqrt(),
                        _ => return Ok("bounds".into()),
                    };
                    hex::encode(result.encode())
                },
                _ => "bounds".into(),
            }
        }
        "fp2" => {
            use sqisign_rs::Level1;
            use sqisign_verify::fp::Fp2;
            let op = buf[0];
            let a = Fp2::<Level1>::decode(&buf[1..83]);
            let b = Fp2::<Level1>::decode(&buf[83..165]);
            match (a,b) {
                (Some(a),Some(b)) => {
                    let result = match op {
                        0 => a, 1 => a.add(&b), 2 => a.sub(&b), 3 => a.mul(&b),
                        4 => a.inv(), 5 if bool::from(a.is_square()) => a.sqrt(),
                        6 => a.sqr(), _ => return Ok("bounds".into()),
                    };
                    hex::encode(result.encode())
                },
                _ => "bounds".into(),
            }
        }
        "sqicosigner" => {
            let key = buf.as_slice().try_into().unwrap();
            if scruple::crypto::validate_public_key_curve(key).is_ok() { "yes".into() } else { "no".into() }
        }
        "sqihints" => {
            let key = buf[..83].try_into().unwrap();
            let sig = buf[83..].try_into().unwrap();
            if scruple::crypto::check_signature_hints_fast(key, sig).is_ok() { "yes".into() } else { "no".into() }
        }
        "sqikey" => match sqisign_rs::PublicKey::<sqisign_rs::Level1>::from_bytes(&buf) {
            Ok(key) => hex::encode(key.to_bytes()),
            Err(_) => "bounds".into(),
        },
        "sqisig" => match sqisign_rs::CompressedSignature::<sqisign_rs::Level1>::from_bytes(&buf) {
            Ok(sig) => hex::encode(sig.to_bytes()),
            Err(_) => "bounds".into(),
        },
        "signature" => {
            let key = buf[..83].try_into().unwrap();
            let sig = buf[115..].try_into().unwrap();
            if scruple::crypto::verify_signature(&key, &buf[83..115], &sig).is_ok() {
                "yes".into()
            } else {
                "no".into()
            }
        }
        "sighash" => {
            let len = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
            let tx = Transaction::from_bytes(&buf[4..4 + len])?;
            let outputs: Vec<_> = buf[4 + len..].chunks_exact(73).map(|row| Utxo {
                txid: row[..32].try_into().unwrap(),
                output: Output::new(row[32], row[33..65].try_into().unwrap(),
                                    u64::from_le_bytes(row[65..73].try_into().unwrap())),
                is_coinbase: false,
            }).collect();
            if tx.is_coinbase() || tx.inputs.len() != outputs.len() {
                "bounds".into()
            } else {
                hex::encode(tx.sighash(&outputs))
            }
        }
        "proof" => {
            let seed = buf[..32].try_into().unwrap();
            let mut d = Decoder::new(&buf[32..]);
            let h = BlockHeader::decode(&mut d)?;
            d.ensure_eof()?;
            let hash = rx.hash_header(seed, &h).unwrap();
            let result = match scruple::pow::hash_meets_target(&hash, h.target_bits) {
                Ok(true) => "valid",
                Ok(false) => "high",
                Err(_) => "bounds",
            };
            format!("{} {result}", hex::encode(hash))
        }
        "compact" | "work" => {
            let bits = u32::from_be_bytes(buf.try_into().unwrap());
            let value = if mode == "work" {
                work_from_bits(bits)
            } else {
                bits_to_target(bits)
            };
            match value {
                Ok(n) if mode == "work" => hex::encode(n.to_be_bytes()),
                Ok(n) => format!("{} {:08x}", hex::encode(n.to_be_bytes()), target_to_bits(n)),
                Err(_) => "bounds".to_string(),
            }
        }
        "target" => format!("{:08x}", target_to_bits(U256::from_be_bytes(buf.as_slice().try_into().unwrap()))),
        "epoch" => randomx_seed_height(u64::from_be_bytes(buf.try_into().unwrap())).unwrap_or(0).to_string(),
        "lwma" => {
            let network = [Network::Mainnet, Network::Testnet, Network::Devnet][buf[0] as usize];
            let params = NetworkParams::for_network(network);
            let mut d = Decoder::new(&buf[1..]);
            let mut history = Vec::new();
            while d.remaining() != 0 {
                history.push(BlockHeader::decode(&mut d)?);
            }
            format!("{:08x}", next_target_bits(&params, &history))
        }

        "varint" => {
            let mut d = Decoder::new(&buf);
            let v = d.read_varint()?;
            d.ensure_eof()?;
            v.to_string()
        }
        "header" => {
            let mut d = Decoder::new(&buf);
            let h = BlockHeader::decode(&mut d)?;
            d.ensure_eof()?;
            format!("{} {}", hex::encode(h.to_bytes()), hex::encode(h.block_hash()))
        }
        "tx" => {
            let tx = Transaction::from_bytes(&buf)?;
            format!("{} {}", hex::encode(tx.txid()), hex::encode(tx.wtxid()))
        }
        "block" => {
            let b = Block::from_bytes(&buf)?;
            hex::encode(Block::compute_merkle_root(&b.transactions))
        }
        _ => panic!("unknown fixture mode"),
    })
}

fn main() {
    let mut rx = RandomXEngine::new();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (mode, input) = line.split_once(' ').unwrap();
        println!("{}", run(&mut rx, mode, input).unwrap_or_else(describe));
    }
}
