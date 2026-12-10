use scruple::{
    chain::genesis_block,
    codec::{CodecError, Decoder},
    params::{Network, NetworkParams},
    pow::{bits_to_target, genesis_randomx_seed, next_target_bits, randomx_seed_height, target_to_bits, work_from_bits, RandomXEngine, U256},
    types::{Block, BlockHeader, Output, Transaction, Utxo},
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
