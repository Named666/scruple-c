use scruple::{
    chain::genesis_block,
    codec::{CodecError, Decoder},
    params::{Network, NetworkParams},
    pow::genesis_randomx_seed,
    types::{Block, BlockHeader, Transaction},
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

fn run(mode: &str, input: &str) -> Result<String, CodecError> {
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
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (mode, input) = line.split_once(' ').unwrap();
        println!("{}", run(mode, input).unwrap_or_else(describe));
    }
}
