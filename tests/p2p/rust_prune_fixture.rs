use scruple::{chain::ChainState, params::{Network, NetworkParams}, pow::RandomXEngine};
use std::{env, fs, path::PathBuf};

fn main() {
    let path = PathBuf::from(env::args_os().nth(1).expect("isolated devnet data directory"));
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::open(params.clone(), &path, &mut pow).expect("open fixture chain");
    let alternate_output = PathBuf::from(env::args_os().nth(2).expect("alternate block output file"));
    let (mut alternate, seed, next) = chain.build_block_template([0x5a; 32]);
    assert_eq!(next, 1);
    alternate.header.timestamp = params.genesis_timestamp + params.target_block_time_secs;
    while !pow.verify_header(seed, &alternate.header).expect("alternate RandomX") {
        alternate.header.nonce = alternate.header.nonce.checked_add(1).expect("nonce");
    }
    fs::write(alternate_output, alternate.to_bytes()).expect("write alternate block");
    for height in 1..=289 {
        let payout = if height == 1 { [0x42; 32] } else { [0x73; 32] };
        let (mut block, seed, next) = chain.build_block_template(payout);
        assert_eq!(height, next);
        block.header.timestamp = params.genesis_timestamp + height * params.target_block_time_secs;
        while !pow.verify_header(seed, &block.header).expect("RandomX") {
            block.header.nonce = block.header.nonce.checked_add(1).expect("nonce");
        }
        chain.add_block(block, &mut pow).expect("accept fixture block");
    }
    println!("Rust pruning fixture height {}", chain.height());
}
