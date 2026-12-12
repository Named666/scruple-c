use scruple::{
    pow::{effective_share_target, hash_meets_target, RandomXMiner, RandomXMode},
    types::BlockHeader,
};
use std::{
    io::{self, BufRead},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc,
    },
};

fn main() {
    let mut rx = RandomXMiner::new(RandomXMode::Light);
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace();
        let op = args.next().unwrap();
        let bits = u32::from_str_radix(args.next().unwrap(), 16).unwrap();
        let difficulty: u64 = args.next().unwrap().parse().unwrap();
        // Rust's raw arithmetic normalizes zero; its pool job gate rejects zero.
        let target = match effective_share_target(difficulty, bits) {
            Ok(t) if difficulty != 0 => t,
            _ => {
                println!("invalid");
                continue;
            }
        };
        if op == "t" {
            println!("{}", hex::encode(target.to_be_bytes()));
            continue;
        }
        assert_eq!(op, "w");
        let first: u64 = args.next().unwrap().parse().unwrap();
        let last: u64 = args.next().unwrap().parse().unwrap();
        let lanes: usize = args.next().unwrap().parse().unwrap();
        let header = BlockHeader {
            version: 1, prev_hash: [0x11; 32], merkle_root: [0x22; 32],
            timestamp: 1_796_256_000, target_bits: bits, nonce: 77,
        };
        let (send, receive) = mpsc::channel();
        let count = Arc::new(AtomicU64::new(0));
        rx.mine_pool_range([0x5a; 32], header, first, last, target, lanes,
                           Arc::new(AtomicBool::new(false)), count.clone(), None, send).unwrap();
        let mut hits: Vec<_> = receive.into_iter().collect();
        hits.sort_by_key(|hit| hit.nonce);
        print!("{}", count.load(Ordering::Relaxed));
        for hit in hits {
            let block = u8::from(hash_meets_target(&hit.hash, bits).unwrap());
            print!(" {}:{}:{}", hit.nonce, hex::encode(hit.hash), block);
        }
        println!();
    }
}
