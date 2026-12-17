use scruple::pool::{PoolClientMsg, PoolServerMsg};
use std::io::{self, BufRead};

fn main() {
    let target = std::env::args().nth(1).unwrap();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let value = if target == "client" {
            serde_json::from_str::<PoolClientMsg>(&line).ok()
                .and_then(|message| serde_json::to_value(message).ok())
        } else {
            serde_json::from_str::<PoolServerMsg>(&line).ok()
                .and_then(|message| serde_json::to_value(message).ok())
        };
        println!("{}", value.unwrap_or(serde_json::Value::Null));
    }
}
