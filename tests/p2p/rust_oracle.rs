use scruple::p2p::{
    decode_hello, encode_hello, read_frame_with_magic, write_frame_with_magic, MSG_BLOCK,
    MSG_GET_PEERS, MSG_PING,
};
use scruple::params::{DEVNET_P2P_MAGIC, P2P_MAGIC, TESTNET_P2P_MAGIC};

fn print_hex(bytes: &[u8]) {
    for byte in bytes {
        print!("{byte:02x}");
    }
    println!();
}

fn frame(magic: [u8; 4], kind: u8, payload: &[u8]) {
    let mut wire = Vec::new();
    write_frame_with_magic(&mut wire, magic, kind, payload).unwrap();
    let mut reader = wire.as_slice();
    let (observed_kind, observed_payload) = read_frame_with_magic(&mut reader, magic).unwrap();
    assert_eq!(observed_kind, kind);
    assert_eq!(observed_payload, payload);
    assert!(reader.is_empty());
    print_hex(&wire);
}

fn main() {
    let data: Vec<u8> = (0..=255).collect();
    for magic in [P2P_MAGIC, TESTNET_P2P_MAGIC, DEVNET_P2P_MAGIC] {
        frame(magic, MSG_GET_PEERS, b"");
        frame(magic, MSG_PING, &data[..8]);
        frame(magic, MSG_BLOCK, &data);
        frame(magic, 255, b"");
    }
    let tip = data[..32].try_into().unwrap();
    let boundary = "a".repeat(128);
    for address in ["", "127.0.0.1:18333", "[::1]:18333", "nøde", &boundary] {
        let height = 0x0102_0304_0506_0708;
        let payload = encode_hello(height, tip, address);
        assert_eq!(decode_hello(&payload), Some((height, tip, address.to_string())));
        print_hex(&payload);
    }
}
