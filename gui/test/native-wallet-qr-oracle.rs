// Built against the pinned official Scruple release, not the C port.
use scruple::crypto::{format_address, format_address_bech32m};
use scruple::params::Network;

fn main() {
    let hash = core::array::from_fn(|i| (i as u8).wrapping_mul(31));
    for (name, network) in [
        ("mainnet", Network::Mainnet),
        ("testnet", Network::Testnet),
        ("devnet", Network::Devnet),
    ] {
        for version in [1, 2] {
            println!("{name} {} {}", format_address(version, &hash),
                     format_address_bech32m(network, version, &hash));
        }
    }
}
