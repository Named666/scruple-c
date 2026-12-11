# Scruple P2P wire compatibility

Protocol source: [Scruple SPEC](https://github.com/scruple-money/scruple/blob/153f59f5d04aca57f52b8c549892c8d08be22210/SPEC.md#8-non-consensus-node-policy--transport-overview) and [pinned Rust framing/HELLO implementation](https://github.com/scruple-money/scruple/blob/153f59f5d04aca57f52b8c549892c8d08be22210/src/p2p.rs). The TCP header is **9 bytes**: network magic, kind, little-endian payload length. It has **no checksum**. The framing layer does not reject unknown message IDs; session dispatch chooses what to do with them. The length cap is 1,000,128 bytes on all networks.

`XslP2pFrame` and decoded HELLO addresses borrow the caller's buffer; their pointers are valid until that buffer changes or is freed. `xsl_p2p_frame_header_decode` can validate a 9-byte prefix before allocating transport storage. `xsl_p2p_frame_prefix` consumes one complete frame from a stream buffer. It does not expose a partial payload or attempt to resynchronize invalid magic. The future session layer owns I/O, deadlines, connection/backpressure budgets, and disconnect decisions. An individual message still needs its own validation.

The HELLO decoder enforces exact length, the 128-byte cap and valid UTF-8, like Rust. It neither promises routability nor allows a session to trust a self-reported height or tip. The C writer rejects overlong addresses rather than reproducing Rust's byte truncation, which can cut a UTF-8 code point. Valid input at or below the cap emits identical bytes.

## Offline tests

From the C repo root with a local checkout of the pinned Rust commit, use:

```sh
sh tests/p2p/compare.sh /absolute/path/to/scruple-rust
```

The comparison compiles C99 strictly, runs its unit tests and compares 17 emitted vectors against the original Rust `write_frame_with_magic` and `encode_hello` implementations. The helper uses a private temporary Rust source export, not a modification of the checkout. It requires a Rust toolchain, C/C++ toolchain, and CMake for upstream RandomX, and assumes Cargo dependencies are available offline (`CARGO_NET_OFFLINE=false` can be explicitly supplied to download build dependencies when needed). No remote or live peer is contacted. No complete P2P session, socket listener, sync controller, gossip service, or peer discovery implementation is provided by this codec.

## Isolated TCP interoperability smoke

With a `scruple` executable built at the same pinned Rust revision and Python 3:

```sh
python3 tests/p2p/loopback.py /absolute/path/to/rust/target/release/scruple
```

The harness creates an ephemeral devnet data directory, binds RPC and P2P to
IPv4 loopback on kernel-assigned ports, disables DNS seeds, and configures no
external peers. It mines one test block via local Rust RPC, then the C probe
reads Rust's HELLO, sends its own HELLO and a GET_HEADERS anchored at genesis,
and checks that Rust's block-1 header response matches all 85 bytes returned by
authenticated local RPC. The probe connects only to loopback. This verifies the
wire codec in a live session, not production C P2P services.

### Real 512-header page boundary (slow)

Use the same pinned upstream checkout and native C node build as CI. Rust
mines and persists 512 deterministic devnet blocks before starting the
unmodified Rust node; the test mines block 513 and then starts C from
genesis. It checks that the 512 + 1 headers and all bodies arrive through
one C-initiated socket and compares the full UTXO set with Rust.

```sh
mkdir -p upstream/examples
cp tests/p2p/rust_page_fixture.rs upstream/examples/c_header_page_fixture.rs
cargo build --manifest-path upstream/Cargo.toml --locked --release -p scruple --example c_header_page_fixture
python3 tests/p2p/full_header_pages.py upstream/target/release/scruple \
  build/scruple-c-node upstream/target/release/examples/c_header_page_fixture
```

The smaller page probe runs in CI; the real wire-boundary test takes several
minutes of RandomX work.

`seed_roundtrip.py` compares C and pinned Rust bootstrap from isolated testnet
seed names. Its `seed_startup_roundtrip.py` case checks the 12-second startup
grace for four configured/saved peers: four validated HELLOs suppress seed
dialing; four open TCP connections without HELLO do not. Its
`seed_retire_roundtrip.py` case fills all eight outbound slots and holds back
a requested Rust-mined block past the normal seed retirement age. The daemon
must finish that catch-up, reclaim one seed slot, and negotiate a session
with a new operator-supplied peer without a restart.
 The `seed_takeover_roundtrip.py` case fills eight slots with loopback
seeds and proves that a same-network Rust listener can replace one idle seed
even before four community sessions exist; gossip and a wrong-network
reachability response do not retire a seed.
The native operator client has a separate test:
`python3 tests/p2p/rpc_client_roundtrip.py RUST_NODE C_NODE C_RPC_CLIENT`
after `./nob rpc-client`. It compares genesis bytes and wallet query results
against both daemons and checks private cookie handling, literal loopback,
bounded response framing, and deadlines. With `scruple-c-rpc` beside the C
daemon executable, the guarded testnet mining fixture additionally verifies
the exact adopted block and payout through the native client.
