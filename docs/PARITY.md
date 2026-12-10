# Compatibility gates

The pinned Rust commit is the executable compatibility reference. The protocol spec explains the intended consensus. If they disagree, record the exact test vector and resolve the discrepancy explicitly; do not normalize disagreements away.

| Scope | Evidence / follow-up |
| --- | --- |
| Wire syntax and commitments | Differential corpus exercises the Rust decoder and hash functions directly. It compares success values, canonical bytes, and error categories, including truncation, malformed inputs, multisig layouts, odd Merkle trees all genesis networks, and the reorg-safe spend digest. This does not cover signature or consensus validation. |
| PoW and consensus | Differential checks cover compact targets, exact-width work and LWMA arithmetic, epoch selection, and light-mode RandomX digests and declared-target results. C checks header ancestry, MTP-11, future drift, expected difficulty, branch epoch seed, cumulative work, and light-mode proof against a supplied validated index. C block validation now stages reversible UTXO changes and requests signature checks through an explicit callback. The devnet test matches fees and UTXOs against Rust and restores the parent state using the inverse delta. The optional native verifier is exercised at devnet; a durable fork-aware index and broader consensus coverage are still required. Follow with the UTXO state transition, rejection rules, maturity, and reorg tests. |
| Mempool and persistence | Match policy decisions and observable state, including replacement, restarts, undo and pruning. Do not require identical database internals. |
| Node and wallet | Compare P2P messages and RPC contracts using local Rust↔C peers, then wallet derivation, signing, encryption, CLI and desktop behavior. Track Rust GUI tests separately, not as silently excluded cases. |

## Gates before running on a public network

1. **Spend verification:** verify v1 single-sig and v2 multisig with the exact
   83-byte key/176-byte compressed signature format accepted by Rust. The
   standard Round-3 Level I reference uses 200-byte signatures, so its API is
   not an interchangeable backend. Require byte-level vectors and real
   Rust-signed spends before using the verifier in production. Native C
   expands the exact compressed response using the challenge isogeny,
   pairing and determinant; the optional official C backend checks the
   expanded signature against the message. Rust is only the differential
   oracle. Positive and wrong-message tests are not exhaustive coverage,
   and private signing/key generation are not implemented.
2. **State transition:** validate full bodies and coinbase, resolve inputs,
   check maturity, fees, and distinct transaction IDs, and apply an atomic
   UTXO diff. Both implementations must produce the same tip, UTXOs, and
   accept/reject results through competing forks, reorgs, and restart.
3. **Standalone devnet:** persist headers and UTXOs in C, sync with Rust over
   P2P, produce C templates, and mine blocks without a Rust RPC backend.
   Repeat with two implementations exchanging blocks in both directions.
4. **Public testnet:** prove fresh sync, steady tip agreement, reorg recovery,
   resource bounds, and valid mining without public RPC exposure. Only then
   consider mainnet. A matching wire parser or a miner backed by Rust does
   not satisfy this gate. Wallet and policy parity stay separately tracked.

## Full port scope

The pinned Rust node, CLI, and desktop GUI define the feature inventory.
“Pending” means not shipped, not removed from scope. Match observable behavior;
the C node does not have to open a Rust redb file.

| Upstream area | C99 status and release criteria |
| --- | --- |
| Consensus and chain | Wire, commitments, header validation, and reversible body deltas have targeted parity tests. Native SQIsign spend checks have targeted interop coverage. SQLite retains competing validated bodies, keeps equal-work incumbent tips, and switches higher-work forks atomically. Local Rust/C reorg and restart parity are tested. Best-header selection and the missing-body list match Rust in the staged headers-first test. Definitive body failures persist header ineligibility and reselect the best eligible branch; inconclusive failures remain retryable. Public peer-policy parity is pending. |
| Persistence | [Durable active chain, UTXOs and single-block undo](STORAGE.md) match Rust devnet across reopen, injected write failure, and reconnect. Pending: power-loss testing, pruning, txindex, and wallet address discovery on pruned nodes. |
| Networking | The [native outbound sync command](SYNC.md) fetched and verified Rust headers and full blocks over TCP, resumed after restart, and matched the UTXO set including a signed spend. C mined and relayed extensions from synced tips on both loopback devnet and isolated testnet; Rust accepted them. Pending: persistent multi-peer sessions, DNS/discovery, listening and serving data, public IPv4/IPv6 behavior, rate/ban policy, and transaction/block relay. |
| Mempool | Pending: fees and dust policy, expiry, capacity and eviction, reorg re-admission, double-spend proofs, relay scheduling, and ownership-proven first-seen-safe replacement. |
| RPC and CLI | Pending: the same authenticated request/response contracts and command groups (`node`, `genesis`, `info`, `mine`, `balance`, `send`, `bump-fee`, `wallet`, `multisig`). The existing mining bridge is not an implementation of the C node's RPC. |
| Mining | C99 light-mode nonce search and native coinbase-only templates were verified against Rust devnet. Pending: full mempool-aware C templates, continuous and parallel mining, full-memory mode, pool protocol, refresh/cancellation, reward address rotation, and network mining tests. |
| Wallet and multisig | The version-one encrypted envelope has bidirectional Rust tests. Pending: wallet JSON/file lifecycle and locking, BIP39/BYOE, exact HD derivation, address codecs, recovery/rescan, sends and fees, pending spends, coin control, multisig vaults, offline/QR cosigning, and compatibility with pinned Rust vectors. |
| Desktop GUI workflows | Port in a separate `gui/` WebCross/BaseDOM project. Its feature manifest tracks the official GUI, not just node RPC. No GUI runtime dependency in the C daemon. |

## Design constraints

- Keep wire order, bounds, and canonical syntax inside `wire.c`. Never serialize C struct layouts. Distinguish parsing from consensus and policy.
- Keep hash domains, Merkle reduction, and genesis construction inside `commitment.c`. Share one block traversal; callers don't supply offsets or raw hash domains.
- Keep integer limb representation private to the difficulty implementation; the public API takes compact bits and ordered headers.
- Keep the core deterministic. Pass in bytes and explicit chain context. Later, put disk, clock, randomness, and networking at boundaries; don't recreate the Rust module graph by default.
- No fake production API and no portability claim without a verified build. Confirm matching observable behavior before changing database or cryptographic dependencies.

## Run parity against upstream

Requires Git, Python 3, Cargo, CMake, and a C/C++ toolchain. Use a disposable checkout so you can add an example without touching your working copy.

```sh
git clone https://github.com/scruple-money/scruple.git upstream
git -C upstream checkout --detach 153f59f5d04aca57f52b8c549892c8d08be22210
mkdir -p upstream/examples
cp tests/parity/oracle.rs upstream/examples/c_parity_oracle.rs
cargo build --manifest-path upstream/Cargo.toml --release --locked -p scruple --example c_parity_oracle
./nob parity-probe
python3 tests/parity/compare.py build/parity-probe upstream/target/release/examples/c_parity_oracle
python3 tests/parity/compare_sqi.py build/parity-probe upstream/target/release/examples/c_parity_oracle
```

Run the unmodified upstream suite with `cargo test --release --workspace --locked` (see upstream CI for the native GUI dependencies). Neither an upstream-only pass nor the differential subset is full C parity. Full parity means mapping upstream tests to native checks or cross-client scenarios and accounting explicitly for ignored/platform-specific cases.

## Verify the optional RandomX adapter

The base library has no RandomX dependency. The optional C99 adapter links the same
native RandomX library built from the pinned Rust lockfile (`randomx-rs 1.6.0`).
From the same clean upstream checkout above, after building the oracle:

```sh
rx_header=$(find upstream/target/release/build -path '*/out/include/randomx.h' -print -quit)
rx_dir=$(dirname "$(dirname "$rx_header")")
RANDOMX_INCLUDE_DIR="$rx_dir/include" RANDOMX_LIBRARY="$rx_dir/lib/librandomx.a" ./nob proof-probe
python3 tests/parity/compare_proof.py build/proof-probe upstream/target/release/examples/c_parity_oracle
```

Each case compares the full 32-byte digest and target verdict. The C test also
changes seeds across the two-entry cache. This only covers light-mode verification;
full-memory mining and context-dependent block-body acceptance aren't implemented.

## Baseline observed at v0.0.6

The headless Rust package listed 293 tests with
`cargo test --release --locked -p scruple -- --list`. Its first unit-suite run
passed 129 of 130; `template_timestamp_guard_and_mine_wait_under_future_mtp`
failed its live-clock boundary assertion, then passed in isolation. That
rerun is not a clean full-suite result. Rust integration and GUI tests are not
counted as checked here.
