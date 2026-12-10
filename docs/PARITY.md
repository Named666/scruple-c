# Compatibility gates

## Target release and moving upstream

**Release parity target:** Scruple Rust `v0.0.6`, commit
`153f59f5d04aca57f52b8c549892c8d08be22210` (2026-12-09). Use this immutable
revision for reproducible parity fixtures and release gates. The repository's
current `master` at `7129a6406dcb6ca9a7a28adaac98c83ef7188ac6` is newer than
the latest published release; review it for changes and record any required
forward-port separately. Do not silently move release-gate fixtures when
`master` changes. The protocol spec remains the source for intended consensus
rules, with any code/spec disagreement documented and resolved explicitly.

The target includes the **entire Rust workspace**: headless node/CLI,
consensus, networking, storage, mempool, mining, wallet, multisig, RPC, and the
desktop GUI workflows. The C daemon and the separate `gui/` WebCross/BaseDOM
project both count toward parity. Platform-specific GUI packaging can use an
equivalent native host, but observable workflows and security boundaries still
need explicit coverage.

The pinned Rust commit is the executable compatibility reference. The protocol spec explains the intended consensus. If they disagree, record the exact test vector and resolve the discrepancy explicitly; do not normalize disagreements away.

| Scope | Evidence / follow-up |
| --- | --- |
| Wire syntax and commitments | Differential corpus exercises the Rust decoder and hash functions directly. It compares success values, canonical bytes, and error categories, including truncation, malformed inputs, multisig layouts, odd Merkle trees all genesis networks, and the reorg-safe spend digest. This does not cover signature or consensus validation. |
| PoW and consensus | Differential checks cover compact targets, exact-width work and LWMA arithmetic, epoch selection, and light-mode RandomX digests and declared-target results. C checks header ancestry, MTP-11, future drift, expected difficulty, branch epoch seed, cumulative work, and light-mode proof against a supplied validated index. C block validation now stages reversible UTXO changes and requests signature checks through an explicit callback. The devnet test matches fees and UTXOs against Rust and restores the parent state using the inverse delta. The optional native verifier is exercised at devnet; a durable fork-aware index and broader consensus coverage are still required. Follow with the UTXO state transition, rejection rules, maturity, and reorg tests. |
| Mempool and persistence | Match policy decisions and observable state, including replacement, restarts, undo and pruning. Do not require identical database internals. |
| Node and wallet | Wallet keygen/signing interoperate both ways with Rust; deterministic SQIsign key bytes, BIP-39 encoding/seed normalization, BLAKE3 HD child seeds, mnemonic-to-address derivation, address formatting/parsing, and deterministic BYOE derivation/rejection rules have differential CI gates. Linux sidecar wallet locks match exclusion, release, 0600 mode, and missing-parent creation. C also has an atomic 0600 wallet-file replacement primitive with nested-directory creation; JSON serialization/loading/validation, recovery/rescan, transaction construction, and GUI workflows remain open. Continue P2P/RPC behavioral comparisons and track Rust GUI tests separately, not as silently excluded cases. |

## Gates before running on a public network

1. **Spend verification:** verify v1 single-sig and v2 multisig with the exact
   83-byte key/176-byte compressed signature format accepted by Rust. The
   standard Round-3 Level I reference uses 200-byte signatures, so its API is
   not an interchangeable backend. Require byte-level vectors and real
   Rust-signed spends before using the verifier in production. Native C
   expands the exact compressed response using the challenge isogeny,
   pairing and determinant; the optional official C backend checks the
   expanded signature against the message. Rust is only the differential
   oracle. Positive and wrong-message tests are not exhaustive. Native C
   key generation and signing have cross-language vectors; wallet integration
   remains pending.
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

## Full v0.0.6 port scope and ordered implementation plan

The pinned Rust node, CLI, and desktop GUI define the feature inventory.
“Pending” means not shipped, not removed from scope. Match observable behavior;
the C node does not have to open a Rust redb file.

| Priority / upstream area | C99 status and release criteria |
| --- | --- |
| P0 — Consensus and chain | Wire, commitments, header validation, and reversible body deltas have targeted parity tests. Native SQIsign spend checks have targeted interop coverage. SQLite retains competing validated bodies, keeps equal-work incumbent tips, and switches higher-work forks atomically. Local Rust/C reorg and restart parity are tested. Best-header selection, missing-body list and persisted definitive ineligibility have targeted tests. Close remaining gap with complete v0.0.6 accept/reject matrix: coinbase rules, maturity, duplicates, fees, output/value bounds, transaction IDs, malformed signatures, all consensus errors, and randomized fork/reorg/restart scenarios. Keep public peer-policy separate. |
| P0 — Always-on P2P node | Current outbound sync and bounded mining/relay work against Rust peers. The C listener serves locally retained headers and active/side blocks concurrently to up to 128 peers (4 per remote IP), answers HELLO/PING/GET_PEERS, follows the best-header locator path, enforces Rust-aligned per-session request ceilings, advertises an optional numeric external endpoint, and persists/deduplicates up to 256 numeric configured or received peer hints in SQLite. The loopback node keeps persistent sessions to explicit peers and validates live blocks in either direction, then relays newly committed tips to eligible peers. Rust verified initial catch-up, a later block on the original C-dialed connection, and reconnection after restart. Rust-to-C-to-Rust loopback relay and reverse-order recovery for verified headers, and same-connection header and body catch-up are tested against official Rust, with exact signed-spend UTXOs. Full verified header pages can advance live catch-up on the same socket. The Linux listener now validates inbound transactions against active UTXOs and the exact SQIsign verifier, bounds per-session transaction requests, holds accepted transactions in a byte-limited/expiring pool, and queues TX_FLUFF to ready peers. Relay queues preserve frame kind; TX_STEM selects one OS-random ready peer and retains it for a 600-second monotonic epoch. It holds at most 1,024 stems, fluffs after the Rust 20-second embargo, falls back to fluff if no next hop exists, cancels a pending stem when matching fluff arrives, and bounds duplicate fluff state to 8,192 txids. The announce roundtrip now checks the Rust stem/embargo sequence. Remaining Dandelion++ gaps are outbound-peer preference, per-sender mapping, 0.85 forwarded-stem probability and testing Rust’s randomized peer behavior; DSProof/RBF message handling also remains open; C still holds the global mempool mutex during signature verification. C and Rust recover deliberately dropped block announcements without redialing; C polls on the same 15-second cadence. Remaining network gaps include automatic DNS seed discovery, subnet diversity, peer health persistence, misbehavior scoring and bans. Prove C↔Rust block and transaction exchange in both directions and network isolation. |
| P0 — Standalone mining | C can mine bounded coinbase-only work from synced state and relay on isolated devnet/testnet. Implement native mempool-aware templates, continuous and parallel workers, full-memory RandomX, tip/template refresh and cancellation, payout rotation, pool protocol, clean shutdown, and parity of RPC/CLI behavior. Verify on isolated testnet before any public readiness claim. |
| P1 — Persistence | [Durable active chain, UTXOs, undo, seen-address, address-to-UTXO and optional transaction indexes](STORAGE.md) match Rust devnet across reopen, injected write failure, and reconnect. Schemas v6/v7 backfill and maintain seen-address and address UTXO indexes; schema v8 adds optional txid-to-location lookup, startup backfill, and atomic extension/reorg updates behind `--txindex`. Add wallet recovery/rescan using these primitives, pruning, recovery over pruned storage, power-loss scenarios, and observable compatibility for all `--prune`/`--txindex` combinations. No need to read Rust redb internals. |
| P1 — Mempool | Pending: exact fee and dust policy, expiry, capacity and eviction, reorg re-admission, double-spend proofs, relay scheduling, ownership-proven first-seen-safe replacement, bump-fee, pending outgoing locks, restart behavior and adversarial cases. Match policy results and visible state against Rust. |
| P1 — RPC and CLI | Pending: C-owned authenticated RPC with Rust-compatible request/response contracts, cookie/token lifecycle and command groups (`node`, `genesis`, `info`, `mine`, `balance`, `send`, `bump-fee`, `wallet`, `multisig`). Existing sync/mining commands are not node RPC parity. Add contract tests against Rust RPC clients and failure/auth cases. |
| P1 — Wallet and multisig | Version-one encrypted envelopes, native SQIsign key generation/signing, BIP39, deterministic BYOE derivation/rejection, exact `scruple-hd-v1`, and address codecs have Rust differential gates. Linux sidecar locking is implemented, including parent-directory creation. Atomic 0600 file replacement is tested. Implement JSON serialization/loading and wallet validation, exact multisig derivation, backup/recovery/gap scan, sends/fees/change, pending spends, labels/freeze/coin control, native M-of-N vaults and partial transaction exchange, offline/QR cosigning, and pinned Rust vectors. Signing must use the exact compressed Scruple SQIsign wire format. |
| P2 — Desktop GUI workflows | Port in separate `gui/` WebCross/BaseDOM project using the official GUI inventory. Current views are read-only. Implement wallet manager, BYOE/recovery, receive/QR, send/review/confirm, history/coins/coin control/RBF, mining, multisig/pairing/QR, node controls, visualizer, packaging/native host, and parity tests. Keep secrets and RPC credentials outside browser storage. |
| Continuous — release drift | Compare each upstream release and `master` change against the pinned target. Update the compatibility inventory, test vectors, and C behavior for accepted changes; keep unreleased upstream features labeled forward-port until they ship in a Rust release. |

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
