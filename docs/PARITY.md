# Compatibility gates

The pinned Rust commit is the executable compatibility reference. The protocol spec explains the intended consensus. If they disagree, record the exact test vector and resolve the discrepancy explicitly; do not normalize disagreements away.

| Scope | Evidence / follow-up |
| --- | --- |
| Wire syntax and commitments | Differential corpus exercises the Rust decoder and hash functions directly. It compares success values, canonical bytes, and error categories, including truncation, malformed inputs, multisig layouts, odd Merkle trees and all genesis networks. This does not cover signature or consensus validation. |
| PoW and consensus | Differential checks cover compact targets, exact-width work and LWMA arithmetic, and epoch selection. Next: RandomX hash verification and SQIsign interoperability vectors. Follow with the UTXO state transition, rejection rules, maturity, and reorg tests. |
| Mempool and persistence | Match policy decisions and observable state, including replacement, restarts, undo and pruning. Do not require identical database internals. |
| Node and wallet | Compare P2P messages and RPC contracts using local Rust↔C peers, then wallet derivation, signing, encryption, CLI and desktop behavior. Track Rust GUI tests separately, not as silently excluded cases. |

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
```

Run the unmodified upstream suite with `cargo test --release --workspace --locked` (see upstream CI for the native GUI dependencies). Neither an upstream-only pass nor the differential subset is full C parity. Full parity means mapping upstream tests to native checks or cross-client scenarios and accounting explicitly for ignored/platform-specific cases.
