# scruple-c [EXPERIMENTAL : DO NOT USE IN PRODUCTION]

An independent C99 implementation of [Scruple](https://scruple.money/spec/).
The parity target is the official Rust release **v0.0.7** at
[`653b6e8`](https://github.com/scruple-money/scruple/tree/653b6e82b6c9fb75383ddeda6c4c2bcf0b4570a1).
See the [release-specific compatibility checklist](docs/RUST-007-PARITY.md).
This is a protocol implementation in development, **not yet a parity-complete node or wallet**.

**New here?** Follow [Build Scruple C from scratch](docs/GETTING-STARTED.md)
for the C-only core build, full native node, and first private startup.

```sh
cc -std=c99 -O2 nob.c -o nob
./nob build         # build/libscruple.a
./nob test
./nob sanitize     # AddressSanitizer + UndefinedBehaviorSanitizer
```

The base C build requires a C compiler and `ar`, not Cargo. The optional proof adapter calls the upstream RandomX C API, backed by its native C++ library. `CC=clang ./nob test` selects Clang. The Rust oracle is used only to check cross-language compatibility: [reproduce the differential suite](docs/PARITY.md).

Implemented: strict wire decoding of headers, transactions, authorization structures, and blocks; canonical header/varint encoding; transaction IDs, witness IDs, header IDs, and dual Merkle commitments; UTXO-bound spend sighashes; deterministic genesis blocks and epoch-zero seeds for all three networks; compact targets, work, LWMA, and RandomX epoch selection. The optional RandomX adapter also verifies headers against an explicit header index, including the branch's expected target and epoch seed.

A [devnet mining walkthrough](docs/MINING.md) runs the C99 nonce miner against
a local Rust node and verifies accepted blocks and a confirmed spend. The
[standalone testnet runbook](docs/MINING.md#operate-a-standalone-c-miner-on-testnet)
uses the C daemon miner and independently checks the active block by height.

The C block-body validator stages reversible UTXO changes against a supplied
parent snapshot. It fails closed on spends without a verifier. The [optional native backend](docs/CRYPTO.md)
expands Scruple compressed signatures and verifies with the pinned official
SQIsign C reference. Rust is used as a test oracle, not as a runtime dependency.
The native SQIsign code decodes the exact key/signature bytes and reconstructs
the response matrix given a determinant. Field arithmetic, Montgomery
ladders, hinted bases, pairings and signature expansion have targeted Rust
parity tests. P2P framing/HELLO and authenticated wallet-envelope crypto also
have Rust interoperability tests. These are not a full peer session or wallet.

The [standalone node](docs/SYNC.md#persistent-local-node) keeps outbound
connections open, validates announcements, and relays committed tips. An
isolated devnet launch uses the same named options as the Rust daemon:

```sh
build/scruple-c-node node --network devnet --data-dir ./c-devnet \
  --p2p 127.0.0.1:0 --rpc 127.0.0.1:0 --no-dns-seeds
```

The data directory holds the C SQLite chain and a private RPC cookie. Use a
separate directory for the Rust node. Loopback tests cover discovery, live
catch-up, signed spends, and Rust-to-C-to-Rust relay. Public testnet operation
and complete transaction-policy parity remain unverified.

The C implementation persists chain state and switches forks atomically.
[Native SQIsign key generation and signing](docs/CRYPTO.md) work against Rust
vectors. The [native wallet CLI](docs/WALLET.md) can inspect, create and recover
wallet files, discover used HD addresses, and check balances against a local
node. Native spend construction remains open.
Authenticated loopback RPC is implemented; full RPC and mempool policy parity remain open.

The separate [`gui/` WebCross/BaseDOM project](gui/README.md) currently offers
read-only node, peer, explorer and mempool views. It does not run the node.
Wallet, mining, and native packaging parity are tracked in [its GUI inventory](gui/PARITY.md).

See [design and parity gates](docs/PARITY.md) and [vendored dependencies](vendor/README.md).
