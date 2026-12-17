# Active-chain storage

The C store replaces only the first part of the behavior Scruple gets from
`redb` 2.6.4. The reference is [the pinned Rust chain and its tests](https://github.com/scruple-money/scruple/blob/153f59f5d04aca57f52b8c549892c8d08be22210/src/chain.rs)
and [storage implementation](https://github.com/scruple-money/scruple/blob/153f59f5d04aca57f52b8c549892c8d08be22210/src/storage.rs),
in addition to the [consensus spec](https://scruple.money/spec/).
[SQLite](https://sqlite.org/copyright.html) is public-domain C, already provides
transactions and durable journal recovery, and avoids a new storage engine.
This format does not open redb databases.

The store installs and validates the exact genesis bytes and initial header,
does not create a genesis UTXO, and rejects a mismatched network on reopen.
An extension must have a contextually accepted header. The C store checks its
parent again under the writer lock and stages block validation against that
same UTXO snapshot. SQLite commits the active header/body, UTXO changes and undo
records together with full synchronous durability. Disconnect checks the exact
expected tip and atomically restores the parent state.

A body-validated side branch is retained by block ID. Like Rust's
`ChainState::add_block`, the C store verifies even losing candidates against
their own parent state. It reverses the active path to the fork point and
replays the alternate path in one write transaction. If the candidate has
strictly more work, that transaction installs the new tip and keeps the
disconnected blocks; otherwise a savepoint restores the incumbent chain and
only the validated side block is stored. Failed replay leaves tip, UTXOs and
the side archive unchanged. Schema v2 adds the side index to an existing
schema v1 active store without rewriting active history.

Headers-first intake keeps proof-validated headers and the best-header height
index separately from the body-validated active tip. Headers alone never
change the UTXOs. Equal-work headers retain the incumbent; a body-validated
block displaces an equal-work header-only candidate, matching Rust's distinct
rules for the two tips. Schema v3 adds these indexes. Readers can request the
missing body IDs on the selected header path in height order.

Schema v5 adds a bounded SQLite peer-hint cache. The listener seeds it from
operator-configured peers and adds valid numeric addresses received in `PEERS`
messages, deduplicates them, and retains the 256 most recently supplied
addresses. This is bootstrap-hint persistence only; peer health, failure
counts, DNS seed exclusion, bans, and connected-peer priority remain pending.

Schema v6 adds the `seen_addr` index (32-byte address hashes). It is populated
from every output in successfully validated active-chain blocks, including
outputs later spent; a reorg does not erase that historical observation. On
upgrade, the store backfills from retained active-chain bodies, excluding the
unspendable genesis burn. `xsl_store_seen_address` exposes membership lookup
for wallet recovery. This is the durable seen-address primitive from Rust's
`SEEN_ADDRS_TABLE`; the C wallet recovery workflow and recovery parity remain
unimplemented. Schema v7 adds `addr_utxo`, keyed by
`address_hash || encoded_outpoint`; it is backfilled from the live UTXO set and
maintained on block connect and disconnect. `xsl_store_address_utxos` exposes
bounded address queries. These match the core roles of Rust's
`SEEN_ADDRS_TABLE` and `ADDR_UTXOS_TABLE`. Pruning preserves both indexes.

Schema v8 adds an optional persistent `tx_index` keyed by transaction ID. The
`./nob serve` command accepts `--txindex`; enabling it rebuilds the index from
all active block bodies in the same database transaction, and block connect
and disconnect update it atomically. Omitting `--txindex` disables and clears
the index. `xsl_store_tx_location` returns the active-chain height and
transaction position. Transaction indexing cannot be combined with pruning
or enabled on an already-pruned database.

Heights and amounts are encoded as blobs, not restricted to the SQLite signed integer range.

## Reproduce

For the local Linux devnet test, SQLite 3.53.2 was built from [the official
amalgamation](https://sqlite.org/2026/sqlite-amalgamation-3530200.zip)
(SHA-256 `8a310d0a16c7a90cacd4c884e70faa51c902afed2a89f63aaa0126ab83558a32`).
The SQLite library is supplied at build time, not vendored. Use the RandomX and
SQIsign settings in [MINING.md](MINING.md) and [CRYPTO.md](CRYPTO.md).
Set `SQLITE_INCLUDE_DIR` to the directory containing `sqlite3.h` and
`SQLITE_LIBRARY` to the compatible SQLite library file, then build
`./nob store-probe`. Pass `build/store-probe` as the last argument to the
[devnet roundtrip](MINING.md).

The test compares a real signed spend and all UTXOs with Rust before the spend,
after restart, after an injected SQLite error partway through a write, and
after disconnecting and reconnecting the block. It also tests wrong-network
reopen, schema upgrade, and rejection of a genesis disconnect. For competing
branches, Rust and C both keep the incumbent at equal work and switch after an
extra proof-bearing block. The test checks reinstatement of the coin spent on
the displaced branch and exact UTXO parity after C restart, including rollback
after a corrupt candidate and an injected error midway through a reorg.
C verifies proof and signatures without a Rust runtime; Rust supplies the
reference blocks and UTXO snapshots.

The differential runner also compares both tips and the missing-body list
after each staged header and body.

## Persisted ineligibility

Schema v4 records a header as ineligible only after an unambiguous body
commitment and a definitive consensus failure against the exact parent state.
Malformed frame/body syntax, commitment mismatches, ambiguous Merkle evidence,
and unavailable verifier or storage do not invalidate a header. The store
excludes already indexed descendants, rejects new headers with a known
ineligible parent, and selects a new best eligible path if the old one was
affected. It preserves the validated active tip and UTXOs. Fallback ordering
follows the upstream work/body/active-tip/height/hash rule; ordinary tip
selection keeps its separate tie rules.

The unit fixture tests a committed invalid body and a healthy competing path
through reopen. Devnet interop tests that a verifier outage leaves the signed
block eligible for retry. Peer bans and legacy Rust `blocks.dat` migration remain separate work. This is a store and
integration probe, not a standalone node daemon.
### Pruned storage

Start the node with `--prune N` to retain the most recent N active block
bodies and matching undo rows (minimum 288). This permanently discards
older body and undo data from this database; keep an archival copy if you
need it. The chain header, work, genesis, UTXOs and historical seen-address
index are retained. Below the same floor, detached bodies outside the
current best-header path are discarded while their header metadata remains.
This also runs when enabling pruning on an existing chain. Disk pages may
be reused by SQLite without immediately shrinking the database file. Losing
fork experiments do not move the pruning boundary. For a reorg needing discarded undo, `submit_block`
reports both the fork height and the pruning boundary, matching Rust.

Restarting without `--prune` stops future pruning, not past pruning. The
durable boundary is visible as `info.pruned_below_height`; `get_headers`
serves old headers with null body metadata and `get_block` by height
identifies pruned bodies. `address_history` scans retained blocks;
`seen_addresses` and `utxos` still include the durable indexes. To regain
full history or enable `--txindex`, sync into a fresh archival database.

A small storage probe is part of the regular devnet suite. The longer
threshold check generates genuine proof-bearing devnet blocks with pinned
Rust, exercises an injected pruning write failure, and compares deep-reorg
rejection with a proof-bearing fork as well as both RPC
implementations at the CLI's real 288-block boundary:

```sh
cp tests/p2p/rust_prune_fixture.rs upstream/examples/c_prune_fixture.rs
cargo build --manifest-path upstream/Cargo.toml --locked --release -p scruple --example c_prune_fixture
python3 tests/p2p/prune_rpc_roundtrip.py upstream/target/release/scruple \
  build/scruple-c-node build/scruple-c-sync upstream/target/release/examples/c_prune_fixture
```

### Retained active state at startup

Before opening network services, the C daemon checks one committed chain
snapshot. It verifies active header identities, parent links and cumulative
work from genesis to tip, even where old bodies have been pruned. It also
requires nonempty, size-bounded bodies at retained heights. This detects
inconsistent database indexes; it does not replay RandomX or recalculate
block commitments. A legitimate pruning tombstone below the floor is not
a missing body. The check runs once per daemon startup, not for each
database handle. The store does check its independently recorded active tip
(height and hash) on every open, analogous to the Rust chain-tip metadata.
Schema 10 seeds the marker only after inspecting retained state during migration.
Extensions, disconnects, and reorgs update it in the same SQLite transaction
as the UTXO and active-height indexes. This detects a lost active suffix even
when the surviving rows still form a valid prefix. It cannot reconstruct a
coherently truncated legacy database without an independent trusted tip.
An incomplete retained chain stops startup without attempting
automatic repair. Check the datadir, recover from a known-good backup,
or resync using a separate datadir.

This is the C SQLite counterpart to the current Rust requirement that
missing bodies in unpruned history cannot be silently accepted while
reconciling storage. C retains headers and bodies in one row; its gate
does not imply a port of every Rust redb consistency test.
