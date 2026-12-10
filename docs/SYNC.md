# Native peer sync and local serving

`scruple-c-sync` syncs against one outbound peer or serves local peers on
devnet or testnet. It uses the [official Rust P2P protocol source](https://github.com/scruple-money/scruple/blob/153f59f5d04aca57f52b8c549892c8d08be22210/src/p2p.rs)
as the wire reference, together with the [spec](https://scruple.money/spec/).
There is no Rust RPC or Rust code in the C process.

With the RandomX, native SQIsign and SQLite build inputs from [MINING.md](MINING.md),
[CRYPTO.md](CRYPTO.md) and [STORAGE.md](STORAGE.md):

```sh
./nob sync
build/scruple-c-sync devnet chain.sqlite3 127.0.0.1 18333
python3 tests/p2p/sync_roundtrip.py /path/to/pinned-rust/scruple build/scruple-c-sync
```

Use a numeric IPv4 or IPv6 peer address. The command sends HELLO, requests
headers with the stored locator, answers PING, verifies each new header
against its recorded ancestry and PoW, and downloads missing bodies in
height order. Requested body IDs, full body validation and native SQIsign
checks precede durable state changes. Only one body request is in flight;
an optional final argument limits bodies per invocation (0 for headers only,
maximum 512). `more` means another round may be needed. `peer-end` means this
peer returned a short header batch and the local best header path has no
missing bodies. It does **not** establish the global network tip.

The loopback integration test fetches five Rust blocks including a signed
spend, exits and resumes from disk between batches, and compares the full
UTXO set with Rust. Public testnet sync and block relay are unverified.

## Serve data to local peers

Start a serve-only listener on a previously synced C chain store:

```sh
build/scruple-c-sync devnet chain.sqlite3 127.0.0.1 18333 --serve
# Port 0 selects an available port and prints it on startup.
```

The listener accepts only `127.0.0.1` or `::1`. It sends HELLO with its
active tip, allows PING before HELLO, and serves no chain data until the
remote HELLO has been decoded. Header replies use a single durable snapshot
of the best verified header path and the first matching locator, falling back
to the block after genesis. Block replies come only from the full validated
active or side-chain store. A request for an unknown or headers-only block
gets no block reply. The listener does not advertise or accept peer addresses.

Fresh Rust and C nodes download the complete fixture, including the signed
spend, from the C listener alone and match the source UTXO set. The Rust
node runs with DNS seeds disabled. The integration test also checks HELLO gating and serving
headers while their bodies are still absent.

Serve mode is persistent but serial and bounded: one inbound session at
a time, a 15-second handshake and per-frame deadline, a four-minute session,
and frame and byte caps. It does not update its own chain from inbound
announcements. A separate sync process can update the same SQLite store.
Concurrent peers, bidirectional relay, discovery and Rust ban/scoring policy
are not implemented.

## Isolated mining and relay

After sync, the same C executable can mine one bounded nonce batch and relay
the block with **devnet or testnet rules over loopback only**. Use a disposable v1 payout hash (the
64 hex digits after `xsl1:`):

```sh
build/scruple-c-sync devnet chain.sqlite3 127.0.0.1 18333 --mine-once PAYOUT_HASH 8192
```

C builds from the durable active tip with MTP, LWMA and the branch's RandomX
epoch seed. It requires the active tip, best-header tip and peer's HELLO tip to agree, refreshes the
peer state before committing, and locally validates the result. A stale or
incomplete parent is not relayed. The output `announced` means the P2P write
completed, not that a remote node accepted it. The integration test observes
a separate Rust node independently accepting the new tip, and checks that
the two UTXO sets still match.

A 32-byte payout hash and a nonce budget are required. You can also give
a starting nonce and, for fixture runs, a Unix timestamp. The budget is
1–65,536 hashes per call; exit code 3 means the budget was exhausted,
not that a new block was committed. At about 30 light-mode hashes/sec, 4,096
hashes take about 2¼ minutes; measured speed will vary. A fixture timestamp
still has to satisfy actual wall-clock consensus checks. Mining rejects
non-loopback addresses before opening a store.

```sh
python3 tests/p2p/testnet_roundtrip.py /path/to/pinned-rust/scruple build/scruple-c-sync
```

The testnet fixture starts a fresh Rust node with public peers and DNS disabled,
relays the first C-mined block, then uses a fresh C store to sync that block and
mine a second one from its synced tip. Test fixture windows keep CI bounded;
both candidates are built, hashed and fully validated at runtime.

This is coinbase-only, single-peer and one-shot. Block acceptance may race a
peer tip update after the refresh. Full transaction selection, in-flight
mining cancellation, persistent relay, and the public testnet mining gate
remain open.

For the public-network acceptance gate, use a host with outbound Scruple P2P
TCP access (the official testnet default port is 28333). Confirm the synced
tip against another independently connected node before mining and confirm
peer acceptance of the mined block separately from local storage or a
successful send. The isolated test is not evidence of public reachability.
