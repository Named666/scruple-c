# Prove a standalone C node on public testnet

The C validating daemon supports devnet and testnet. Named launch can
opt into experimental mainnet validation. The [loopback suite](../tests/p2p/named_node_roundtrip.py)
includes genesis, peer startup and replay of historical mainnet blocks 1–62.
Standalone mainnet mining is still disabled. See the [mainnet readiness review](MAINNET-READINESS.md).
The stock Rust
daemon supports all three networks. On 2026-12-16, fresh outbound-only C and
Rust `f93e2e6` testnet observers both reached height 1,941 and agreed on the
active tip; exact raw block bytes matched at that height. This records public
testnet observation only. Public inbound serving, public testnet mining and
restart/catch-up on the public chain have not been verified.

Prove sync and serving without a wallet, mining, or opening an Internet
listener. The outbound testnet observation above has run; use this procedure
to repeat it and extend coverage to restart and serving checks.

## 1. Start with a clean node and an independent reference

Use an authorized machine that can reach a current public testnet peer's TCP
P2P listener (normally port **28333**). A DNS result alone does not prove TCP
reachability or Scruple compatibility. Use a fresh C data directory and a
separately run, already-synced [official Rust testnet node][rust] for reference.
Do not reuse its data directory or make it follow the C candidate.

Build the C node and local read-only RPC client using the
[native build instructions](SYNC.md). On the C host:

```sh
./nob node
./nob rpc-client
build/scruple-c-node node --network testnet --data-dir ./c-public-testnet \
  --no-listen --rpc 127.0.0.1:29332 --no-dns-seeds --peer "$TESTNET_PEER"
```

Set `TESTNET_PEER` to the known public testnet peer's `HOST:PORT`, bracketing
an IPv6 literal. To test built-in bootstrap separately, start another fresh
directory without `--no-dns-seeds --peer "$TESTNET_PEER"`. Keep both RPC
listeners and auth cookies local.

## 2. Compare body-validated blocks by height

After the C node establishes a Scruple session, inspect its progress locally:

```sh
build/scruple-c-rpc --rpc 127.0.0.1:29332 \
  --cookie-file ./c-public-testnet/.cookie info
```

Choose a non-genesis height `HEIGHT` reached by both nodes. On the independent
Rust host, use its own local RPC endpoint and auth cookie:

```sh
build/scruple-c-rpc --rpc 127.0.0.1:28332 \
  --cookie-file ./rust-testnet/.cookie get-block "$HEIGHT"
```

Set `HASH` on the C host to the returned `hash`, then verify it:

```sh
build/scruple-c-rpc --rpc 127.0.0.1:29332 \
  --cookie-file ./c-public-testnet/.cookie verify-testnet-block "$HEIGHT" "$HASH"
```

Repeat at a newer height so the check covers live progress, not just a
shared ancestor. Restart the C node against its own directory and verify
the newest checked height again. A HELLO session, a header tip, or a
peer-supplied hash is not enough: the lookup by height must return a
body-validated active block. Record the C/Rust commits, date, tested heights
and hashes. Don't share cookies or secrets.

## 3. Prove serving separately

The outbound-only run proves joining and following; it does not prove that
other nodes can sync **from** C. On an authorized host, bind C's P2P listener
only to a test interface or loopback. Point a fresh Rust testnet consumer
at that C endpoint with its own built-in DNS disabled and no other peers.
Keep the independent public reference from step 1 separate. Confirm the
consumer reaches a non-genesis active hash matching both C and the
independent reference. Repeat after C advances while the consumer stays
connected. Keep RPC on loopback. A public IPv4 or IPv6 inbound result is a
separate check and requires an intentionally reachable listener.

Only after these checks, use the [one-block public testnet mining
procedure](MINING.md#operate-a-standalone-c-miner-on-testnet). Mainnet
enablement remains a separate software and verification milestone.

[rust]: https://github.com/scruple-money/scruple/tree/153f59f5d04aca57f52b8c549892c8d08be22210

## Offline historical mainnet evidence

The named-node test includes [historical blocks 1–62](../tests/p2p/fixtures/mainnet-prefix.json).
The inputs are canonical bytes and IDs from the official explorer's
[block endpoint](https://explorer.scruple.money/api/block/1). CI does not
contact the explorer or any live peer. The pinned Rust node first validates
the blocks from genesis. A fresh C node syncs them over loopback, serves them
to a second Rust node after the original source stops, and reopens the same
tip. The test compares exact block bytes, cumulative work, and UTXOs.
Block 26 spends one mature coinbase output with a signature; the fixture also
checks its fee, new outputs, and the coinbase fee reward. Block 61 is the
first target with 60 prior intervals; block 62 is the first to drop genesis
from the LWMA window. This is early-chain evidence, not proof of public
mainnet sync or readiness to mine.

An additional direct-RPC replay accepted canonical mainnet blocks 1–2,112
in C and compared every raw block, header, cumulative work and complete UTXO
set with Rust `f93e2e6`. C restarted at 2,111 before accepting 2,112, which
crosses the first RandomX seed transition. Reproduce with
`tests/p2p/fetch_mainnet_fixture.py` and
`tests/p2p/mainnet_transition_roundtrip.py`. This historical replay is
complementary to the live sync evidence below.

## Live mainnet observer evidence

On 2026-12-16, the outbound-only C observer caught up to the independent Rust
`f93e2e6` node at height 3,676, tip
`03eeb532cdf29c1c17b10b6324cc3f311150c5105589f799c4404bad5a1eaf24`. All
active consensus headers and per-block work matched from genesis. The full
8,342-entry UTXO set matched exactly, as did all 288 block bodies retained by
the pruned C node. After a clean restart, C recovered height 3,675, passed
SQLite integrity checking, and synchronized the next block.

For the serving check, an isolated Rust consumer connected only to an isolated
C copy. Rust accepted C-served blocks 3,406–3,676; the resulting headers,
work, retained block bytes and full UTXO set matched. This confirms observer
sync and serving at the recorded snapshot. It does not clear the remaining
crash-interruption, reorganization, adversarial peer, or mining-safety gates
in the [readiness review](MAINNET-READINESS.md).

The primary differential suite targets the pinned [Rust v0.0.7 release][v007].
For backward compatibility, the same CI job also repeats the historical
mainnet P2P/restart and isolated testnet mining/adoption checks against v0.0.6.
See the [v0.0.7 acceptance checklist](RUST-007-PARITY.md) for the remaining
gaps. Passing these isolated checks does not prove public-network operation.

[v007]: https://github.com/scruple-money/scruple/tree/653b6e82b6c9fb75383ddeda6c4c2bcf0b4570a1
