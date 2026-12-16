# Local node RPC

RPC is off by default. On devnet or testnet, add a literal loopback RPC
endpoint with `--rpc`. This is separate from the positional P2P listener:

```sh
./nob node
build/scruple-c-node devnet ./devnet/chain.sqlite3 127.0.0.1 18333 \
    --rpc 127.0.0.1:18332
scruple info --network devnet --rpc 127.0.0.1:18332 --data-dir ./devnet
```

Create the data directory first. IPv6 loopback uses `--rpc '[::1]:18332'`;
port 0 logs the assigned port. Non-loopback addresses are rejected.
Use a different data directory per node. On each RPC start C atomically
creates or rotates `.cookie` beside the chain database, with 0600 permissions.
The server rejects unsafe existing cookie files instead of replacing them.
As in Rust, the cookie is private and not printed or returned in RPC output.

A node can keep a stable loopback credential across restarts: set
`SCRUPLE_RPC_TOKEN` or pass `--rpc-token` (which takes precedence). Both
accept 32–512 printable, non-whitespace ASCII characters or a token file.
Prefer a token file to an inline argument, which may appear in shell history
or process listings. C only reads a regular, non-symlink token file owned by
the effective user with mode 0600. Keep it separate from the chain directory
if desired. The active credential is atomically published in the standard
`.cookie` for stock Rust RPC clients. Omit the option and unset the
environment variable to return to a fresh token on every startup.
Use `--rpc-cookie PATH` to publish a second mode-0600 cookie for local
clients. For example, the stock Rust CLI accepts `--cookie PATH`. C creates
missing directories privately, refuses symlinks in the output path, and
will only replace an existing mirror if it still matches the active
credential or the standard cookie from the previous startup. Keep the
mirror in a directory that other users cannot write to. Each file is
published atomically, not as a pair. If publication of the second file
fails after the standard cookie is updated, RPC does not start. Non-loopback RPC is not supported yet.

Send a JSON request such as `{"method":"info"}` in an HTTP POST, using either
`X-Scruple-Cookie: <token>` or HTTP Basic auth with `__cookie__:<token>`.
`params` is optional and may be a JSON object or null. The wire format follows
[pinned Rust Scruple RPC](https://github.com/scruple-money/scruple/blob/153f59f5d04aca57f52b8c549892c8d08be22210/src/rpc.rs);
this isn't JSON-RPC 2.0. Missing/incorrect auth returns 401. Other HTTP verbs
return 405. The response envelope is `{"ok":true,"result":{...}}` or
`{"ok":false,"error":"..."}`.

**Implemented:** `info` with active tip and best-header height, genesis hash,
network parameters, next target, UTXO and mempool counts, peer hints,
negotiated connection count and transaction-index state. Chain fields are
read in one committed store snapshot, including the active mempool view.
Peer counters are live samples; C reports its persisted peer hints rather than Rust's full combined
peer list. ban_count and peer scores come from process-local policy state;
bans expire after one hour and are not persisted. Pruning and clock-warning
tracking remain unavailable. DSProof RPC and relay support are implemented. A new local connection is closed after each bounded request.
The worker serializes local RPC requests and never holds the chain snapshot or
pool lock while writing a response.

### Query wallet addresses

Send `{"method":"seen_addresses","params":{"addr_hashes":["<64 hex characters>"]}}`
to find addresses that have appeared in confirmed outputs or in the current
mempool. Previously confirmed outputs remain seen after spending or a reorg.
The result is a list of distinct lowercase hashes in first-request order.

Send the same `addr_hashes` parameter to `utxos` for confirmed unspent
outputs, with exact outpoints, original transaction IDs, amount, address
version, and next-block coinbase maturity. Pending spends don't hide
confirmed outputs; wallet software tracks those separately. The index
follows the active chain, not retained side branches. Both methods require
an explicit list of up to 1,000 address hashes; `[]` returns `[]`.
C reports a read error rather than return a partial wallet result if it
cannot assemble the full response within its memory limit.

The pinned Rust CLI can use a wallet rather than an explicit payout address
by replacing `--to '<devnet payout address>'` with `--wallet ./wallet.json`
in the mining command below. The client rotates payouts to unused wallet
addresses. Its `balance` command also works against the C RPC.

### Read circulating supply and the rich list

Send `{"method":"utxo_analytics"}` on the authenticated loopback RPC. This
C-node extension provides data for the desktop visualizer. The official
Rust v0.0.7 GUI gets its equivalent data in-process; stock Rust does not
offer this RPC.

Every success includes `state`, the active `height`, and `tip_hash`. Only
`ready` includes the summary and up to 20 funded addresses. Amounts in
grains and UTXO/address counts are decimal strings to preserve uint64
precision. Match the returned tip hash with the UI's current tip before
showing any figures. Do not treat a missing summary as an empty chain.

`deferred` means the best header is ahead of the active body-validated
tip, matching the upstream GUI's initial-download gate. `pending` means
a read is queued/running or waiting for the next allowed scan.
`unavailable` means no current snapshot could be served. The read uses
one bounded, cancellable worker with its own read-only SQLite connection,
reuses the result only for its exact tip, and starts at most one scan per
30 seconds. No wallet or chain state is modified.

### Read recent miner dominance

Send `{"method":"miner_dominance"}` on the authenticated loopback RPC.
The C node counts the first coinbase output in up to the 100 most recent
available active blocks, excluding genesis. The result has the same
`state`, `height` and `tip_hash` fields as `utxo_analytics`; when ready, it
adds `dominance_window`, `unique_recent_miners`, and `recent_dominance` (up
to eight address/count pairs). Compare the exact tip before displaying
it. Pruned bodies do not count, so the window can be smaller than 100.

Counts match Rust v0.0.7's descending count and ascending address order.
Unlike UTXO scans, this bounded read can run during initial download, at
most once every two seconds while headers are ahead. It shares a
cancellable read-only worker with UTXO analytics and does not change the
wallet or chain. Stock Rust does not expose this C-only endpoint.

### Inspect connected peers

Send `{"method":"peers"}` to list current inbound and outbound TCP sessions
in session ID order. The result includes the effective peer address, a
permitted advertised address when available, best known height, time
connected, time since a frame was last received, and the last measured
ping round-trip time. RTT is null until this node receives a matching
pong. `misbehavior_score` reflects the current canonical IP’s live score.
`ban_list` returns rows sorted by IP with score, reason, banned_at, expires_at
and remaining_secs. Score and ban state lasts only for the daemon process.
Rust/C parity currently covers pre-HELLO PING penalties and threshold/expiry
response shape; invalid consensus and signature penalties remain incomplete.

### Add a peer without restarting

Send `{"method":"add_peer","params":{"peer":"<host>:<port>"}}` over the
authenticated RPC. The `address` alias is accepted; if both keys appear,
`peer` wins. IPv6 literals use brackets. An accepted call schedules an
outbound connection and saves the resolved numeric endpoint for restart.
It does not assert that a handshake or sync has finished; check `peers`
or `info` for that. Duplicate endpoints are idempotent, and the daemon
rejects self-connections and enforces its eight managed outbound slots.
Private addresses may be specified by the authenticated operator, but a
non-loopback peer cannot introduce them through gossip.

### Raise a pending transaction’s fee

Send `{"method":"bump_tx","params":{"bump_hex":"<canonical TxBump hex>"}}`
to submit an ownership-proven fee bump. The request carries a signed
replacement transaction and any authorizations needed to reduce or remove
outputs. C rechecks the active chain and current conflicts before accepting
the replacement, then relays the original `TxBump` bundle to connected peers.

The result gives `txid`, `fee`, `bytes`, and the ordered `replaced_txids`.
The official Rust wallet’s `bump-fee` command works against this local RPC.
`dsproofs` lists verified double-spend alerts, whether received from a peer
or generated when a correctly signed transaction conflicts with a known
pending spend. An unauthorized fee bump flags only the original spends
whose required owner proofs are missing or invalid. Each row identifies the outpoint, original
transaction and conflicting transaction. Affected pending transactions
set `double_spend_detected`, and `info` reports the total. C rejects the
conflicting spend, ignores repeats and legitimately superseded old
transactions, and clears outdated proofs when their exact inputs no
longer match the accepted chain.

### Read wallet transaction history

Send `{"method":"address_history","params":{"addr_hashes":["<64 hex characters>"]}}`
for the requested addresses' pending and confirmed history. An omitted,
null, or empty address list returns no rows. The response puts pending
transactions first (ordered by transaction ID), then confirmed transactions
from newest to oldest (reversing transaction order within each block).
Each row includes direction (`mined`, `received`, `sent`, or `self`), net
wallet amount in grains, full fee, confirmations, wallet inputs and
outputs, outputs to other addresses, and the canonical transaction bytes.

Set `include_mempool` to false to exclude pending transactions. Page with
`offset` (default 0) and `limit` (default 100, capped at 1,000). A single
committed view supplies the confirmed chain and historical prevouts. C
returns an error rather than an incomplete page if the local scan deadline
or response memory limit is exceeded.

### Read a block

Send `{"method":"get_block","params":{"height":0}}` to read genesis, or
use `"hash":"<64 hex characters>"`. A valid height takes precedence
over a hash string. Height follows the body-validated active chain;
hash lookup also returns retained side-fork blocks. Neither selector
returns header-only entries. Both return the canonical block bytes in
`raw_hex` plus header fields and transaction IDs.

Set `"verbose":true` to include decoded transactions, outputs, previous
outputs and fees. The C daemon reads active-chain undo data when available
and follows the queried block's actual ancestors otherwise. It does not
resolve a side-fork spend against the active block at the same height.
One committed read snapshot covers lookup and prevout resolution, and
the response grows only as needed up to a fixed limit.

### Get a mining template

Send `{"method":"get_block_template","params":{"address":"<payout address>"}}`
to get a full candidate for the active, body-validated tip. The payout may
be a Bech32m address on the active network or a legacy `xsl1:` or `xsl2:`
address. The template includes eligible mempool transactions by fee rate
and pays their fees to the coinbase. The response contains `height`,
`prev_hash`, `merkle_root`, `timestamp`, `target_bits`, `target_bits_u32`,
`seed_hash`, `tx_count`, `header_hex`, and `block_hex`. The starting nonce
comes from the OS random source for each request.

The pinned Rust solo miner interoperates with the C node on isolated devnet:

```sh
scruple mine --continuous --blocks 1 --network devnet \
    --rpc 127.0.0.1:18332 --data-dir ./devnet --to '<devnet payout address>'
```

Without `--continuous`, the stock Rust CLI uses the synchronous `mine` RPC.
It accepts an `address`, 1–100 `blocks` (default 1), 1–64 `threads` (default
1), and boolean `full_mem` (default false). The C node does the hashing
with official RandomX in a dedicated job, and returns the accepted blocks
with transaction count, size and total hashes. The light-mode cache and
full-memory dataset (roughly 2 GB) are shared among mining threads. Only
one synchronous job runs at a time; ordinary RPC remains available during
mining. Node shutdown cancels the job. Like Rust's synchronous path, this
mode does not restart on a new peer tip; for live progress and stale-tip
cancellation, prefer `--continuous`.

On mainnet, both RPC methods require [explicit solo-mining opt-in](MINING.md#enable-solo-mainnet-mining).
The native RPC job checks for a peer and the same validated tip between
batches; if the tip advances or the last peer disconnects, submit a fresh
`mine` request after rechecking sync.

These tests do not require a Rust node alongside C for mining, and do not
verify public-testnet operation. Some address diagnostic strings and
exact fee-rate tie ordering differ.

### Submit a full block

Send `{"method":"submit_block","params":{"block_hex":"<full block hex>"}}`
to the authenticated loopback server. A block must be canonical, no more
than 1 MB, and build on a full validated parent. The native node checks
the header and proof of work, validates the body, and returns `height`,
`hash`, and `became_tip` only after committing it. A valid losing block can
be retained without changing the active chain. A winning block is
announced before any newly readmitted spends from detached blocks.

The RPC worker lazily owns a separate light-mode RandomX cache; it
does not hold its chain snapshot during hashing. Some invalid-block
error strings still differ from Rust.

### List active headers

Send `{"method":"get_headers","params":{"from_height":0,"count":100}}`
to page through the active chain. Without `from_height` the page ends at
the body-validated tip. `count` defaults to 100 and is capped at 2,000.
The response includes the active `tip_height` and ascending header rows,
each with its own work (not cumulative work), transaction count and block
byte size. It excludes side branches and headers whose bodies are not yet
validated. Metadata comes from one committed snapshot; transaction counts
require only the block's short count prefix, not decoding its transactions.
Pruning is not implemented.

### Read a transaction

Send `{"method":"get_tx","params":{"txid":"<64 hex characters>"}}`.
Pending lookups work without an index. Start the daemon with `--txindex`
to also find confirmed transactions on the current active chain. The
result includes canonical signed bytes, both transaction IDs, resolved
input amounts and addresses, outputs, fee and fee rate. Confirmed results
also include the block hash, height, timestamp, transaction index and
confirmation count. Detached blocks remain readable via `get_block`;
`get_tx` does not return their stale index locations.

The ban_list response is ordered by canonical IP string and exposes
remaining duration as integer seconds. Unlike chain and wallet queries, its
data is in-memory and resets on process restart.

The RPC copies just the matching pending entry under the pool lock and
checks its recorded inputs against the active chain before returning it.
This keeps a mined or invalidated spend from incorrectly appearing pending
after a chain change. For a pending spend, `double_spend_detected` reports
a live verified alert related to that transaction.

### List the mempool

Send `{"method":"mempool"}` to read the pending transaction summaries,
including the count, total bytes, and each transaction's ID, fee, byte
length, fee rate, and input/output counts. Treat the list as unordered.
Like `get_tx` and native block templates, the view excludes inputs that are
spent, replaced, or immature against the active chain; expired entries are
also excluded. `info` uses the same totals.

On native peer or miner tip changes, the daemon evicts expired or invalidated
entries in one pass. Admission also rechecks after the active tip changes
through another process, so a stale entry cannot keep a replaced outpoint
reserved. After a native peer reorg commits, the daemon rechecks valid
non-coinbase spends from detached blocks against the new active chain and
re-announces newly readmitted transactions. It visits at most 4,096 old
bodies and 4,096 candidate spends per reorg using one block buffer.
An independent offline sync process does not notify a running daemon of
detached spends.

### Submit a signed transaction

Send `{"method":"submit_tx","params":{"tx_hex":"<signed transaction hex>"}}`
to the authenticated loopback endpoint. The node verifies the signed wire
transaction and returns its transaction ID, fee, byte length, and
`fast_fluff` setting. By default, it starts Dandelion stem relay and arms
the embargo even if no peers are connected yet. Set `"fast_fluff":true`
to broadcast to current peers immediately. Identical admitted submissions
are idempotent. Success means local pool acceptance, not remote acceptance
or confirmation. If the active tip changes during signature verification,
retry against the new state.

The validation path does not hold the pool lock during signature
verification. Conflict proofs, fee bumps, full admission error text and
several P2P relay policies still differ from Rust.

**Still open:** public/LAN RPC, persistent static tokens, pruning-aware
responses, exact Rust error text and request parser parity, and full wallet
lifecycle or node-daemon CLI parity. This RPC supports wallet queries,
transaction/block submission, fee bumps, mining templates and synchronous
mining; it does not yet expose the complete Rust wallet command groups or
continuous daemon controls. There is no unauthenticated health endpoint.

`tests/p2p/rpc_roundtrip.py` compares the entire stable `info` response from
the same committed chain on C and the pinned Rust node, then runs the actual
Rust `info` CLI against C. It also checks HTTP auth and limits, rotation, and
shutdown with a partially read request.

`tests/p2p/block_rpc_roundtrip.py` compares compact and verbose block data
with pinned Rust, including a signed spend carried onto a side branch after
a reorg. It also checks headers-first lookup, typed selector errors, and
transaction lookup before and after a signed spend is mined, with and
without a transaction index and after the containing block is detached.
It also compares paginated header results and shows that pending and
detached headers are not returned.

`tests/p2p/submit_rpc_roundtrip.py` submits two Rust-signed spends to C,
checks Rust-compatible acceptance, conflict and request handling, and
verifies that a separate Rust peer receives and mines the exact spends. It
also compares mempool metadata and totals with Rust before and after mining.

`tests/p2p/reorg_mempool_roundtrip.py` compares a native reorg with Rust:
a shared-ancestor spend is restored and re-announced after the new tip,
while a spend using a detached-only input is not restored.

`tests/p2p/submit_block_rpc_roundtrip.py` compares exact submission outcomes
on Rust and C, and verifies that a separate official Rust peer adopts the
native node's winning tip and UTXOs after a reorg.

## Native read-only client

`./nob rpc-client` builds `build/scruple-c-rpc` without Rust, Python, or
a third-party HTTP library:

```sh
build/scruple-c-rpc --rpc 127.0.0.1:28332 --cookie-file ./c-testnet/.cookie info
build/scruple-c-rpc --rpc 127.0.0.1:28332 --cookie-file ./c-testnet/.cookie get-block 0
```

`info`, `get-block HEIGHT`, `seen-addresses [HASH ...]`, and `utxos [HASH ...]`
print the JSON result without the outer RPC envelope. Each hash is a
64-digit address commitment; an empty hash list returns an empty result.
The CLI contacts only a numeric IPv4 or IPv6 loopback address, does not
resolve hosts or use proxies, and accepts only an owned, non-symlink mode
0600 cookie file. The default network deadline is 10 seconds per request
(`--timeout-ms 1..60000`), with bounded HTTP headers and an 8 MiB reply cap.
This is a local read-only tool, not a general HTTP or RPC client.

The C library also exposes typed `xsl_rpc_client_submit_tx` for already-signed
transactions. It uses that same authenticated numeric-loopback transport and
checks the exact txid, fee, byte length and relay mode in the reply. If the
request may have reached the server but the receipt is missing or does not
match, the result is **unconfirmed**, not rejected. Check that exact txid
before any retry. The CLI remains read-only. A wallet caller still needs to
bind the node to the intended network and reserve selected inputs safely.

## Compare an active mainnet block

The read-only native RPC client accepts `verify-mainnet-block HEIGHT HASH`.
Choose a non-genesis height and obtain its active hash from a separately
synchronized Rust mainnet node using that node's own loopback RPC and cookie.
Then on the C node's host:

```sh
./nob rpc-client
build/scruple-c-rpc --rpc 127.0.0.1:18332 --cookie-file ./c-mainnet/.cookie \
  verify-mainnet-block "$HEIGHT" "$HASH"
```

The verifier checks the network and the block returned **by height**, not
whether a matching header or a side-chain block exists. Use the actual
ports and data directory, and keep both RPC listeners private. Matching one
block does not by itself prove that the C node can stay synchronized or mine.
