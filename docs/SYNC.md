# Native outbound peer sync

`scruple-c-sync` is an outbound sync command for devnet or testnet, not a
persistent network daemon. It reads the [official Rust P2P protocol source](https://github.com/scruple-money/scruple/blob/153f59f5d04aca57f52b8c549892c8d08be22210/src/p2p.rs)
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
UTXO set with Rust. The command does not listen, discover peers, serve blocks,
relay transactions, manage persistent peer pools, or implement Rust
peer ban/scoring policy. Public testnet sync and block relay are unverified.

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

## Bounded testnet mining with a second peer

`--mine-testnet-once` is an explicit testnet-only command; it does not relax
the loopback guard on `--mine-once`. It uses real wall time and an OS-random
starting nonce, with a range of 1–65,536 hashes. There are no clock/nonce
overrides. Give it two separate testnet nodes that can relay blocks to one
another, preferably run by different operators. Use numeric IPv4 or IPv6
addresses (pass a raw IPv6 literal without brackets). The same endpoint
cannot be specified twice, but that alone does not prove independence.

```sh
build/scruple-c-sync testnet chain.sqlite3 "$RELAY_IP" "$RELAY_PORT" \
  --mine-testnet-once "$PAYOUT_HASH" 8192 "$OBSERVER_IP" "$OBSERVER_PORT"
```

First bring the C database up to date; the one-shot initial sync downloads
at most 512 bodies. Both peers must advertise the locally validated active
tip, with no higher-work pending headers. C checks again after solving and
refuses to relay stale work. The coinbase-only block is validated and stored
by C, and sent only to the relay. No Rust RPC or wallet service is used.
`announced` means the write completed. `observer-tip HEIGHT HASH` means a fresh
HELLO from the second peer reported the exact block as its active tip.
Exit 3 is a spent nonce budget. Exit 4 means the block was stored and sent
but the observer didn't report that exact tip in the bounded observation
window. It is not a rejection: the observer might be behind or already ahead.
Verify acceptance against the independent node's active chain by height,
not by asking whether it has the block body. Tip claims are not authenticated.

`tests/p2p/testnet_observer_roundtrip.py` runs the production command with
two separate pinned Rust daemons and checks exact active-chain adoption and
UTXOs via their local authenticated RPC. It also checks wrong-network,
duplicate endpoint, forbidden override, and stale observer cases. Real public
testnet sync and mining remain unverified. This one-shot command does not use
the daemon’s mempool or continuous worker.

## Inbound header and block serving

The first C-owned inbound P2P slice is available as `./nob serve`. It opens an
existing C SQLite chain store, listens on the requested address and port, and
answers the Rust-compatible `HELLO`, `GET_HEADERS`, `GET_BLOCK`, `PING`, and
`GET_PEERS` requests. Header responses follow the persisted best-header path;
block responses include retained active or validated side-branch bodies.
Each connection applies Rust-aligned request ceilings in rolling 10-second
windows: 32 header requests, 512 block requests, and 8 peer-list requests.
Requests over the limit are ignored for the remainder of that window.
The daemon serves up to 128 simultaneous inbound sessions, with at most four
from one remote IP. Each session runs independently and opens its own SQLite
store handle; the setup handle is closed before the listener starts. Reaching
either cap causes new connections to be closed.

```sh
SQLITE_INCLUDE_DIR=/path/to/sqlite/include \
SQLITE_LIBRARY=/path/to/libsqlite3.so \
./nob serve
build/scruple-c-serve testnet ./testnet.sqlite3 0.0.0.0 28333
```

To publish a reachable address and a small static bootstrap list, pass numeric
addresses explicitly. IPv6 addresses use brackets:

```sh
build/scruple-c-serve testnet ./testnet.sqlite3 0.0.0.0 28333 \
  --external-addr 203.0.113.10:28333 \
  --peer 198.51.100.20:28333 \
  --peer '[2001:db8::30]:28333'
```

The external address is advertised in `HELLO`; configured peers are saved in
the C SQLite peer cache and returned in `PEERS`. Valid numeric peer addresses
received in a `PEERS` message are also cached, deduplicated, and capped at 256
entries, with the most recently supplied peers returned first. Hostnames are
discarded. The cache supplies connection hints only: this command does not
dial them, check their health, score or ban them, or save connection outcomes.

This development step exposes only already stored chain data. It does not yet
validate inbound blocks, accept or relay transactions, dial discovered peers,
discover peers automatically, score or ban peers, or persist peer health/ban
metadata. For combined operation use the persistent [node command](#persistent-local-node).

## Persistent local node

For the named launch, use `build/scruple-c-node node --network devnet|testnet`.
For public testnet acceptance, see [Prove a standalone C node](PUBLIC-NODE.md).
The same runtime also supports the original positional invocation below.
`--data-dir DIR` uses `DIR/chain.sqlite3` and `DIR/.cookie`; existing Rust
chain directories are rejected. `--peer HOST:PORT` is repeatable and uses the
same bounded outbound slots as `--sync-peer`. Named defaults follow Rust for
P2P and RPC ports on these two networks; use `--p2p 127.0.0.1:0 --rpc
127.0.0.1:0 --no-dns-seeds` for isolated tests. Explicit `--no-listen`
without a P2P override binds an ephemeral loopback socket but refuses incoming
sessions. See [RPC authentication](RPC.md) for optional static credentials.
Mainnet and non-loopback RPC remain unsupported.


Build with the same native RandomX, SQIsign and SQLite inputs as the sync
command. Run one process that both follows configured peers and serves its
committed chain:

```sh
./nob node
build/scruple-c-node testnet chain.sqlite3 0.0.0.0 28333 \
  --external-addr 198.51.100.20:28333
```

The named launch also supports experimental mainnet validation with
`node --network mainnet --experimental-mainnet --data-dir DIR`. An explicit
C-only data directory is required on experimental mainnet rather than using
the Rust CLI's `./data` default. The C node uses the Rust reference's
18333 P2P / 18332 RPC defaults and built-in seed names,
unless `--no-dns-seeds` is supplied. The opt-in is required before any
data directory or network is opened. Local tests cover mainnet genesis,
Rust HELLO, historical block replay, and restart. This does not establish
public chain sync or readiness for funds. Solo mining requires a separate
[`--enable-mainnet-mining` opt-in](MINING.md#enable-solo-mainnet-mining).

Bind to a local or public IPv4/IPv6 interface. Configure up to eight explicit
`--sync-peer HOST:PORT` endpoints (bracket IPv6 literals); hostnames resolve
through the system resolver. Explicit peers reserve slots first. Testnet
uses the three Rust v0.0.6 seed names on TCP 28333. An asynchronous resolver
expands their usable IPv4 and IPv6 records into deduplicated numeric endpoints
up to the eight-slot outbound cap; unresolved seeds are checked every 30
seconds while slots remain. Devnet has no automatic seeds. `--no-dns-seeds`
disables the built-ins, and repeatable `--seed HOST:PORT` supplies explicit
bootstrap names or IPs even when built-ins are disabled. Built-in testnet
DNS accepts only the public address classes used by the current Rust peer
policy. Explicit `--seed` remains a trusted C override for isolated networks
and can resolve to loopback or LAN addresses; current Rust applies its public
address restriction more broadly on testnet. When caught up with
four negotiated community peers, C graduates the oldest idle DNS seed aged at
least 20 seconds, at most one every five seconds. It protects in-flight sync
and reuses the freed slot. Below four community peers, C can also replace an
idle seed when all eight outbound slots have completed HELLO and a fresh
community endpoint has proved its reachability with a same-network HELLO.
It uses the existing same-source-IP feeler, holds one candidate for up to
60 seconds, rejects banned/duplicate endpoints or occupied non-loopback
IPv4 /16 and IPv6 /32 subnets, and reassigns the slot only after the seed
owner closes its connection. Plain gossip does not trigger a takeover.
If a DNS seed disconnects after HELLO without local retirement, C waits 45
seconds before dialing it again, matching the Rust seed cooldown. A failed
dial or incomplete HELLO keeps the exponential retry schedule. A learned
peer (including a saved hint) releases its slot if a TCP dial fails after
at least three unsuccessful attempts without HELLO. A connection that closes
before HELLO retains its retry slot and backoff. DNS seeds and explicit peers
retain their configured retry behavior. Authenticated `add_peer` promotes a
currently managed endpoint to explicit for the current run. Failure counters
are not persisted.
Rust can also choose a ready entry from a broader known peer book; the
C trigger covers the reachability-verified subset, not full peer-book parity.
An explicit `--external-addr IP:PORT` is included in
outbound and inbound HELLO messages; it must be a numeric address, with
brackets around IPv6. The node requests peer lists at handshake and every 30
seconds, stores valid numeric addresses in SQLite, and dials newly learned
addresses when a diverse outbound slot is available. Managed slots reserve an IPv4 /16
(including mapped IPv6) or native IPv6 /32 for live gossip, saved-peer replay,
and DNS seed candidates. Loopback is exempt. Configured peers and live
authenticated `add_peer` bypass the check; saved addresses are not promoted
to explicit peers on restart. Configured peers take precedence, followed
by eligible saved peers and DNS fallback. Candidate selection is still first-seen;
C does not re-rank the community peer book. Use listener port `0` to pick a free
one and read the actual port from the startup log. The existing concurrent
serving limits apply. Header replies use one SQLite read snapshot, and block
lookup searches active and side storage in one query, so a concurrent chain
change cannot mix parts of two committed views within a reply.

The daemon accepts `--max-inbound COUNT` (default 128, clamped to 1024;
non-loopback addresses are capped at four sessions each). `--no-listen`
or a zero limit rejects inbound sessions and suppresses the outbound
HELLO advertisement, even if an external address is configured. With
`--seed-mode`, the default is 256. At capacity, it makes space for newcomers
by favoring eviction of peers neither syncing nor served a recent sync response, then peers
that already received a peer list, then peers sharing an IP, then older
sessions. The ordinary policy never rotates at limits below sixteen.
Proactive seed-mode rotation requires four verified, shareable outbound
community endpoints; Rust can also use its broader healthy peer book.

Each active outbound endpoint has one persistent session; it negotiates
HELLO, requests headers, and downloads missing bodies on that same socket.
After catch-up it stays connected and receives live block and transaction
announcements while also answering peer requests. An idle connection uses
Rust's 30-second PING interval and 30-second matching PONG deadline. Failed
dials back off for 30, 60, 120, 240, then 480 seconds; successful negotiation
resets that schedule. Every 15 seconds the node checks for missed headers on
outbound sockets and up-to-date inbound sockets, and checks for missing bodies
within the peer's verified range. It keeps the original socket and doesn't
overlap header requests. Peer gossip is compared with pinned Rust in the
loopback fixture, including learning a second peer and restoring the saved
peer book after C restarts. Rust-equivalent seed-slot rotation, peer scoring,
bans and public-network policy remain unimplemented.
The node still serves its last validated tip when all peers are offline.
Optional loopback-only access to node status is documented in [Local node RPC](RPC.md). Mainnet daemon mode remains disabled pending the public-testnet acceptance gate.

### Bounded devnet daemon mining

```sh
build/scruple-c-node devnet devnet.sqlite3 127.0.0.1 18333 \
  --sync-peer 127.0.0.1:28533 --mine-devnet "$PAYOUT_HASH" 2
```

Mining is off by default. The opt-in devnet worker waits for a P2P HELLO and
a complete local best-header chain, then builds templates from admitted mempool
transactions. It uses one read snapshot to check each input against its recorded
coin and maturity, orders transactions by exact fee per byte, and adds the fees
to the coinbase. The pool lock and read snapshot are released before RandomX.
C uses txid as a deterministic tie-breaker; Rust leaves equal rates in its
randomized mempool map order. The worker owns its store handle and RandomX cache. The count is 1–100 **committed**
blocks; after that, only the worker stops. Shutdown and local tip changes
cancel work; the writer transaction checks the parent and best-header tip
again before accepting the result. Relay happens only after commit, through
the existing session queues. No Rust RPC backs the worker.

The differential test compares two live C announcements with the exact
blocks and unspent outputs on a separate official Rust node's active chain.
Rust also confirms a signed P2P spend mined by the worker. A fixed-time
comparison checks exact two-spend template bytes (excluding the starting
nonce), stale-input exclusion, reward, and UTXOs. The devnet worker does not implement parallel or full-memory mining or pool support.

### Guarded testnet daemon mining

```sh
build/scruple-c-node testnet chain.sqlite3 127.0.0.1 28333 \
  --mine-testnet "$PAYOUT_HASH" 2 "$RELAY_ENDPOINT" "$OBSERVER_ENDPOINT"
```

Use the testnet network, a v1 payout hash, a limit of 1–100 committed blocks,
and two separate numeric `IP:PORT` endpoints (bracket IPv6). Choose independently
operated, fully synced testnet peers; separate socket addresses alone do not
prove independence. The daemon rejects its own listener or advertised
address as either endpoint. The relay reserves one outbound slot. The observer is
probed over a distinct connection, excluded from outbound sync, and never
receives the worker’s direct block announcement. The worker requires both fresh HELLO tips to match C's locally
validated active and best-header tip before starting and after solving each
batch. Templates use wall time and OS-random starting nonces, with no fixture
overrides. The SQLite commit checks the current parent again.

After storing a block, C queues it on the configured relay's existing socket.
It continues mining only when a fresh observer HELLO reports that exact
block as the active tip. If relay queuing fails, the observer is unavailable,
or it reports a different tip, the worker stops; the node stays up and a
locally committed block is not rolled back. An observer already ahead also
stops the worker conservatively. HELLO is a peer claim; for public acceptance
verify the exact active-chain block by height on an independent node.

The local differential test compares exact adoption and UTXOs via RPC on two
isolated official Rust testnet nodes. Public testnet acceptance is not verified.

### Live block intake and relay

After negotiating HELLO, the node accepts full block announcements on
either direction of a negotiated peer connection. One worker validates each candidate independently of periodic
outbound sync. It checks RandomX for new headers, verifies full body rules
and signatures against the known parent body, and uses the same atomic fork
choice and UTXO/index updates as sync. The `--txindex` option works for both
serve and node modes. Change index settings only while other processes using
the database are stopped.

Each session can enqueue at most 16 unsolicited announcements per 10-second window. The
global intake FIFO holds at most eight full blocks, plus one under validation.
If the parent body is missing but the candidate header is already verified,
the worker checks the wire shape, the exact header and dual Merkle root,
and unique transaction IDs before retaining the candidate. The separate
pending buffer matches Rust's 256-body and 64 MiB caps, keeping lower-height
candidates when space runs out. A body is fully validated against its parent
only after the parent commits. The worker drains ready children immediately
after an announcement and also checks durable state while it has pending
work, so a separate sync can satisfy a dependency. If an announcement lacks
known ancestry, C sends `GET_HEADERS` on that same connection. It allows one
request at a time, a 15-second reply window, and at least five seconds between
requests. It registers only a reply anchored to the sent locator, using
the same PoW and ancestry checks as outbound sync. An unsolicited header
batch is ignored. Once the batch is verified, the same socket requests missing
bodies in height order on the best path through the batch tip. C keeps one
requested body per session (Rust allows 16), deduplicates that hash across
inbound sessions, and advances only when the exact body is committed. An
unrelated announcement cannot satisfy the request. A 15-second timeout
releases the claim so another qualified peer can take over. The same peer
can retry that batch on a subsequent repair tick after a 15-second cooldown. If a full 512-header reply adds verified headers and the announced
tip is still unknown, the node requests the next page on the same connection,
anchored to the last verified header. An empty, short, invalid, or no-progress
page stops paging. Each episode is capped at 256 requests, spaced at least
five seconds apart, with one outstanding reply or validation per session.

When a peer's announcement becomes the active tip, the node notifies
other negotiated sessions **after commit**, provided the tip reaches the best
known header height. As in Rust, only handshaken peers
whose recorded height is within 16 blocks of the new tip are eligible;
the originating connection is excluded. Each session queues at most eight
committed block IDs. Its own socket worker reads the body from durable
storage and sends the frame. An outbound sync client matches requested
block responses by hash, ignoring unrelated announcements within its
existing skip budget.

A loopback Rust producer and Rust consumer reach the same signed-spend
UTXO set through the C node alone. A wire witness that never requests
blocks receives the unsolicited frames, and neither their source nor a
peer that has not sent HELLO receives an echo. A separate regression sends
three Rust-mined bodies in reverse order after a headers-only pull and checks
that C reaches the same tip and UTXOs without polling or retransmission. It
also starts from genesis and checks that an unknown tip makes C request,
register, and use the missing headers on the announcing connection.
The same notifications reach eligible outbound sockets. Mining inside the
daemon is not implemented.
