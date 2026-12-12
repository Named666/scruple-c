# Mine on an isolated devnet

`scruple-c-mine` searches nonces in C99 with Light-mode RandomX. It changes only
the 8-byte nonce, verifies the template's structure and Merkle commitment, and
emits the solved canonical block. It is **not** a standalone node. The Rust node
supplies the template and seed, handles the wallet, and accepts/rejects blocks.
The included RPC bridge talks to IPv4 loopback only and rejects non-devnet nodes.

From a clean checkout, first follow [PARITY.md](PARITY.md) to build the pinned
Rust reference and native RandomX. Then:

```sh
cargo build --manifest-path upstream/Cargo.toml --release --locked -p scruple --bin scruple
rx_header=$(find upstream/target/release/build -path '*/out/include/randomx.h' -print -quit)
rx_dir=$(dirname "$(dirname "$rx_header")")
RANDOMX_INCLUDE_DIR="$rx_dir/include" RANDOMX_LIBRARY="$rx_dir/lib/librandomx.a" ./nob mine
RANDOMX_INCLUDE_DIR="$rx_dir/include" RANDOMX_LIBRARY="$rx_dir/lib/librandomx.a" ./nob header-probe
RANDOMX_INCLUDE_DIR="$rx_dir/include" RANDOMX_LIBRARY="$rx_dir/lib/librandomx.a" ./nob solo-probe
./nob body-probe
python3 tests/devnet/mine_roundtrip.py upstream/target/release/scruple \
  build/scruple-c-mine build/header-probe build/body-probe \
  upstream/target/release/examples/c_parity_oracle build/solo-probe
```

The first half of the end-to-end test constructs and mines three coinbase-only
blocks entirely in C, without RPC or a running Rust node. Only afterward does
it start a fresh Rust daemon to confirm the block bytes are accepted. The
native probe is not a persistent or networked node.

The second half uses a disposable devnet data directory and ephemeral
wallets. It mines blocks 1–3, spends the matured first coinbase using the Rust
wallet, mines the signed spend in block 4, verifies the accepted header chain independently in C, and checks that both the tip and recipient UTXO survive a daemon restart. It also replays the four block bodies
through the C validator, compares the entire resulting UTXO set and fees
with Rust, and checks that reversing each C delta restores the preceding
state. Only the signature verdict comes from the pinned Rust oracle in this
test; the C production library has no Rust dependency and does not accept
spends without a verifier. It has no public peers.

To use the C miner against your own isolated Rust devnet:

```sh
upstream/target/release/scruple node --network devnet --data-dir ./devnet-data \
  --rpc 127.0.0.1:28532 --no-listen --no-dns-seeds
```

In another terminal, use a payout address from a dedicated devnet wallet:

```sh
python3 tools/devnet_mine.py --port 28532 --cookie-file ./devnet-data/.cookie \
  --address YOUR_DEVNET_ADDRESS --blocks 1
```

The low-level interface is `build/scruple-c-mine SEED_HEX MAX_NONCES`: stdin and
stdout carry binary blocks; stderr carries the block ID or error. Exit code 3
means the nonce budget was exhausted. The experimental worker is single-threaded,
with no pool protocol, stale-template refresh, or mainnet support in the bridge.

For the on-disk comparison, also build the [storage probe](STORAGE.md) and pass
`build/store-probe` immediately after `build/body-native-probe`.

The devnet integration runner also exercises a fresh **isolated testnet**
when given the storage probe. C constructs and mines block 1 using testnet
genesis and testnet RandomX difficulty, then persists it before Rust starts.
An isolated Rust node with networking disabled accepts the exact block. This
does not sync a public peer or mine on the public testnet chain.

## Verify standalone C RPC mining on isolated testnet

The standalone C daemon also handles the stock Rust CLI's default `mine`
RPC. The CLI sends the request; C constructs, hashes, validates and commits
the block. Starting from the real testnet genesis, this optional roundtrip
checks the unmodified `0x1f0fffff` target, a testnet Bech32m v2 payout,
acceptance and exact UTXOs on two independent Rust nodes over P2P, and
C's persisted tip after restart.

After building `./nob node` and the pinned Rust CLI:

```sh
python3 tests/p2p/sync_mining_testnet_roundtrip.py \
  upstream/target/release/scruple build/scruple-c-node
```

The fixture is explicitly loopback-only, with DNS seeds disabled on all
three nodes. It uses full-memory RandomX (allow roughly 2.5 GB for the
miner and extra memory for the validators). Mining time varies with luck
and hardware. This proves the local testnet consensus and relay path, not
access to or mining on the public chain.

## Operate a standalone C miner on testnet

The native daemon builds the template, hashes with official RandomX,
validates, stores, and relays the block. It does not use Rust RPC for mining.
The official Rust node in this runbook is an independent observer only.
The steps work for an isolated testnet; they are a verification procedure,
not a claim that a block has been accepted on the public testnet.

1. Build `./nob node` with the RandomX, SQIsign, and SQLite dependencies
   described in the [native build instructions](SYNC.md). Use a fresh writable testnet
   data directory, not one from a Rust node or another network.
2. Pick distinct, synced testnet peers. Set `RELAY_ENDPOINT` to a reachable
   numeric P2P endpoint and `OBSERVER_ENDPOINT` to an independently run Rust
   testnet peer's numeric P2P endpoint (bracket IPv6). The observer must be
   able to learn the block through the network, not directly from the miner.
   For a public run, first confirm the host can connect to both P2P ports
   and that the observer is following the public chain. Default testnet P2P
   and RPC ports are 28333 and 28332, respectively.
3. Set `PAYOUT_HASH` to the 64 hex characters **after** `xsl1:` in a v1
   address you control. This flag takes the address hash, not a Bech32m
   string, public key, or wallet secret. Start with exactly one block:

   ```sh
   build/scruple-c-node node --network testnet --data-dir ./c-testnet \
     --p2p 127.0.0.1:0 --rpc 127.0.0.1:28332 --no-dns-seeds \
     --mine-testnet "$PAYOUT_HASH" 1 "$RELAY_ENDPOINT" "$OBSERVER_ENDPOINT" \
     >c-testnet.log 2>&1
   ```

   This does not expose RPC or the P2P listener to the Internet; the
   configured relay is an outbound peer. Run on a different host or port
   from the observer's RPC. The miner waits until both peer tips match its
   validated chain. During hashing it rechecks the independent observer
   about every two seconds (when not waiting on I/O). It cancels the
   current search if the observer disagrees or stops answering, and
   rechecks both peers before committing a solution. A numeric tip
   probe has a three-second total dial-and-handshake budget.
   Add `--mining-threads 2` to use two parallel RandomX workers (1–64
   supported). Add `--mining-full-memory` if you can spare about 2 GiB
   for one shared dataset, plus validation/cache memory and per-worker
   overhead. These options also work with `--mine-devnet`. With neither
   option the daemon keeps its single-worker light mode. Both modes
   use the same official RandomX backend and validate blocks before relay.
   Replace the block count `1` with the literal `continuous` for an
   unlimited run. The worker starts the next search only after the
   previous block is observed and both peers agree with the validated
   parent. Stop the daemon with Ctrl-C or SIGTERM. If a committed block
   cannot be linked to the observer’s reported tip, mining stops even
   in continuous mode; the node keeps serving.
4. Record the height and hash from `Mined testnet block`. Neither that log
   nor a matching observer tip or linked header reply proves independent
   acceptance. If the observer is already ahead, the miner checks up to
   512 headers from the mined block to the exact hash and height in the
   observer's HELLO. It does not treat unrelated best headers as adoption. On the observer host, confirm the exact hash **by height**
   using the observer's own loopback RPC. Build the native client with
   `./nob rpc-client`, then run:

   ```sh
   build/scruple-c-rpc --rpc 127.0.0.1:28332 \
     --cookie-file ./rust-testnet/.cookie verify-testnet-block "$HEIGHT" "$HASH"
   ```

   Use the observer's actual RPC port/data directory. Keep the cookie and
   private wallet material local. The verifier prints only network, height
   and active hash on success. The older Python verifier is still available
   if you do not have the C client. Neither proves the observer was independent
   or connected to the public network; establish those when choosing it.

If the relay is unreachable, the observer is behind, or their tips differ,
do not bypass the checks. If a block is locally committed but the worker
cannot confirm it, the daemon remains online and does not roll it back;
check the independent active chain before reporting success. A failed or incomplete header reply is not a rejection. Stop the daemon after recording the result.

To rehearse the guarded workflow without any public peers, run
`python3 tests/p2p/daemon_testnet_roundtrip.py /path/to/scruple build/scruple-c-node`.
It compares the exact native-mined block and UTXOs across two loopback-only
official Rust testnet nodes. Add `--continuous` to verify two successive
blocks and stop the miner with SIGTERM.


For the release check on GitHub, run **C99 and Rust parity** manually with
`continuous_testnet` enabled. The step **Continuous full-memory mining
(isolated testnet)** reuses the normal pinned builds and checks consecutive
blocks on both Rust nodes, the UTXOs, the native RPC verifier, and graceful
shutdown. It logs the C and Rust revisions and exact accepted hashes. The
regular push and pull-request suite keeps its one-block testnet check.
None of these runs connects to the public testnet.

## Enable solo mainnet mining

First synchronize the C node and compare recent body-validated active blocks
by height against an independently synchronized public Rust node. Use the
[mainnet active-block check](RPC.md#compare-an-active-mainnet-block), including
after restart. A connected peer alone is not proof that the node is current.

Restart the C node with its existing C-only directory and explicit mining opt-in:

```sh
./nob node
build/scruple-c-node node --network mainnet --experimental-mainnet \
  --enable-mainnet-mining --data-dir ./c-mainnet \
  --no-listen --rpc 127.0.0.1:18332
```

This does not start a miner. It enables the private RPC methods
`get_block_template` and `mine`. Both require a negotiated peer and a
non-genesis validated tip matching the best header. The C-owned `mine` job
rechecks that tip between batches and commits only on the still-active
parent. Removing the flag restores the default validation-only behavior.

After checking public sync, use an address you own on mainnet. For a
one-block request, the official Rust CLI is only the RPC client; the C
node does the hashing, validation and relay:

```sh
scruple mine --network mainnet --rpc 127.0.0.1:18332 \
  --data-dir ./c-mainnet --to "$MAINNET_PAYOUT" --threads 2 --blocks 1
```

No Rust runtime is required on the C host. An authenticated local RPC
client can instead send `mine` with the JSON parameters
`address`, `threads`, and `blocks`. Keep the RPC cookie private and
provide an explicit payout address; do not store a wallet in the node's
data directory just to mine.

The isolated regression compares the exact Rust and C mainnet work
template after historical block 62. It does not verify a newly mined
public mainnet block. Confirm any first public result at its original
height on the separate Rust node before treating it as accepted.

## Native pool miner

The C work engine in `src/pool_work.c` mirrors the typed job and share rules
in Rust v0.0.6 `src/pool.rs` and `RandomXMiner::mine_pool_range`. It validates
the declared target against the header and treats the pool share target
as difficulty-derived, clamped so a valid block candidate always qualifies
as a share. It interleaves disjoint inclusive nonce lanes, scans them in
bounded cancellable chunks, and can change the share target between chunks
without replaying work. This uses the official RandomX backend in the parity
fixture; it does not replace RandomX or change solo mining.

`./nob test` exercises job validation, target disagreement, cancellation,
retargeting, and nonce overflow. In Rust parity CI, `./nob pool-probe` and
`tests/pool/compare.py` compare exact targets plus share nonces, hashes and
block-candidate flags against the pinned Rust miner.

The `scruple-pool-v1` JSON codec has all six server messages and the three
client messages. It keeps work validation separate from frame decoding,
preserves opaque job IDs (including UTF-8 and escaping), and compares
defaults, optional fields, and malformed frames against pinned Rust serde.
Run `./nob pool-json-probe` and `tests/pool/compare_json.py` with the built Rust
example to exercise the codec. This is not a connection or trust decision.

The transport-independent session gate follows Rust's Welcome, VarDiff,
clean/non-clean jobs, share accounting, and reconnect timers. It only
authorizes a share while its job ticket is still live; a clean job or
disconnect invalidates all older tickets even if a pool reuses their string
IDs. It bounds outstanding IDs to 128 and 1 MiB of ID bytes; when the bound
is reached it reports a resource event without replacing current work.
The socket adapter must reconnect or wait for a clean job on that event.
The application owns writes, queue ordering, and the actual worker lifecycle.

The optional transport uses [libcurl WebSocket support](https://curl.se/libcurl/c/libcurl-ws.html)
for WS and WSS. It assembles split text frames under the 256 KiB JSON limit,
discards binary data, and requires WSS trust-chain and hostname verification.
The default build, node, and solo miner do not link libcurl. To test the
transport on a POSIX host, install an up-to-date WebSocket-enabled libcurl
(API baseline 8.14.1), Python 3, and the OpenSSL command-line tool, then run:

```sh
./nob pool-ws-probe
python3 tests/pool/ws_loopback.py
```

For a separately installed libcurl, set `CURL_INCLUDE_DIR` (the directory
containing `curl/curl.h`) and `CURL_LIBRARY` (the shared library path); set your
loader search path as needed. The loopback fixture passes a pool transcript
through the C session including Hello, Welcome, Job, Submit, and ShareAck.
It also checks fragmented delivery, WebSocket ping, length limits, and WSS
rejection for untrusted certificates and incorrect hostnames. No public
pools are contacted by the transport fixture. It uses a synthetic digest.

Build the actual pool miner with the same libcurl plus the usual RandomX
include and library settings:

~~~sh
./nob pool-mine
build/scruple-c-pool-mine --pool "$POOL_URL" --network testnet --to "$XSL_PAYOUT" --threads 4 --mode light
~~~

Specify the network and give either a payout with --to (alias --address)
or an existing private wallet with --wallet. If both are present, --to
takes precedence and the wallet is not read. Wallet selection uses the
first non-change key, or the first key if every key is a change key, and
reports the address in the requested network's Bech32m format. The miner
does not write or create wallet files. For an encrypted wallet, supply
SCRUPLE_PASSPHRASE through the environment without placing it on the command
line. The pool miner uses the same wallet crypto as the wallet command:
OpenSSL with Argon2id support, or WALLET_LIBARGON2=1 at build time with the
libargon2 development package. Use a trusted WSS endpoint; plaintext WS
does not authenticate the server. The miner does not use node RPC. It defaults to light mode, accepts
1–64 threads, and shares one RandomX epoch across all lanes. Full mode
uses one approximately 2 GiB dataset plus a temporary initialization cache.
Use SIGINT or SIGTERM to stop. The final JSON includes total hashes and
server-reported accepted shares, rejected shares, and blocks found.
Those reports are not independent evidence of block acceptance.

The isolated runner fixture checks 19 actual RandomX nonce/hash pairs
against the Rust reference in each of light and full mode. It also covers
pre-Welcome work suppression, a clean replacement with a reused job ID,
reconnect, accepted/rejected accounting, wrong-network rejection, and
shutdown. This verifies a local pool exchange, not public-pool acceptance.
An independent loopback pool also compares C's Hello payout against the
stock Rust miner using plaintext and encrypted wallets, a leading change
key, an all-change wallet, and an explicit override. Automatic wallet
creation, hidden interactive passphrase entry and broader operator flags
are not implemented here. Live VarDiff and queue stress need more coverage.
