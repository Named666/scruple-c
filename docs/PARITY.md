# Compatibility gates

## Target release and moving upstream

**Release parity target:** Scruple Rust `v0.0.6`, commit
`153f59f5d04aca57f52b8c549892c8d08be22210` (2026-12-09). Use this immutable
revision for reproducible parity fixtures and release gates. The moving Rust
`master` tip was checked on 2026-12-12 at
`e6f59ec4100bfa362139805886076daa61a1556f`; the audit below still uses the
pinned release as the behavioral reference.
That moving branch is a forward-port watch, not the parity gate. Recheck it
when starting a new audit and record the exact observed SHA; do not silently
move release fixtures. The protocol spec remains the source for intended
consensus rules, with any code/spec disagreement documented and resolved.

Parity is audited in two non-overlapping products:

- **Node/core parity** (this document): consensus, chain state, P2P, mempool,
  storage, mining, wallet/key custody primitives, RPC, and headless CLI. These
  are implemented in C under `src/` and `tools/`. A node feature is counted
  here once, regardless of which GUI later calls it.
- **GUI parity** ([GUI inventory](../gui/PARITY.md)): screens, user journeys,
  presentation, desktop/mobile host integration, and packaging. The GUI may
  depend on a node RPC/API that is missing; that dependency is named there but
  its implementation is owned and tracked here.

The current `gui/` is a browser-hosted WebCross/BaseDOM project. It does not
run a node, implement consensus, hold wallet keys, sign, or mine. Do not count
its read-only screens as node features, and do not duplicate node feature work
as GUI logic. Platform-specific packaging may use an equivalent native host
only after the same user-visible workflow and security boundaries are tested.

The pinned Rust commit is the executable compatibility reference. The protocol spec explains the intended consensus. If they disagree, record the exact test vector and resolve the discrepancy explicitly; do not normalize disagreements away.

| Scope | Evidence / follow-up |
| --- | --- |
| Wire syntax and commitments | Differential corpus exercises the Rust decoder and hash functions directly. It compares success values, canonical bytes, and error categories, including truncation, malformed inputs, multisig layouts, odd Merkle trees all genesis networks, and the reorg-safe spend digest. This does not cover signature or consensus validation. |
| PoW and consensus | Differential checks cover compact targets, exact-width work and LWMA arithmetic, epoch selection, and light-mode RandomX digests and declared-target results. C checks header ancestry, MTP-11, future drift, expected difficulty, branch epoch seed, cumulative work, and light-mode proof against a supplied validated index. C block validation stages reversible UTXO changes and requests signature checks through an explicit callback. Devnet tests match fees and UTXOs against Rust and restore parent state using the inverse delta. The optional native verifier is exercised at devnet, and durable fork-aware header/body indexes plus atomic reorg behavior have targeted Rust/C tests. Broader consensus coverage remains required: finish the UTXO state-transition, rejection, maturity, and generated fork/reorg cases. |
| Mempool and persistence | Match policy decisions and observable state, including replacement, restarts, undo and pruning. Do not require identical database internals. |
| Node wallet/key primitives | Wallet keygen/signing interoperate both ways with Rust; deterministic SQIsign key bytes, BIP-39 encoding/seed normalization, BLAKE3 HD child seeds, mnemonic-to-address derivation, address formatting/parsing, and deterministic BYOE derivation/rejection rules have differential CI gates. Linux sidecar wallet locks match exclusion, release, 0600 mode, and missing-parent creation. C also has an atomic 0600 wallet-file replacement primitive with nested-directory creation. A native read-only wallet CLI supports Rust legacy and v1 payloads for `list`, `pubkey`, and authenticated loopback `balance`. Balance output is Rust-checked across maturity, freezing, pending spends, conflicts and confirmation; the C command never saves reconciliation changes. Native fresh-wallet creation and BIP-39 recovery produce Rust-readable v1 files. Existing address append matches the tested Rust receive sequences without discarding wallet metadata. Native rescan discovers receive/change records from UTXOs and the ever-seen address index, including spent-only addresses; Rust’s saved history reconciliation is not yet ported. A native transaction builder signs explicit v1 inputs and exact outputs, verified by independent C and Rust nodes in isolation. The devnet CLI supports explicit-input `send-devnet` and `pay-devnet` for one recipient with fee-aware input selection, automatic change derivation/persistence, and durable reservation. Read-only pending status checks the exact saved spend in the mempool or in the active block by height. Explicit-coin fee, Send Max and change previews match pinned Rust without keys or writes. The native read-only preview CLI feeds validated mature UTXOs from authenticated loopback C or Rust RPC into the Rust-matching selector and exact quote, excluding saved frozen and pending outpoints. Batch/multi-recipient sends, reservation reconciliation after restart or uncertain delivery, public-network wallet sends, and broader Rust wallet CLI parity remain open. GUI presentation and workflow gaps are tracked only in [the GUI inventory](../gui/PARITY.md). Continue P2P/RPC behavioral comparisons and map the full Rust test suite. |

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

## Full v0.0.6 node/core audit and remaining work

Audited C baseline (2026-12-12): main `fd05760cf76ced09f8b8d2ce6cfb0973321fa269`, compared to pinned Rust v0.0.6 and reviewed against moving Rust `master` at `e6f59ec4100bfa362139805886076daa61a1556f`. The exact C head passed GitHub workflow [#580](https://github.com/Named666/scruple-c/actions/runs/48953651705). This is the repository's current CI result, not proof of the full upstream Rust workspace suite or public-network acceptance.

**Remaining gates, traced to code:**

| Gate | Rust reference vs. C implementation | Proof still needed |
| --- | --- | --- |
| Standalone public testnet | Rust's `tests/testnet_vps.rs` and `src/p2p.rs` exercise operator and peer paths. C's `tools/mine.c` and `src/node_miner.c` mine standalone; two independent Rust nodes accepted consecutive C-mined blocks at unchanged testnet difficulty in isolation. PR #60 adds a manual workflow option, not a public test. | Sync on public testnet, mine and relay as C, and check that a separate Rust node returns the exact C block hash at its original active-chain height. |
| Pool mining | Rust `src/main.rs` dispatches pool mode to `src/pool.rs` (`scruple-pool-v1` over WebSocket/TLS). C has an opt-in native pool CLI, with light/full RandomX, bounded queues, WS/WSS, reconnect, an explicit network, and explicit or wallet-selected payouts. An isolated pool verified exact Rust-oracle shares, clean job replacement, and reconnect. | Match Rust wallet creation, passphrase prompting, and remaining CLI options; exercise live VarDiff/backpressure and public-pool operation separately. |
| Wallet sends and recovery | Rust `src/main.rs`'s `Send` and `src/wallet.rs` combine selection, batch recipients, change address allocation, signing, persistence, and broadcast. C `tools/wallet.c` supports read-only preview, explicit-input `send-devnet`, and devnet-only `pay-devnet` with Rust-compared fee-aware selection and durable automatic change for one recipient. C can rescan and recover BIP-39 wallets; that does not cover full spend history or multisig backup/recovery. | First match a native single-recipient devnet payment with fee-aware selection and durably reserved change. Test restart, positive rejection, and uncertain RPC separately; retain the lock on ambiguous delivery. Then cover batch/sweep, fee-bump UX and the Rust vault/cosigning suite (`tests/multisig.rs`). |
| Peer lifecycle and consensus coverage | Rust `src/p2p.rs` and `src/chain.rs` govern policy and active state. C already has loopback sync/relay/reorg tests, peer score/ban RPC, and selected discovery fixtures; the bounded C peer-policy implementation and differential corpus do not cover every Rust penalty, retry, or admission path. | Complete peer lifecycle differential coverage and map the pinned consensus/state tests to accept/reject outcomes, tip/UTXO equality, and restart behavior. |
| GUI | Rust `gui/src/views.rs` and `explorer.rs` wire the official explorer links; C provides a read-only local explorer through the C/Rust-compatible RPC, not the Rust external explorer launcher. | Keep the [GUI inventory](../gui/PARITY.md) separate. Wallet and mining controls need native services; browser smoke does not verify desktop/mobile packaging. |

“Implemented” means the code exists. “Verified” names a specific fixture or
workflow. Neither passing selected differentials nor a passing Rust-only suite
proves full v0.0.6 equivalence.

### Node/core boundary

Node/core owns all behavior that determines what the network accepts, stores,
serves, relays, mines, or exposes through the headless interface.

| Rust responsibility | C implementation | Current parity finding |
| --- | --- | --- |
| Protocol types, parameters, canonical codec | `src/wire.c`, `src/p2p_wire.c`, `src/commitment.c`, `src/address.c`; parameters in C headers | **Strong primitive parity, incomplete whole-protocol coverage.** Rust differential probes compare canonical transaction/header/block encodings, identifiers, commitments, genesis values, address parsing/formatting, and malformed inputs. Extend errors and boundary cases as the Rust test inventory is mapped. |
| Consensus and proof of work | `src/difficulty.c`, `src/proof.c`, `src/block.c`, `src/header_index.c` | **Partial.** Target/work/LWMA/epoch arithmetic and light RandomX vectors have differential checks. Header ancestry, MTP, future drift, branch seed and target checks are implemented. Block-body validation stages reversible UTXO deltas and supports an injected signature verifier; optional native SQIsign verification is used by integration builds. Finish the exhaustive v0.0.6 accept/reject matrix and randomized branch tests before claiming consensus parity. |
| Chain state, fork choice and restart | `src/store.c` (SQLite), `src/header_index.c` | **Substantial targeted parity; not complete.** Durable active and side bodies, UTXOs, undo, header-only best path, invalid-header fallback, tx index and atomic reorg are present. Rust/C devnet fixtures compare tips and UTXOs through restart, errors, disconnect/reconnect and competing forks. Pruned mode retains validated headers and wallet indexes, atomically discards bodies and undo, rejects deep forks, and enforces txindex incompatibility. Remaining: broader generated fork/restart/error cases, broader pruned-branch discovery and recovery/rescan on pruned chains, and full Rust storage edge-case mapping. SQLite is an implementation choice; observable state and crash behavior must match, not the redb file format. |
| Transaction mempool and policy | `src/mempool.c`, `src/block.c`, ingress in `tools/serve.c` | **Partial.** C validates incoming transactions against the active UTXO view, calls the SQIsign verifier, tracks a bounded/expiring pool, and has a focused Rust comparison probe. Native admission checks relay fees, dust, signatures, and exact spent UTXOs outside the pool lock before guarded commit. Ownership-proven RBF, reorg readmission and verified inbound and locally generated DSProofs are covered by pinned Rust fixtures. Full eviction, expiry, fee estimation, restart, and broader rejection parity remain open. |
| P2P framing and peer sessions | `src/p2p_wire.c`, `src/peer_sync.c`, `src/peer_follow.c`, `src/peer_inbox.c`, `src/peer_relay.c`, `tools/serve.c` | **Partial, active development.** C can bind on IPv4 or IPv6 and announce the effective bind endpoint by default (including a kernel-assigned port), or use the numeric `--external-addr` override. Outbound-only mode announces nothing. C can accept hostname/IP endpoints, keep persistent sessions, sync headers-first, serve active/side bodies, validate blocks and relay committed tips. Testnet bootstrap resolves approved seed names into bounded IPv4/IPv6 endpoints. C requests peer lists at handshake and every 30 seconds, caches valid numeric peers, dials learned peers when a slot is available, and restores cached endpoints on restart. Rust-backed tests now exercise hostname dialing, HELLO advertisement, learned-peer connection and peer-book restart recovery, alongside catch-up, reorg/reconnect, signed spends and relay. Public testnet sync/reorg/mining remains unverified. |
| P2P discovery, peer quality and policy | `tools/serve.c`, `src/peer_follow.c`, SQLite peer-hint storage in `src/store.c` | **Partial.** Testnet DNS seed names resolve asynchronously; `--seed` and `--no-dns-seeds` provide operator control. Received numeric peer addresses are validated, persisted and scheduled into available outbound slots. C now applies subnet diversity when selecting newly learned live peers (merged PR #77). Saved-peer/DNS subnet filtering and learned-peer slot release after repeated dial failures are being completed in open PRs #78 and #79; persisted retry-health parity remains open. Per-IP scores and one-hour bans cover the verified framing policies; broader consensus and signature penalties remain open. C enforces public-or-loopback gossip scope and supports reactive full-capacity seed rotation. Four startup candidates delay DNS bootstrap by 12 seconds, and four live non-DNS HELLO sessions suppress seed dialing. Caught-up sessions can retire idle DNS seeds after four community HELLOs and reuse their slots without losing in-flight downloads. A bounded inbound reachability check can resolve wildcard advertisements to the observed source IP and verify the correct-network HELLO before publishing. Seed-mode maintenance also retires the oldest served idle inbound peers above half capacity. The C safety gate requires four distinct live, negotiated outbound community endpoints handable to the victim; Rust's health-qualified peer book is broader. Full DNS victim ordering, under-four replacement, and Rust's broader health-qualified peer-book ranking remain open. Hostname peer hints from gossip are ignored. |
| Dandelion++ transaction relay | `src/peer_relay.c`, frame handling in `tools/serve.c` | **Partial.** C has bounded stem/fluff queues, a 600-second epoch, 20-second embargo, an 8,192-txid fluff cache, per-sender route retention, and a forwarded-stem 0.85 continuation decision. The relay API has an explicit forwarded/local-origin flag, and inbound `TX_STEM` handling passes the forwarded mode; the 0.85 coin flip is limited to that mode. Local `submit_tx` originates a stem or explicitly fluffs; isolated local stems remain queued through the embargo, including when a peer arrives after submission. C starts the 600-second epoch at first routing, while Rust starts it with Dandelion state; C also clears sender routes when the epoch peer disappears, while Rust replaces the epoch peer without clearing those routes. New stem selection prefers outbound peers, falling back to inbound when no eligible outbound peer remains; a live route is retained. Queue capacity/backpressure and stem-pool-full behavior also need matched tests. The live Rust roundtrip accepts the randomized forwarded-stem outcomes; the C unit test isolates routing from the probability decision. |
| RPC server and authentication | `src/node_rpc.c`, `src/rpc_json.c`, [local RPC guide](RPC.md) | **Partial.** The opt-in loopback worker supports Rust cookie/Basic auth, `info`, and `get_block`; differential tests also cover `get_tx` with signed pending spends (including without `--txindex`), confirmed spends, and detached-block handling. Incoming DSProof verification and local origination from ordinary signed RPC/P2P conflicts are covered. `submit_tx` verifies signed spends locally and relays them to Rust (default stem and explicit fluff); unauthorized plain signed conflicts can generate proofs without changing the pending spender. `get_headers` matches active-chain pagination, work and body metadata in Rust differential tests. `mempool` listings and `info` totals use an active-state view, rejecting expired or stale entries; confirmed, expired and invalidated entries are removed on native commit or before admission. Native peer reorgs re-admit and re-announce valid detached spends using bounded replay; separate offline writers do not emit these events. `submit_block` validates canonical full block bytes, selects and relays the durable active tip, and processes reorganizations through the same chain path as P2P. `get_block_template` shares C’s fee-aware assembler and matches pinned Rust candidate bytes at the same tip, timestamp and payout after normalizing the randomized nonce. The official Rust continuous solo CLI mines against C alone, and an independent Rust devnet peer adopts the exact block and UTXOs. `seen_addresses` combines confirmed history and current mempool outputs; indexed `utxos` reports exact outpoints, bytes and maturity from the active chain. Verified Rust wallet balance and automatic payout rotation through two isolated devnet blocks, including pending spends and a reorg. `address_history` matches pending and confirmed wallet rows, pagination and reorg behavior on pinned Rust fixtures. C scans retained active blocks per request within a finite deadline and response memory budget. The synchronous `mine` method accepts a default Rust CLI job, including wallet-selected payouts and official RandomX light or full-memory modes with shared per-job state across workers. `bump_tx` accepts and relays tested Rust wallet replacements. Pruning-aware info, headers, block lookup and retained address history are implemented. Pruned deep-fork submission reports the exact Rust fork height and floor in the isolated devnet fixture. Stable token/file authentication matches the tested Rust loopback cases, with stricter private-file checks in C. An extra private cookie path works with the stock Rust CLI; C refuses unrelated files and symlinks. LAN RPC and exact parser/error behavior remain open. Authenticated `peers` and `add_peer` support live inspection and persistent outbound setup, with loopback tests against Rust. The dependency-free native read-only client queries info, active blocks, seen addresses, and UTXOs against both implementations. Peer scores and `ban_list` match Rust for the tested framing penalties and one-hour ban metadata. Full scoring reasons, managed-slot selection, and DNS retry behavior are not yet equivalent. |
| Headless CLI and daemon lifecycle | `tools/serve.c`, `tools/sync.c`, `tools/mine.c`, `nob.c` | **Partial.** The named `node` launch covers devnet/testnet network, data dir, P2P/RPC, peers and privacy flags; the legacy positional command still works. Missing: full Rust command groups/options, wallet mutation/send/multisig commands, remaining RPC options, data-directory defaults, help/error text contracts where externally relied upon, and integration tests for restart and configuration. |
| Mining and pool protocol | `src/mining.c`, `src/node_miner.c`, `tools/mine.c`, `tools/sync.c` | **Partial.** C constructs and validates bounded coinbase-only work. The standalone testnet daemon checks the relay and observer before hashing and again before committing. After relay it checks the observer’s reported tip; if the observer is ahead, it requires a linked header path to the exact reported hash and height. Only a separate by-height active-chain check establishes adoption. Separate official Rust testnet daemons verify active-chain adoption and exact UTXOs in isolation; public testnet mining remains unverified. The opt-in devnet daemon worker cancels stale work, atomically rejects a stale commit, and relays each committed block; Rust confirms exact active-chain blocks and UTXOs. The devnet worker builds fee-ranked mempool templates against one committed UTXO snapshot; unequal-rate selection, stale-input exclusion, coinbase fees, and exact signed block adoption are tested with Rust. C resolves equal fee rates by txid; Rust retains its randomized map order. The opt-in testnet daemon worker reserves an explicit relay, checks that both peers report the validated parent before and after work, and stops after an unobserved block. Numeric block limits and an explicit continuous mode share those guards. C RPC mining already covers parallel workers, official RandomX light/full-memory modes, and wallet-selected payout rotation through the stock Rust CLI. The native background daemon can opt into parallel workers and full-memory mode using the same RandomX search backend. A native pool CLI with light/full RandomX workers, WS/WSS, reconnect, and explicit or Rust-compatible wallet-selected payout is merged and has isolated Rust-oracle share/session tests. Live VarDiff/backpressure stress and public-pool acceptance remain unverified. Standalone public-testnet acceptance is also unverified. |
| Cryptographic primitives and SQIsign | `src/sqisign.c`, `src/sqi_*.c`, `src/wallet_key.c`, `src/wallet_sqi.c`; optional reference verifier | **Primitive interop exists; security coverage is incomplete.** C key generation/signing and exact Scruple compressed signatures have Rust vectors; optional official C verification and real Rust-signed devnet spends are used. A reference library is not a substitute for the Rust behavioral oracle. Expand negative/adversarial verification, malformed key/signature and message vectors, and the complete transaction integration matrix. |
| Wallet derivation and codecs | `src/bip39.c`, `src/wallet_entropy.c`, `src/wallet_hd.c`, `src/address.c`, `src/wallet_key.c` | **Targeted derivation parity.** BIP-39 words/normalization, entropy inputs, deterministic BYOE rejection, HD child seed, key derivation, and address vectors compare with Rust. Missing: product-level wallet object and exact CLI workflows, rescan after pruning in an end-to-end fixture, saved rescan reconciliation, and integrated send/sign/confirm flows. |
| Encrypted wallet lifecycle and multisig | `src/wallet_crypto.c`, `src/wallet_file.c`, `src/wallet_lock.c`, `src/wallet_sqi.c`, `src/wallet_view.c`, `src/wallet_create.c`, `src/wallet_append.c` | **Partial.** Rust CLI differential fixtures cover native read-only `list` and `pubkey` for legacy, v1 plaintext and v1 encrypted wallets, including history and network-formatted addresses. Version-one encrypted-envelope interoperability, atomic 0600 file replacement, Linux sidecar exclusion locks, and key/signing primitives exist. Native fresh-wallet creation and recovery match Rust payload/key outputs in synthetic CLI tests, with safe no-clobber file publication and encrypted interop. Existing-wallet receive append preserves keys, history, vault metadata and encryption, and matches alternating C/Rust address sequences. Missing: remaining wallet mutations and full schema/invariant validation, lock/unlock lifecycle, backup/export, native rescan and change indexing, exact multisig descriptors/derivation, partial transaction exchange, cosigning and recovery. |

### Node/core gaps in priority order

1. **Close consensus and state-transition parity.** Build a Rust-derived accept/reject corpus for coinbase and subsidy, maturity, duplicate inputs/transactions, fees and value bounds, malformed authorization, invalid commitments, reorgs and restart. Compare error class, active tip, UTXOs, indexes and mempool state after every case. Add randomized competing-fork sequences and injected persistence failures.
2. **Finish the always-on P2P node.** Session direction, live peer RPC, bounded inbound admission, reactive seed rotation, live-peer subnet diversity, and the 45-second post-HELLO DNS seed cooldown are implemented. Outbound-first stem selection and the caught-up, four-peer DNS retirement path are verified. Open PRs #78 and #79 cover saved-peer/DNS subnet filtering and repeated failed learned-peer slot release. Remaining work includes retry/health persistence, consensus-based scoring and bans, broader feeler concurrency, dual-stack behavior, and public IPv4/IPv6 acceptance. Extend transaction relay policy coverage beyond the verified DSProof/RBF paths. Match send queue/backpressure, stem-pool handling, local-origin offline retention, expiry and shutdown behavior.
3. **Make mempool acceptance and reorg behavior exact.** Differentially test all Rust policy branches and concurrent acceptance. Stress the existing off-lock verification and exact active-tip recheck under competing commits. Broaden the RBF, DSProof, and re-admission regression suites.
4. **Complete RPC and daemon CLI compatibility.** C owns the loopback RPC and server lifecycle. Finish remaining Rust methods and CLI groups, LAN options, error/size limits and exit semantics. RPC tests must run the same request corpus against both implementations and compare normalized observable results.
5. **Finish mining interoperability.** Fee-aware templates, parallel C-owned work, official light/full-memory RandomX, wallet payout selection, and isolated testnet relay are verified. Native pool mining is implemented and has pinned-Rust local mock coverage; finish live VarDiff/backpressure and operator-lifecycle comparisons. Exercise mining through live tip changes and prove a C-mined public-testnet block is accepted by an independent Rust node at the same height and hash.
6. **Complete wallet lifecycle and recovery.** Implement compatible wallet file schema and workflows, lock/unlock semantics, address gap scan and recovery, transaction building/fees/change, coin selection and locks, pending spends, multisig/cosigning and offline transport. Compare deterministic bytes and observable RPC/CLI behavior with Rust.
7. **Finish storage mode parity.** Extend pruned branch and wallet recovery fixtures, cover migration/failure recovery, and compare live-network behavior. Keep the on-disk engine independent unless file-format compatibility becomes an explicit requirement.

### Cross-language verification map

| Existing gate | What it demonstrates | What it does not demonstrate |
| --- | --- | --- |
| `tests/parity/compare.py`, `compare_address.py`, `compare_proof.py` | Selected wire, commitment, address and light-RandomX outputs match Rust. | Full consensus, all malformed input behavior, mining, node policy, or wallet lifecycle. |
| `compare_sqi*.py`, `compare_sqi_verify.py`, `compare_wallet_sqi.py` | SQIsign field/curve/pairing, deterministic key and signature interop across selected vectors. | Exhaustive/adversarial cryptographic assurance or complete wallet operation. |
| `compare_wallet_*.py`, `tests/wallet_crypto/interop.py`, wallet file/lock probes | Selected BIP39/HD/BYOE/address derivation, v1 envelope and Linux file/lock behavior. | Full Rust wallet schema, recovery, coin control, sends, multisig or GUI flows. |
| `tests/p2p/compare.sh` and Python roundtrips | Selected P2P framing, Rust peer oracle, live sync/serve/relay/recovery, persistent-store behavior, and peer score/ban and inbound admission roundtrips. | Internet-scale discovery, public peer policy, full consensus-violation scoring, DNS retry parity, all race and backpressure conditions. |
| `.github/workflows/ci.yml` | Native C tests/sanitizers, Rust differential probes, P2P integration, and GUI tests/build are wired into CI. | A passing old commit does not verify the current head; Rust’s full workspace test suite and GUI tests are not all run by the C workflow. |

A parity claim must name the exact commit and successful jobs. C main at
`fd05760cf76ced09f8b8d2ce6cfb0973321fa269` passed workflow #580. Re-run and
record this gate for every later head. The workflow covers selected Rust
comparisons and integration fixtures; it does not establish equivalence across
the entire Rust workspace or public-network operation.

## GUI parity boundary

The GUI audit is intentionally separate: [`gui/PARITY.md`](../gui/PARITY.md).
Node capabilities such as RPC, wallet signing, peer discovery and mining are
not GUI features. The GUI consumes those capabilities through a stable local
API; it may not silently create a second implementation of consensus, storage,
key custody or P2P. Until the C node API exists, GUI control workflows are
blocked on the node/core work, while read-only rendering and interaction design
can proceed independently.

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

## RandomX implementation decision

The C node currently uses the official RandomX implementation through the
adapter in `src/proof.c`. This is intentional and remains the required path
until the C node has demonstrated behavioral and feature parity with the
pinned Rust Scruple implementation. Do not begin or enable an independent
`core/randomx` implementation as part of the current parity milestone.

The compatibility requirement is zero observable difference between C and
Rust behavior for equivalent inputs and node state: accepted and rejected
headers/blocks, hashes, mining results, P2P behavior, RPC/CLI contracts, and
persistent public state. An eventual in-core RandomX port is deferred follow-up
work; it must be compared with both the official RandomX reference
implementation and Rust Scruple, including official RandomX vectors and
end-to-end consensus/mining tests, before replacing the current implementation.
A partial VM loop, successful compilation, or selected digest vectors alone do
not prove equivalence. The opcode sketch circulated during planning is not an
implementation specification; use the official RandomX specification and
reference code for any future port.

## Verify the optional RandomX adapter

The proof adapter links the official RandomX implementation, matching the
backend used by the pinned Rust release (`randomx-rs 1.6.0`). This is the
current required configuration while Scruple C/Rust parity is being proven.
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

The wire differential also checks off-chain `TxBump` bundles and the
`scruple-rbf-shrink-v1` digest, including genuine Rust-signed ownership
proofs. The native mempool has a staged FSS-RBF path: it checks the exact
fee-rate and absolute fee increase, matches output occurrences across all
conflicts, verifies the recipient's scoped authorization with SQIsign, and
commits index/byte changes atomically. The differential exercises real
signed single- and multisig authorization and negative cases. The pinned
Rust implementation matches exact amounts in the output multiset (not
simply a greater amount as the spec prose suggests).

The node exposes `bump_tx` and relays canonical `MSG_TX_BUMP` in both
directions. The pinned Rust wallet creates bumps accepted by C and Rust,
and C accepts the Rust-mined block containing both replacements. The node checks the Rust
non-consensus SQIsign hint and unused cosigner policy on this path only;
it does not apply these checks to block consensus. Bounded supersession history keeps authorized fee bumps from triggering
false alerts. C can validate and relay incoming `MSG_DSPROOF` and exposes
`dsproofs`, `info.dsproof_count` and the pending transaction flag. C originates proofs for plain verified conflicts submitted over RPC or
P2P, including scoped alerts from signed unauthorized fee bumps. A missing
owner proof takes precedence; if all required proofs are present, check pool
capacity before warning about invalid owner signatures. Mixed-conflict tests
check exact encoded alerts against pinned Rust and confirm that an independent
Rust peer flags only the affected original spend. Some rejection diagnostics
remain open.
