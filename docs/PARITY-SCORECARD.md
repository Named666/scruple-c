# Scruple C parity scorecard

For the current v0.0.7 evidence and release gates, see the
[pre-WSL parity handoff](WSL-HANDOFF.md). The estimates below are preserved
as a historical baseline; do not use them as current v0.0.7 scores.

## Historical snapshot: 2026-12-12 (v0.0.6 baseline)

**Full port: about 70%. Standalone node: about 83%.** These are engineering
estimates of verified capability, not percentages of upstream tests passed,
delivery-time estimates, or evidence of public-network compatibility.

| Baseline | Revision |
| --- | --- |
| Audited C main | [62513586a574ba5ce25236e5f18be8141b4d76f2](https://github.com/Named666/scruple-c/commit/62513586a574ba5ce25236e5f18be8141b4d76f2) |
| Reproducible Rust test oracle | [v0.0.6, 153f59f5d04aca57f52b8c549892c8d08be22210](https://github.com/scruple-money/scruple/tree/153f59f5d04aca57f52b8c549892c8d08be22210) |
| Current Rust observed separately | [master, e6f59ec4100bfa362139805886076daa61a1556f](https://github.com/scruple-money/scruple/tree/e6f59ec4100bfa362139805886076daa61a1556f) |
| Official docs inventory | [scruple-docs, 3fe765f1db83dbb898aa7227c8ffda5035aed9f2](https://github.com/scruple-money/scruple-docs/tree/3fe765f1db83dbb898aa7227c8ffda5035aed9f2) and [consensus spec](https://scruple.money/spec/) |

### Scoring and evidence

Keep these weights stable across snapshots. Use 0 for missing, around 25
for a useful subset, around 50 for substantial partial workflows, around
75 for the primary paths with gaps, around 90 for broad parity with named
remaining tests, and 100 only when the row's acceptance gate is closed.
Interpolate and explain. Sum weight × estimated parity; round the overall
display, but keep the arithmetic. Count merged code only. Give an isolated
test, public-network proof, and open-PR evidence separate labels. Track new
upstream expectations below, rather than silently changing the denominator
or moving the stable test oracle.

| Area | Weight | Estimated parity | Points | Merged evidence | Acceptance gate still open |
| --- | ---: | ---: | ---: | --- | --- |
| Consensus, wire, cryptography | 20 | 90% | 18.00 | Primitives compared byte-for-byte; independent Rust chain adoption including signed spends and exact UTXOs. | Map upstream accept/reject and property tests, including all authorization paths, fork choice, time and resource boundaries; record exact expected outcomes. |
| Chain state and storage | 10 | 85% | 8.50 | SQLite rollback, reorg, restart, indexes and opt-in pruning tested against Rust behavior. | Account for full persistence suite, power-loss behavior, and migration/history semantics; identical database internals are not required. |
| P2P and relay | 15 | 80% | 12.00 | Continuous isolated C/Rust sync, serve, relay, discovery, peer reporting and selected penalties. | Finish peer admission, penalties, retry/persistence, diversity, dual-stack and behavior under churn and contention; public proof below. |
| Node RPC and operator CLI | 10 | 80% | 8.00 | Rust CLI interoperates with C for key read/write endpoints; history, templates, auth, peer and pruning cases checked. | Compare documented endpoint/flag/error matrix, client behavior and network-binding policies. |
| Standalone solo mining | 10 | 75% | 7.50 | C mined consecutive blocks at unchanged testnet settings on an isolated network; independent Rust nodes accepted exact blocks. | C syncs from public testnet, mines and relays without Rust supplying work, and an independent Rust node reports that exact hash on its active chain at the block's original height. |
| Pool mining | 5 | 40% | 2.00 | Merged Rust-compared work engine, JSON codec and session state (#65–#67). | Land transport and miner after CI, then match live VarDiff, backpressure, reconnect, wallet lifecycle, and operator behavior. No public pool verification. |
| Native wallet and multisig application | 15 | 55% | 8.25 | Wallet crypto/HD, key and address paths, native read/rescan, preview, and fee-aware one-recipient devnet payment with durable change (#64). | Batch/sweep, restart reconciliation and ambiguous receipts, fee-bump UX, vault setup, offline cosigning, backup and recovery. Consensus multisig verification does not imply wallet workflow parity. |
| GUI and native app packaging | 10 | 25% | 2.50 | Separate read-only WebCross/BaseDOM browser shell, including explorer and native/loopback adapter tests. | Wallet, mining and multisig controls, embedded host/plugin, packaged smoke tests and newer Rust GUI behavior. See the [GUI inventory](../gui/PARITY.md). |
| Test mapping, release and operations | 5 | 60% | 3.00 | Strict C99, sanitizers, differential fixtures and selected isolated operator workflows. | Map every upstream suite to named C evidence or gap; verify support matrix, release artifacts and first-run/operator docs. |
| **Total** | **100** | | **69.75** | | |

Standalone is the first five rows: 54/65 = 83.1%. The public-testnet gate
is binary and still open. A score in the 80s does not waive it.

### In flight: not counted above

| PR | Verified locally | Still needed |
| --- | --- | --- |
| [#68 WS/WSS transport](https://github.com/Named666/scruple-c/pull/68) | Isolated pool transcript, framing/ping, certificate and hostname checks. | Exact release-base CI and merge. |
| [#69 native pool miner](https://github.com/Named666/scruple-c/pull/69) | 19 exact Rust nonce/hash pairs each in light and full-memory mode; clean jobs, reconnect, and ACKs. | Merge, then more operator and live VarDiff/backpressure coverage. |
| [#70 wallet-selected pool payout](https://github.com/Named666/scruple-c/pull/70) | Exact Hello payout vs stock Rust for encrypted/plaintext, change fallback and override. | Merge; automatic wallet creation and protected interactive prompt still open. |

### Upstream changes: unresolved until compared

Current Rust master still reports version 0.0.6 in Cargo, but differs from
the pinned commit. Review behavior, not just the version string. The locked
oracle stays reproducible while these are enumerated and tested separately.

| Change | C rows to recheck | Planning status |
| --- | --- | --- |
| [Rust #41](https://github.com/scruple-money/scruple/pull/41) and [#42](https://github.com/scruple-money/scruple/pull/42) hardening | Consensus/state, P2P, RPC, wallet, pool, GUI and release. Includes new upstream suites security_p2_wallet_cli and security_p2p_chain_fixes. | Diff observed; C parity not signed off. Prioritize mapping the protections and safe regression expectations by test and component. |
| [Rust #34](https://github.com/scruple-money/scruple/pull/34) GUI overhaul | GUI and native app packaging, including newer pool, inspector and ledger views. | Add to the GUI inventory; do not count the browser shell as equivalent. |
| [Rust #35](https://github.com/scruple-money/scruple/pull/35) and [#36](https://github.com/scruple-money/scruple/pull/36) release/Flatpak work | Release and GUI packaging. | Compare supported targets and verify native packaged workflows. |
| [Rust #39](https://github.com/scruple-money/scruple/pull/39) pool guide | Pool behavior and operational docs. | Cross-check CLI/operator instructions against merged C once runner lands. |
| Docs pages for Electrum, eCash and Scruple Pay | Related ecosystem integrations. Their docs point to separate scruple-electrum, scruple-mint and scruple-pay repositories. | Track as integration surfaces. Do not silently add three separate implementations to the node denominator, or claim compatibility without testing. |

### Update checklist

1. Record the exact C main, Rust oracle, Rust default-branch, and docs revisions.
2. For each scope or score change, record the upstream code or doc expectation,
   C counterpart, exact test or workflow, verification level and remaining gate.
3. Keep an upstream test inventory. Distinguish matched, missing, intentionally
   different (with rationale), or pending review. Never infer full coverage from CI green.
4. Recalculate only when evidence changes; move an open PR to merged evidence
   only after verifying main. Do not round away open gates.
5. Maintain public testnet and current-upstream hardening as separate release
   gates. No public readiness claim based on isolated fixtures.

See the [upstream test inventory](PARITY-TEST-INVENTORY.md), [detailed implementation parity](PARITY.md), [mining and testnet gates](MINING.md),
and the [GUI checklist](../gui/PARITY.md).
