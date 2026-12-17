# Mainnet readiness review

**Hold production validation and solo mining.** C revision `9a48310` can
run as an experimental observer. Keep an independent Rust node as the
reference. Do not use the candidate to authorize payments or supply live work.

The C parity target is Rust `653b6e8`. The supplied Rust checkout is
`f93e2e6`. Both identify as 0.0.7, but chain, P2P, PoW and RPC code changed.
Record both commits and build options with each result. Run compatibility
tests against both revisions and investigate any disagreement before release.

## 1. Establish that the node follows the right chain

- [x] Replay canonical mainnet blocks 1–2,112 through C RPC and compare
  every header, cumulative work, raw block and complete UTXO set against
  Rust `f93e2e6`. Restart C at 2,111, then accept block 2,112, which first
  uses the hash at height 2,048 ([C calculation](../src/difficulty.c#L154),
  Rust `src/params.rs:47–50`). Reproduce with
  `tests/p2p/fetch_mainnet_fixture.py` and
  `tests/p2p/mainnet_transition_roundtrip.py`. Historical P2P replay remains
  covered through block 62. An isolated fork changing the seed ancestor and
  longer replay beyond 2,112 remain open.
- [ ] Compare accept/reject results for signed spends, multisig, maturity,
  duplicate spends, fee and subsidy limits, timestamps and target boundaries.
  Check that rejected blocks leave the active tip and spendable outputs intact.
  Use the [test inventory](PARITY-TEST-INVENTORY.md) to track missing cases.
- [x] Public testnet outbound observation from empty storage: fresh C and
  Rust `f93e2e6` observers both reached height 1,941 on 2026-12-16, with the
  same active tip and exact raw block bytes at that height. See
  [PUBLIC-NODE.md](PUBLIC-NODE.md). Public inbound serving and restart/catch-up
  on public testnet remain unverified.
- [ ] Complete public mainnet catch-up. Fresh outbound-only C and Rust
  observers agreed at common heights, including C's validated headers at
  2,111 and 2,112 against Rust and explorer block IDs. At the recorded
  snapshot C was at 2,389 while Rust was at 3,649, so full-chain catch-up is
  not established. Repeat to a common current tip, then test disconnect,
  restart and catch-up, and verify a fresh Rust peer can retrieve C bodies
  over an isolated link.
- [ ] Interrupt initial sync and reorg commits on disposable databases.
  Reopen, check SQLite integrity and compare tip, indexes and UTXOs with
  clean replay. Measure catch-up speed, peak memory and disk growth.
  Stop on divergent state, stalled progress or unbounded resource growth.
- [ ] Before opening inbound P2P, exercise peer churn, slow readers, malformed
  traffic and concurrent sync/serve under sanitizers. Confirm bounded queues
  and continued honest-peer progress. Reconcile bootstrap lists first.
  [C](../tools/serve.c#L2395) and pinned Rust seed lists now include the
  fourth endpoint `vm-2294.lnvps.cloud:18333`; fresh C startup resolved and
  connected. Verify endpoint ownership and sustained availability. Test
  explicit peers and DNS separately.

## 2. Make solo mining safe to enable

Rust dispatches templates in `src/rpc.rs:1953`. C explicitly refuses
[templates](../src/node_rpc.c#L1098) and [mine](../src/node_rpc.c#L1246).
[Block submission](../src/node_rpc.c#L970) is separate and remains available.
Keep RPC local and authenticated. The [startup test](../tests/p2p/named_node_roundtrip.py#L117)
expects both refusals. Preserve those defaults.

- [ ] Introduce a separate explicit mining opt-in. Update
  [CLI validation](../tools/serve.c#L2246) and
  [worker initialization](../src/node_miner.c#L268) together. Replace the
  testnet/devnet split with explicit network policies. Simply allowing another
  enum value would skip [peer agreement](../src/node_miner.c#L77) and select
  devnet behavior for nonce selection and batching (lines 197–252).
- [ ] Require a current body-validated tip and independent peer agreement
  before starting or renewing public work. Local best-header equality
  alone also holds on an isolated genesis node. Test isolation, lagging
  bodies, peer disagreement, relay loss and a mid-batch reorg. Cancel stale
  jobs and recheck the parent before submission. Cover RPC and worker paths.
- [ ] Prove payout ownership with a backed-up, restored wallet. Reject
  wrong-network addresses. On public testnet mine with C-generated work,
  relay to Rust, verify the exact active-chain hash at its original height,
  then confirm the reward can be spent after maturity. Repeat with fees,
  competing tips and restart in isolation. Keep signing keys off the miner.
- [ ] Treat [pool mining](../tools/pool_mine.c#L60) separately. It accepts
  a mainnet argument independently of daemon gates. Verify pool identity,
  payout, job replacement, reconnects and credited shares on testnet before
  using that route. Pool acceptance cannot establish standalone node parity.

## Release decision

Archive sanitized logs, build IDs, heights, hashes, state comparisons and
resource measurements for each gate. Exclude cookies, wallet files and keys.
Release the observer first. Start a single supervised miner only after
the node and solo gates pass. On unexplained hash disagreement, stale work,
failed relay or payout mismatch, stop mining, retain the database for
diagnosis and compare with the independent Rust node before resuming.
