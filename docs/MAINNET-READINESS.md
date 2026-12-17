# Mainnet readiness review

**Live mainnet observer verification passed through height 3,676.** C revision
`9a48310` matched the supplied Rust `f93e2e6` on the full active mainnet chain
at the recorded tip. A guarded experimental daemon worker is now implemented
behind 
ode --network mainnet --experimental-mainnet` and an explicit
`--mine-mainnet` relay/observer pair. Its isolated regression proves it waits
for agreement, keeps RPC work closed, and cancels when the observer changes
parents. This is not production mining approval: there is no successful public
mainnet mined block or payout lifecycle verification. Do not use it for
production mining.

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
- [x] Complete public mainnet catch-up and independent comparison. On
  2026-12-16, C and Rust `f93e2e6` matched through height 3,676 at tip
  `03eeb532cdf29c1c17b10b6324cc3f311150c5105589f799c4404bad5a1eaf24`.
  Every active consensus header field and per-block work matched from genesis;
  all 8,342 UTXOs matched exactly. Every C-retained body (288 blocks at the
  snapshot) matched Rust byte-for-byte. C restarted at 3,675, recovered the
  same tip and UTXOs, passed SQLite `integrity_check`, then accepted 3,676.
  A Rust consumer with C as its only peer accepted the retained continuation
  from 3,406 through 3,676 and matched headers, work, all retained block bytes,
  and the full UTXO set. See [PUBLIC-NODE.md](PUBLIC-NODE.md).
- [ ] Interrupt initial sync and reorg commits on disposable databases.
  Clean shutdown/restart and SQLite integrity passed, but abrupt interruption
  during a commit and reorganization recovery remain untested. Compare tip,
  indexes and UTXOs with clean replay; measure catch-up speed, peak memory and
  disk growth.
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
[templates](../src/node_rpc.c#L1098) and [mine](../src/node_rpc.c#L1246),
including while the guarded daemon worker runs.
[Block submission](../src/node_rpc.c#L970) is separate and remains available.
Keep RPC local and authenticated. The [startup test](../tests/p2p/named_node_roundtrip.py#L117)
expects both refusals. Preserve those defaults.

- [x] Introduce a separate explicit mainnet worker opt-in. Named mainnet mode
  requires `--experimental-mainnet`, an explicit data directory, and
  `--mine-mainnet` with numeric relay and observer endpoints. Public work uses
  randomized nonce ranges, both peers must report the local validated active
  parent, the observer is rechecked during hashing, and the parent is checked
  again before commit. This is corroboration, not proof of independent
  operators. Regression: `tests/p2p/daemon_mainnet_mining_roundtrip.py`.
- [ ] Verify public peer independence operationally. The worker checks two
  different numeric endpoints and corroborates both active tips; those checks
  do not prove separate operators. Test lagging bodies, peer disagreement,
  relay loss and a mid-batch reorg. Worker regression covers disagreement
  and stale cancellation. RPC mining remains closed for mainnet.
- [ ] Prove payout ownership with a backed-up, restored wallet. Reject
  wrong-network addresses. On public testnet mine with C-generated work,
  relay to Rust, verify the exact active-chain hash at its original height,
  then confirm the reward can be spent after maturity. Repeat with fees,
  competing tips and restart in isolation. Keep signing keys off the miner.
- [x] Disable mainnet in the standalone pool miner pending a separate
  authenticated pool and payout safety review. Its protocol job does not
  establish local chain validation or peer agreement. Testnet/devnet remain
  available; mainnet pool mining must not be inferred from daemon opt-in.

## Release decision

Archive sanitized logs, build IDs, heights, hashes, state comparisons and
resource measurements for each gate. Exclude cookies, wallet files and keys.
Release the observer first. Start a single supervised miner only after
the node and solo gates pass. On unexplained hash disagreement, stale work,
failed relay or payout mismatch, stop mining, retain the database for
diagnosis and compare with the independent Rust node before resuming.
