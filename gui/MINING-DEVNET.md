# Managed desktop solo mining: private block-job foundation

This native backend is not a button, a background miner, or a mainnet feature.
It prepares and verifies one block job for an app-owned, isolated devnet.
No job or submitting method is on the BaseDOM/CrossWeb JavaScript RPC allowlist.

The behavior oracle is official Rust v0.0.7 at
[`653b6e8`](https://github.com/scruple-money/scruple/tree/653b6e82b6c9fb75383ddeda6c4c2bcf0b4570a1):
[`src/rpc.rs`](https://github.com/scruple-money/scruple/blob/653b6e82b6c9fb75383ddeda6c4c2bcf0b4570a1/src/rpc.rs)
for templates and receipts, and
[`gui/src/miner.rs`](https://github.com/scruple-money/scruple/blob/653b6e82b6c9fb75383ddeda6c4c2bcf0b4570a1/gui/src/miner.rs)
for worker cancellation, active payout and rotation after acceptance.

- The caller must already own the isolated daemon. A pinned credential,
  the devnet genesis hash and zero peers are additional checks, not proof
  that a daemon is app-owned. Reject payout addresses not explicitly
  scoped to devnet. Check the active tip before and after template reads.
- Validate the header bytes, seed, target, body commitment and exact
  coinbase payout before handing a separate buffer to the existing native
  RandomX worker. A template does not prove transaction consensus.
- Before submission, confirm only the nonce changed and the tip is still
  the job's parent. Check cancellation again immediately before sending.
  The native dialog must serialize cancellation with the final commit
  transition and must not promise it can undo a block already sent.
- Treat the exact receipt as provisional. Read the active block by height
  and check the full bytes before reporting success. Never automatically
  resend an uncertain submission or rotate payout on an unverified result.

The GUI job lifecycle still has to wire these operations to an app-owned
worker, provide explicit payout review, and join before closing the owned
daemon. Rotation, address labeling, continuous and full-memory worker
controls, resource limits and live telemetry remain open. No public network
can be selected by this job. The official long-running UX is not yet ported.

The parity fixture is runnable after `./nob build` with the pinned RandomX
SDK environment:

```sh
gui/test/mining-template.sh /absolute/path/to/scruple-c-node \
  /absolute/path/to/official-v007/scruple
```

It uses disposable loopback nodes and a synthetic coinbase destination,
never a real wallet. It checks actual C-mined active blocks on both daemons
plus refusal of stale, canceled, malformed and wrong-network work.

## One-shot worker control

The native job runner owns one pinned node and one bounded, light-mode
RandomX search. It exposes preparing, hashing, checking, submitting and
finished phases for the eventual GTK adapter. Use it from a background
thread, not from the GTK event loop. Cancel and the final send transition
share one lock: a successful cancel guarantees nothing will be submitted;
once the job enters submission, the UI must show that stopping is no longer
guaranteed and wait for its result. The job is never reusable. Uncertain
results are not retried and only an exact active block yields a height and
identifier. GTK payout review, progress display and shutdown wiring remain
future work.
