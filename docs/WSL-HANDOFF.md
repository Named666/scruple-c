# Scruple C: pre-WSL parity handoff

**Status: Linux devnet smoke passed; full desktop parity is still open.
WSL and public-network operation have not been verified.** This handoff is
not an instruction to start a test or to use a real wallet.

Reviewed C baseline: [`029c1e4`](https://github.com/Named666/scruple-c/commit/029c1e49e358ee5da2174f674e7d2f4bf8dd65f5), the merge of the desktop one-block
control. Behavior reference: [official Rust v0.0.7 release](https://github.com/scruple-money/scruple/releases/tag/v0.0.7), tagged at `3a92cb1`.
The differential tests use [`653b6e8`](https://github.com/scruple-money/scruple/tree/653b6e82b6c9fb75383ddeda6c4c2bcf0b4570a1);
the difference from the release tag is CI, release workflow and an icon,
not Rust program behavior. The verified wallet evidence below also includes
the [desktop coin labels merge](https://github.com/Named666/scruple-c/commit/a240c5cb81823ed33f37dab1ca850e2b7a286d0a). Use the [consensus spec](https://scruple.money/spec/)
for rule interpretation and the executable oracle for accept/reject results.

## Verified before WSL

| Workflow | Evidence and limit |
| --- | --- |
| C99 build and source desktop launch | The [new-user guide](GETTING-STARTED.md) distinguishes the compiler-only core from the daemon's dependency build and the native GUI SDK. The GUI uses CrossWeb/BaseDOM without a Node.js runtime. |
| Desktop, node, and shutdown | The [native parity job](https://github.com/Named666/scruple-c/actions/runs/49071879657/job/150947128345) exercised cross-backend desktop reads and the Linux staged layout, private genesis, and managed child reaping. This is not an installed distribution artifact or WSL test. |
| Wallet paths | GTK create/recover, receive/QR, balances, history, reservations and reviewed private-devnet fixed payments and Send Max have native fixtures. [Desktop locking](https://github.com/Named666/scruple-c/pull/123) blocked the Rust CLI while C held a wallet; the [discovered switcher](https://github.com/Named666/scruple-c/pull/125) passed rendered encrypted/plain switching, cancel, and lock-release tests without changing either file. [Custom-entropy creation](https://github.com/Named666/scruple-c/pull/127) matched Rust for four input modes; rendered checks covered masking, cancelling, invalid input and explicit opt-out from OS mixing. [The native Coins list](https://github.com/Named666/scruple-c/pull/129) showed empty, immature and mature results without writing the wallet. [Freeze and unfreeze](https://github.com/Named666/scruple-c/pull/131) changed only the reviewed coin’s wallet metadata; cancel and a wrong passphrase left the wallet unchanged. [Coin labels](https://github.com/Named666/scruple-c/pull/133) passed rendered Unicode save and reopen, clear, and cancel. [Send Max review](https://github.com/Named666/scruple-c/pull/142) showed one recipient and zero change; cancel left the wallet unchanged. This is not full wallet lifecycle, multisig, or public payment sign-off. |
| Solo miner | The optional Linux GTK control verifies one light-mode block with an explicit devnet payout. Hosted tests cover actual dialog approval, wrong-network rejection, canceling a second review and daemon reaping. Worker tests cover pre-submit cancellation and uncertain receipts. |
| Pool miner | A separate native pool CLI has isolated WS/WSS and Rust share parity checks. That evidence does not verify a GUI pool dashboard, a public pool, or live payouts. |

## Gates still open

1. Finish official [wallet session and storage](https://github.com/scruple-money/scruple/blob/v0.0.7/gui/src/wallet_store.rs) parity: startup wallet selection, unlocked-state behavior, encrypting an open plaintext wallet, and the legacy backup dialog’s wallet-file location and optional verified HD seed reveal. Add active-chain reconciliation and [multisig setup and cosigning](https://github.com/scruple-money/scruple/blob/v0.0.7/gui/src/multisig_view.rs).
2. Match the official [solo miner](https://github.com/scruple-money/scruple/blob/v0.0.7/gui/src/miner.rs) beyond one block: wallet payout selection and rotation, continuous controls, resource options, telemetry and shutdown. Port the [pool dashboard](https://github.com/scruple-money/scruple/blob/v0.0.7/gui/src/pool_view.rs), including profiles, payout and worker display, and wallet statistics opt-in.
3. Finish the [GUI inventory](../gui/PARITY.md): operator controls, remaining analytics, and [actual packaged Linux validation](../gui/LINUX-RELEASE-GATE.md). A successful clean source build does not qualify a package, desktop platform, or distribution version.
4. Independently verify public network sync and acceptance of an exact C-mined block. Keep public testnet, mainnet solo, and live pool acceptance separate. Do not use a local smoke, mock pool, or historical replay to sign off on any of them. The [wallet CLI fee-bump workflow](https://github.com/scruple-money/scruple/blob/v0.0.7/src/main.rs#L3200-L3340) is a separate parity item, not an official desktop control.

## First WSL test, after the GUI gate

Use a fresh checkout pinned to the reviewed candidate commit and a disposable
data directory, with no existing wallet or chain state. Record the WSL and
Linux distribution versions, the commit, and the compiler and desktop SDK
versions. Follow the [source build guide](GETTING-STARTED.md) and verify that
the managed GUI opens on devnet at height 0 with no connected peers, Explorer
opens genesis, and closing the window stops the owned child. Use the guide's
fresh absolute `TMPDIR` for this smoke. The desktop stops the child but
retains its state; remove only that fixture directory after a successful
run, and preserve its log on failure. Keep public peers, mining, and
wallet credentials out of this first platform smoke.

Record a failure at the stage it actually happened: build, startup, GUI
rendering, RPC, or shutdown. Passing this smoke certifies only those steps
on that WSL configuration. It does not close the parity gates above.
