# Official Scruple GUI parity

Release target: [official Scruple v0.0.7](https://github.com/scruple-money/scruple/releases/tag/v0.0.7),
with [GUI source at `653b6e8`](https://github.com/scruple-money/scruple/tree/653b6e82b6c9fb75383ddeda6c4c2bcf0b4570a1/gui/src).
This is behavioral parity, not a requirement to use the Rust UI toolkit.
The [new-user guide](../docs/GETTING-STARTED.md) distinguishes the native
CrossWeb toolchain from the optional Node.js browser preview.

## Scope boundary

This file tracks GUI-owned behavior only: screens, layout, user journeys,
presentation, desktop/mobile host integration, and packaging. It does not track
consensus, P2P, chain storage, wallet key derivation/signing, RPC method
implementation, or mining engine behavior; those belong to [node/core parity](../docs/PARITY.md).
A GUI row may identify a missing node service as a dependency, but it must not
duplicate node implementation work. The C `gui/` project is currently a
CrossWeb/BaseDOM front end with a Linux native host. Only native code can
launch the isolated node or handle wallet secrets. Read-only node views consume a bridge/API and do not count as
implementing the underlying node capability.

| Official area | Source | Web status and gate |
| --- | --- | --- |
| Workspace sidebar, network identity, responsive chrome and dark/light themes | `views.rs`, `theme.rs`, `ui_kit.rs`, `icons.rs` | Implemented for the current read-only sections. Desktop keyboard shortcuts and full component/icon parity remain open. |
| Portfolio: spendable balance, immature rewards, pending/locked funds, active coins, ledger, and node sync | `views.rs`, `snapshot.rs`, `ledger_ui.rs` | Partial. The Overview shows the node identity, tip, peers, mempool, UTXO count, target, and pruning. It has no embedded wallet portfolio, ledger, or saved-session state. A separate GTK balance view reports confirmed outputs and local reservations; recent history lists node-observed wallet-key transactions. |
| Node screen: peer and sync presentation | `views.rs`, `snapshot.rs` | Implemented read-only: addresses, direction, heights and RTT. GUI controls for add/remove peer, bans, diagnostics, configuration, node lifecycle and sync are not ported. These controls depend on the C node RPC/daemon API; networking and ban logic remain node-owned and are not counted here. |
| Explorer screens: recent headers, block and transaction lookup | `explorer.rs`, `views.rs` | Implemented read-only: recent headers and block height/hash or transaction-ID lookup through the current bridge; Block results open indexed transaction details locally, showing input outpoints, resolved prevouts, outputs and confirmation counts. The dual-backend browser smoke verifies the genesis coinbase drill-down and missing-transaction state. Advanced browsing, previous-output navigation, wallet-to-explorer links, complete raw details, and the official external-link behavior remain open. RPC implementation belongs to node/core parity. |
| Mempool screen and fee presentation | `views.rs`, `fees.rs`, `snapshot.rs` | Implemented read-only count, bytes and transaction fee details. [Fee presets](https://github.com/Named666/scruple-c/pull/140) appear in payment entry and use the local mempool. Mempool visualization/analytics and wallet-specific pending actions remain open. Mempool admission, eviction and replacement are node-owned. |
| Wallet screens: open/create/lock/unlock/close, wallet switcher and status | `wallet_store.rs`, `dialogs.rs`, `main.rs` | Partial, rendered and verified for the Linux native toolbar. It holds a Rust-compatible exclusive lock on the selected file and releases it on switch, close, and shutdown. The discovered-wallet switcher and `--wallets DIRECTORY` support encrypted and plaintext files; declined prompts and failed opens preserve the prior selection. [Startup selection](https://github.com/Named666/scruple-c/pull/148) supports explicit or named files, and [Encrypt](https://github.com/Named666/scruple-c/pull/147) upgrades an open plaintext file in place. Resident unlocked state and wallet deletion remain open. No secret enters BaseDOM or CrossWeb IPC. |
| Wallet onboarding and recovery journeys: BIP-39/BYOE, backup, restore and rescan | `byoe.rs`, `dialogs.rs`, `wallet_store.rs` | Partial. Native create, recover, rescan, and re-display of stored recovery words passed rendered tests. Native custom entropy supports dice, coin flips, hex, and text, defaults to mixing with OS randomness, and passed differential derivation and rendered input/cancel checks ([#127](https://github.com/Named666/scruple-c/pull/127)). The official [backup dialog](https://github.com/scruple-money/scruple/blob/v0.0.7/gui/src/dialogs.rs#L606-L871) shows the wallet file path for manual backup. Native GTK now matches that fallback, with a separately toggled seed display only for a verified legacy HD wallet. The official single-wallet backup does not write an export file. Multisig paper backups are tracked separately below. Rust-compatible derivation and gap scanning remain node/core concerns. |
| Receive UI: address book, QR and payment request | `views.rs` | Partial. Native GTK displays and copies a verified network-specific address and QR, with the official legacy QR payload available. Native next-unused selection skips seen/older HD indexes and warns instead of reusing the fallback. Address book, labels, explorer and payment requests remain open. Address derivation and validation are node/core responsibilities. |
| Send UI: review/confirm, recipients, send-max and fee choice | `views.rs`, `dialogs.rs`, `fees.rs` | Partial. Native GTK provides read-only fixed and Send Max previews with [exact fee rates](https://github.com/Named666/scruple-c/pull/139). Fixed payments and [Send Max](https://github.com/Named666/scruple-c/pull/142) require two-step confirmation on the managed private devnet. Tests verify one recipient, zero change and unchanged wallet bytes on cancel. Fee slider, external and public sends, and full pending reconciliation remain open. Transaction construction, change selection, fee calculation, signing and broadcast remain node/core responsibilities. |
| Activity and coin-control screens: history, maturity, labels, freeze/lock | `views.rs`, `snapshot.rs` | Partial. Native devnet status can verify a saved payment in the mempool or an active block without editing reservations. The pending/confirmed history view and anchored confirmed pagination use the official address history RPC. Local reservations have a separate read-only view with verified saved input linkage. The [native Coins list](https://github.com/Named666/scruple-c/pull/129) shows up to 64 newest confirmed outputs with maturity, local freeze/reservation state, existing labels, confirmations and creating transaction. Rendered empty/immature/mature cases left the wallet unchanged. [Freeze and unfreeze](https://github.com/Named666/scruple-c/pull/131) are verified in native desktop tests, including cancel and bad-passphrase refusal. [Editing coin labels](https://github.com/Named666/scruple-c/pull/133) passed rendered Unicode save, cancel and clear tests; the editor accepts up to 127 UTF-8 bytes after trimming. [Selected-coin previews](https://github.com/Named666/scruple-c/pull/136) and [private-devnet fixed review](https://github.com/Named666/scruple-c/pull/138) use only the reviewed coins. Full reconciliation and transaction details remain open. The official snapshot carries fee-bump eligibility, but the v0.0.7 desktop does not expose a fee-bump action; the executable workflow is [the wallet CLI](https://github.com/scruple-money/scruple/blob/v0.0.7/src/main.rs#L3200-L3340). |
| Mining screens: start/stop, status, mode, payout and power behavior | `miner.rs`, `views.rs`, `power.rs` | Partial. Optional native GTK control mines one bounded light-mode block on the app-owned devnet with explicit payout, stoppable pre-submit work, and exact active-block verification. Wallet payout selection and rotation, continuous/full-memory controls, award accounting, telemetry and public mining remain open. |
| Pool miner and dashboard: profile, start/stop, worker, hashrate, blocks, payouts, and fleet | `pool_view.rs`, `miner.rs`, `views.rs` | Not ported. Match solo/pool state transitions, worker and payout selection, delayed/error states, and the explicit wallet-stats opt-in. A passing native pool CLI test does not count as GUI parity. |
| Multisig setup UI: vault creation, pairing, backup and recovery | `multisig.rs`, `multisig_view.rs`, `pairing.rs` | Not ported. Gate: user journey and cosigner reconciliation over compatible native wallet APIs. Descriptor derivation, validation and persistence belong to node/core parity. |
| Multisig cosigning UI: partial transaction exchange and QR/webcam | `multisig_view.rs`, `webcam_qr.rs` | Not ported. Gate: offline/animated transport, clear cosigner status, malformed/wrong-network rejection, finalization prompts and explicit camera permission. Partial signing and finalization are node/core responsibilities. |
| Visualizer screens: network/chain, rich list, supply and miner analytics | `visualizer.rs`, `snapshot.rs` | Partial. Network difficulty and implied hashrate use a matching active-tip snapshot and the official compact-target arithmetic. The chart shows up to 60 validated blocks and 60 cadence intervals using the preceding header, and implements the official RandomX epoch boundaries. The supply distribution and top-15 address table read the C node's authenticated snapshot only while requested, check the exact active tip, and use Rust v0.0.7's five leader buckets, remaining solo/other buckets and holder patterns. Stock Rust has no equivalent external RPC and the web view shows unavailable there. Address copy, 100-block miner dominance and other miner analytics remain open. |
| Desktop/mobile host, launcher and packaging | CrossWeb host (separate repository) | Pinned CrossWeb IPC and a Linux GTK/WebKit host with authenticated read-only node IPC and managed private devnet are implemented. Desktop/mobile packages and additional platforms are not verified. Packaging must launch/connect to the C node service; it does not own or reimplement node behavior. |

## Acceptance before WSL

First prove these workflows on a supported native desktop with the C node and
synthetic devnet wallets. The browser smoke test already covers live reads
against the C daemon and Rust v0.0.7; it does not exercise a packaged app.

1. Build and launch from a fresh checkout through CrossWeb's C-based build,
   without Node.js at runtime. Start and stop the bundled C daemon and reflect
   its real sync status, including errors and reconnects.
2. Create, open, lock, recover and restore wallets, then receive and send on a
   disposable chain. Match confirmation, spend preview, recovery, and vault
   workflows. Keep keys, recovery phrases and node credentials in the native
   service rather than persistent web storage.
3. Start and stop solo and pool mining; verify job status, payout selection,
   share accounting, and cancellation with isolated fixtures. Test chain
   and wallet inspection, pool privacy controls, and multisig pairing.
4. Exercise the packaged app and record exact artifacts, platforms, and
   remaining differences. WSL testing is deferred until GUI parity is verified.
