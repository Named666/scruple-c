# Official Scruple GUI parity

Release target: [Scruple Rust v0.0.6 GUI at 153f59f](https://github.com/scruple-money/scruple/tree/153f59f5d04aca57f52b8c549892c8d08be22210/gui/src). Current Rust `master` (`7129a64`) is reviewed separately for forward-porting.

## Scope boundary

This file tracks GUI-owned behavior only: screens, layout, user journeys,
presentation, desktop/mobile host integration, and packaging. It does not track
consensus, P2P, chain storage, wallet key derivation/signing, RPC method
implementation, or mining engine behavior; those belong to [node/core parity](../docs/PARITY.md).
A GUI row may identify a missing node service as a dependency, but it must not
duplicate node implementation work. The C `gui/` project is currently a
browser-hosted WebCross/BaseDOM front end and does not run the C node or hold
wallet secrets. Read-only node views consume a bridge/API and do not count as
implementing the underlying node capability.

| Official area | Source | Web status and gate |
| --- | --- | --- |
| Workspace sidebar, network identity, responsive chrome and dark/light themes | `views.rs`, `theme.rs`, `ui_kit.rs`, `icons.rs` | Implemented for the current read-only sections. Desktop keyboard shortcuts and full component/icon parity remain open. |
| Overview: chain, header and peer/sync presentation | `views.rs`, `snapshot.rs` | Implemented read-only: node identity, tip, header height, peers, mempool count, UTXO count, next target, pruning. Wallet balances, UTXO economics, and saved-session state remain open. The GUI renders node-provided values; it does not calculate consensus state. |
| Node screen: peer and sync presentation | `views.rs`, `snapshot.rs` | Implemented read-only: addresses, direction, heights and RTT. GUI controls for add/remove peer, bans, diagnostics, configuration, node lifecycle and sync are not ported. These controls depend on the C node RPC/daemon API; networking and ban logic remain node-owned and are not counted here. |
| Explorer screens: recent headers, block and transaction lookup | `explorer.rs`, `views.rs` | Implemented read-only: recent headers and block height/hash or transaction-ID lookup through the current bridge; Block results open indexed transaction details locally, showing input outpoints, resolved prevouts, outputs and confirmation counts. The dual-backend browser smoke verifies the genesis coinbase drill-down and missing-transaction state. Advanced browsing, previous-output navigation, wallet-to-explorer links, complete raw details, and the official external-link behavior remain open. RPC implementation belongs to node/core parity. |
| Mempool screen and fee presentation | `views.rs`, `fees.rs`, `snapshot.rs` | Implemented read-only count, bytes and transaction fee details. Live fee presets, visualization/analytics, and wallet-specific pending actions remain open. Mempool admission, eviction and replacement are node-owned. |
| Wallet screens: open/create/lock/unlock/close, wallet switcher and status | `wallet_store.rs`, `dialogs.rs`, `main.rs` | Not ported. Gate: call a native wallet service and represent lock state truthfully; browser code must not implement key custody or store node credentials. Wallet format, encryption and lifecycle API are node/core responsibilities. |
| Wallet onboarding and recovery journeys: BIP-39/BYOE, backup, restore and rescan | `byoe.rs`, `dialogs.rs`, `wallet_store.rs` | Not ported. Gate: provide clear, tested user flows over node wallet APIs; Rust-compatible derivation, mnemonic handling, gap scanning and recovery logic remain node/core work. |
| Receive UI: address book, QR and payment request | `views.rs` | Not ported. Gate: show addresses from the wallet service, validate network identity, and implement labels/copy/QR behavior. Address derivation and validation are node/core responsibilities. |
| Send UI: review/confirm, recipients, send-max and fee choice | `views.rs`, `dialogs.rs`, `fees.rs` | Not ported. Gate: exact integer display, complete preview, explicit confirmation, receipts and truthful error states. Transaction construction, change selection, fee calculation, signing and broadcast remain node/core responsibilities. |
| Activity and coin-control screens: history, maturity, labels, freeze/lock, RBF | `views.rs`, `snapshot.rs` | Not ported. Gate: reconcile confirmed/pending history and clearly present maturity, locks, labels, selected inputs and fee-bump outcomes. UTXO selection, locking and RBF policy are node/core responsibilities. |
| Mining screens: start/stop, status, mode, payout and power behavior | `miner.rs`, `views.rs`, `power.rs` | Not ported. Gate: controls and status must reflect native worker state, show network/payout, cancellation and reward accounting. Mining engine, pool protocol and worker lifecycle belong to node/core parity. |
| Multisig setup UI: vault creation, pairing, backup and recovery | `multisig.rs`, `multisig_view.rs`, `pairing.rs` | Not ported. Gate: user journey and cosigner reconciliation over compatible native wallet APIs. Descriptor derivation, validation and persistence belong to node/core parity. |
| Multisig cosigning UI: partial transaction exchange and QR/webcam | `multisig_view.rs`, `webcam_qr.rs` | Not ported. Gate: offline/animated transport, clear cosigner status, malformed/wrong-network rejection, finalization prompts and explicit camera permission. Partial signing and finalization are node/core responsibilities. |
| Visualizer screens: network/chain, rich list, supply and miner analytics | `visualizer.rs`, `snapshot.rs` | Partial. Network difficulty and implied hashrate use a matching active-tip snapshot and the official compact-target arithmetic. The chart shows up to 32 validated headers, versus 60 points in the official view. Cadence, epoch, rich list, supply and miner analytics remain open. |
| Desktop/mobile host, launcher and packaging | CrossWeb host (separate repository) | Pinned CrossWeb IPC client integrated. The development host can use loopback browser transport; Scruple native plug-in and desktop/mobile packages are not implemented or tested. Packaging must launch/connect to the C node service; it does not own or reimplement node behavior. |
