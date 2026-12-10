# Official Scruple GUI parity

Release target: [Scruple Rust v0.0.6 GUI at 153f59f](https://github.com/scruple-money/scruple/tree/153f59f5d04aca57f52b8c549892c8d08be22210/gui/src). Current Rust `master` (`7129a64`) is reviewed separately for forward-porting. This is feature accounting, not a claim that the web port has complete parity.

| Official area | Source | Web status and gate |
| --- | --- | --- |
| Workspace sidebar, network identity, responsive chrome and dark/light themes | `views.rs`, `theme.rs`, `ui_kit.rs`, `icons.rs` | Implemented for the current read-only sections. Desktop keyboard shortcuts and full component/icon parity remain open. |
| Overview: chain, header and peer/sync stats | `views.rs`, `snapshot.rs` | Implemented: live node identity, tip, header height, peers, mempool count, UTXO count, next target, pruning. Wallet balances, UTXO economics, and saved-session state remain open. |
| Node: connected peer list | `views.rs`, `snapshot.rs` | Implemented: addresses, direction, heights and RTT. Add/remove peer, bans, advanced diagnostics, node configuration, in-process node lifecycle and sync controls remain open. |
| Explorer: recent headers, block and transaction lookup | `explorer.rs`, `views.rs` | Implemented: recent headers and block height/hash or transaction-ID lookup through local RPC; tx outputs shown. Advanced browsing, input drilldowns, wallet-to-explorer links, complete raw details and confirmation-state UI remain open. |
| Mempool | `views.rs`, `fees.rs`, `snapshot.rs` | Implemented read-only count, bytes and transaction fee details. Live fee presets, visualization/analytics, and wallet-specific pending actions remain open. |
| Wallet open/create/lock/unlock/close, wallet switcher, encrypted local storage | `wallet_store.rs`, `dialogs.rs`, `main.rs` | Not ported. Gate: use native wallet APIs; no secret keys or RPC cookie stored by the browser. |
| BIP-39/BYOE; backup verification/recovery and gap-limit rescan | `byoe.rs`, `dialogs.rs`, `wallet_store.rs` | Not ported. Gate: match Rust fixtures and recovery behavior, including mnemonic protection, address-gap handling and recovery warnings. |
| Receive, address book, QR and payment request | `views.rs` | Not ported. Gate: real address derivation, main/test/dev address validation, labels and copy/QR behavior. |
| Send, review and confirmation, multi-recipient, send-max, change rotation and fees | `views.rs`, `dialogs.rs`, `fees.rs` | Not ported. Gate: exact integer amounts, full transaction preview, separate user confirmation before native signing/broadcast, receipts and truthful failure states. |
| Activity, coin list, maturity, coin control, locking, RBF | `views.rs`, `snapshot.rs` | Not ported. Gate: reconcile confirmed and pending history, maturity/lock/freeze/labels, single and batch coin selection, real fee bump and failure cases. |
| Solo/pool mining controls, status, light/full mode, payout address rotation and power behavior | `miner.rs`, `views.rs`, `power.rs` | Not ported to GUI. Gate: native worker controls, network/payout disclosure, cancellation and verified reward accounting. |
| Multisig creation, pairing, backup verification and recovery | `multisig.rs`, `multisig_view.rs`, `pairing.rs` | Not ported. Gate: official vault descriptor/export fixtures, threshold flows, cosigner reconciliation, off-device signing and activation. |
| Multisig spending, PSX exchange and animated QR/webcam | `multisig_view.rs`, `webcam_qr.rs` | Not ported. Gate: offline and animated transport, reject malformed/wrong-network data, finalization/broadcast, explicit device permission. |
| Network/chain visualizer, rich list, supply and miner analytics | `visualizer.rs`, `snapshot.rs` | Not ported. Gate: validate computed statistics on comparable snapshots and handle stale/partial data explicitly. |
| Embedded desktop/mobile packaging and native launcher | CrossWeb host (separate repository) | Pinned CrossWeb IPC client integrated. Unmodified dev host can use loopback browser transport; Scruple native plug-in and desktop/mobile packages are not yet implemented or tested. |
