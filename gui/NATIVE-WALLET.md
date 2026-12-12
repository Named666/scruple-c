# Native wallet parity checks

Oracle: [official Scruple v0.0.7 wallet dialogs](https://github.com/scruple-money/scruple/blob/653b6e82b6c9fb75383ddeda6c4c2bcf0b4570a1/gui/src/dialogs.rs)
and [wallet implementation](https://github.com/scruple-money/scruple/blob/653b6e82b6c9fb75383ddeda6c4c2bcf0b4570a1/src/wallet.rs).
These checks use disposable test files and private, non-listening devnets.

| Official behavior | C native path | Acceptance evidence |
| --- | --- | --- |
| Generate fresh 24-word recovery seed and first receive key at index 0 | `native/wallet.c` calls the C wallet writer with 32 bytes of OS-backed cryptographic randomness | Encrypted test file opens in stock Rust; 24 words and private permissions tested. |
| Open encrypted file and generate the next receive key | Native GTK buttons; C wallet document and atomic append | Files cross-open in both directions. Index 2 and address compared; wrong passphrase and overwrite rejected. |
| Restore from BIP-39 and scan for UTXOs using the default gap of 20 | Native masked input; background C wallet restore/rescan against authenticated loopback | All 20 initial addresses exactly match Rust. Separately, a rescan on each private daemon finds a single 1 XSL coinbase paid to the wallet's last initial address (index 38) and extends the gap. |
| Report both recovery and scan outcomes when a node is unavailable | Native recovery saves first; scan is separately retryable | Not yet verified through the rendered dialog. Successful scans report the local tip's view, not public sync or spendable balance. |

The contract tests call the backend used by the GTK dialogs. The hosted
Linux test also renders the production GTK toolbar under Xvfb and drives
Create, Open and New receive address through their real dialogs, checking
masked inputs, recovery phrase display, file mode and the displayed address.
The CrossWeb WebKit view is covered by its separate rendered smoke. The GTK
recovery/rescan dialogs and error paths still need rendered testing. Remaining wallet
parity includes the official wallet list and switcher, lock/unlock and
long-lived exclusive lock, backup review/export, existing-file migration,
BYOE, network-specific receive QR, balance and history, freeze/coin control,
send/receipt/reconciliation, and multisig. No WSL or public network test is
part of these checks.
