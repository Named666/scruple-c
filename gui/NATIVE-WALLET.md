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

The **Recovery words** action uses the official v0.0.7 mnemonic entropy
field and checks that it derives the saved HD seed before showing words.
It requires explicit privacy confirmation and a fresh passphrase for an
encrypted wallet. The displayed label is not selectable or copied; the
app clears it on dismissal and wipes its own temporary secret buffers.
No RPC, file writes, or WebView IPC are involved. If no mnemonic was stored, the dialog shows the exact wallet file to back
up manually. A legacy HD wallet also has an explicit, off-by-default seed
reveal. Non-HD files have no seed to reveal. Neither path exports a file
or copies any secret.
The fixture compares known words in encrypted Rust and C wallets, and
checks cancel, incorrect password and exact re-display in GTK.

The selected file and its encryption status appear in the native toolbar.
It holds a [Rust-compatible exclusive file lease](https://github.com/Named666/scruple-c/pull/123)
while a wallet is selected. Close, switch, and shutdown release it
after any outstanding work finishes. **Lock wallet** closes an encrypted
wallet and releases its lease without rewriting the file. Reopen it through
the switcher and enter its passphrase to unlock it. A failed or canceled
switch leaves the previous selection and lease in place. Unlike the Rust
desktop, the C toolbar asks again for operations that require decryption
rather than keeping the wallet passphrase or decrypted keys resident. The [discovered-wallet switcher](https://github.com/Named666/scruple-c/pull/125)
passed rendered encrypted and plaintext switching, cancel and lock release.

The native Linux tests drive the real GTK dialogs under Xvfb and cover
create, open, receive, recovery/rescan, and the [four custom-entropy inputs](https://github.com/Named666/scruple-c/pull/127)
(dice, coin flips, hex and text). Custom entropy is optional and mixes in OS
randomness by default. The separate rendered WebKit smoke covers CrossWeb.
[Startup selection](https://github.com/Named666/scruple-c/pull/148) accepts
an explicit file or a named wallet. [Encrypt wallet](https://github.com/Named666/scruple-c/pull/147)
upgrades a selected plaintext file without changing its decrypted contents.
Remaining gaps include resident unlocked-session behavior, other wallet workflows,
advanced send and reconciliation, and multisig and its paper backups. No WSL or public-network test is part of
these checks.

The [Coins list](https://github.com/Named666/scruple-c/pull/129) shows the 64
newest confirmed owned outputs with maturity, local freeze and reservation
state, label, confirmation count, and creating transaction. [Freeze and
unfreeze](https://github.com/Named666/scruple-c/pull/131) require confirmation
and modify only the reviewed coin's local freeze setting. Tests cover cancel,
wrong passphrase, freezing, unfreezing, and restored eligibility. This is
not full coin control. The [local coin label editor](https://github.com/Named666/scruple-c/pull/133)
can save and clear Unicode labels without changing coin eligibility. Its limit
is 127 UTF-8 bytes after trimming; it refuses to replace an existing label
that is too long to review. Select eligible rows to preview a spend or review
it on the managed private devnet. The reviewed selection cannot silently
pick a different coin.

The desktop Balance action reports confirmed, owned outputs from one observed
local tip. It mirrors the official GUI's mature-only frozen bucket and lists
locally reserved inputs separately. It does not include the official GUI's
unconfirmed incoming, mempool-only spent, or ledger-history views. Private
funded devnets test tip 0 (empty), tip 1 (one immature reward), and tip 2
(the same reward becomes spendable). A same-height reorg fixture tests that
a mixed-tip result is discarded and that the cookie is pinned across reads.

**Payment preview** is read-only. Use a checked network-specific address
and an exact decimal XSL amount or explicit Send Max. The exact fee rate
defaults to 1 grain per byte. From a complete local mempool snapshot,
Economy, Normal and Priority fill the same editable rate field. The private devnet fixture verifies that an immature reward cannot
be selected, then checks the mature reward's size, fee, recipient amount and
change against the v0.0.7 quote oracle. The wallet file is unchanged. This
does not sign, reserve coins, or broadcast.

The C wallet now has a devnet-only, two-step review/confirm API beneath the
desktop. A review keeps no passphrase and does not write the wallet. It
expires after two minutes and is single-use even if confirmation fails. The
confirmation reopens the private wallet under its writer lock and rejects a
changed wallet file, chain tip, fee, change, or selected coin (including its
creating transaction ID). The RPC credential remains pinned across both
steps. Signature and the usual durable reservation only happen after those
checks. If submission has no verified receipt, the reservation is retained;
the review cannot be used to retry.

**Send on private devnet** is present only when the desktop owns its private,
non-listening devnet. To avoid writing test reservations into a regular
wallet, the action accepts only the session's default `wallet.json`.
Create a fresh test wallet there rather than copying your real wallet.
Enter a fixed amount or select Send Max, then verify the full recipient,
amount, fee, change, and debit in a separate native confirmation. Send Max
shows one recipient, no change, and the exact fee before signing. Re-enter the
passphrase (blank only for an unencrypted wallet), check the verification
box, and explicitly choose **Sign and submit on private devnet**. A node
acceptance is not a confirmation; an unverifiable receipt leaves inputs
reserved. Attached nodes and public networks have no send action. The
official fee slider and full pending reconciliation remain open. The official
desktop carries fee-bump eligibility in history, but submission belongs to
the [v0.0.7 wallet CLI](https://github.com/scruple-money/scruple/blob/v0.0.7/src/main.rs#L3200-L3340),
not the desktop. [Fee planning and wire encoding](https://github.com/Named666/scruple-c/pull/144)
and [signed-input checks](https://github.com/Named666/scruple-c/pull/145) are
implemented, but the C CLI still cannot sign or submit a fee bump.

The integration fixture verifies three separate refusals and one confirmed
0.1 XSL transfer on disposable C and Rust devnets. It checks the actual output
and exact fee after confirmation; it does not exercise a public node or
real funds.

The hosted GTK fixture drives the production buttons and checks the quote,
masked second passphrase, disabled confirmation before acknowledgement,
cancel, stale-tip refusal, acceptance in the mempool, exact fee, and
confirmation after an isolated block. The separate backend fixture also
verifies the exact recipient output on C and Rust v0.0.7.

**Check devnet payment** uses the last receipt ID by default, or accepts a
saved transaction ID. It shows whether the exact saved signed transaction
is in the local mempool, in a verified active block, or not verified.
A changed tip invalidates the observation. This action never edits the
wallet, unlocks a reservation, or resends a transaction. The Rust wallet's
full `tx_history`/reconciliation workflow is still separate and open.

The create, open and new receive dialogs show and copy the same address
encoded into their QR image. The default is checksummed Bech32m for the
verified node network. **Show official legacy format** displays and encodes
the same network-neutral address used by the v0.0.7 receive screen. If an
attached node cannot confirm its network, the dialog does not offer a QR or
copy action. Wallet files and address allocation are unchanged. QR rendering
is offline, with a pinned C99 encoder; the test uses independent ZBar decoding
and the exact v0.0.7 address formatter. The official address book, labels and explorer links remain open.

**Next unused receive** is read-only. It follows the official v0.0.7
ordering: even HD indexes before legacy keys, skip addresses already seen
and any even index at or below the highest used receiving index. Its RPC
checks include addresses the local node has seen in confirmed outputs
(even spent ones) or in the mempool. It discards a result after a tip change.
When the reference falls back to an existing or change key because none
is fresh, the C dialog instead gives an explicit warning and directs the
user to derive a new address. It never advertises a fallback as unused.

**Wallet history** shows up to 20 recent node-observed transactions for
the wallet's saved key addresses. It lists pending and confirmed entries,
direction, exact net movement and full fee in grains, the transaction ID,
and the locally observed block/confirmations where known. Like the official
`address_history` RPC, transactions in the mempool come first. A pinned
loopback credential and unchanged active tip bound the read. It never
writes the wallet or presents local-only reservations as chain history.
Pruned history may be absent. **Browse confirmed** pages backward and forward without mempool entries:
pending rows could shift independently and change RPC offsets. Every page
uses the same active tip and saved key set as the first confirmed page,
or asks the user to restart from a fresh view. The browse limit is an offset
of 10,000 confirmed transactions. Vault history, transaction expansion and
reconciliation remain open.

**Local reservations** inspects the wallet file without contacting a node.
It counts reserved inputs, and links them to a saved transaction only when
the exact transaction ID and encoded input agree. Older wallet files with
no saved transaction bytes can still show unlinked reservations. This is
separate from mempool and block status: a confirmation does not by itself
clear the local file. Inconsistent overlapping records report an error
instead of guessing. The dialog never unlocks funds or resends a payment.
