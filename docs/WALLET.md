# Native wallet inspection

Build with `./nob wallet`. Encrypted wallets need OpenSSL 3.2+ or
`WALLET_LIBARGON2=1 ./nob wallet` with the libargon2 development library.
There is no Rust runtime, node, or RPC dependency for `list` and `pubkey`.

```sh
build/scruple-c-wallet list --wallet ./wallet.json --network testnet
build/scruple-c-wallet pubkey --wallet ./wallet.json --index 2
```

Both commands read Rust legacy JSON, unencrypted v1 envelopes, and encrypted
Argon2id/ChaCha20-Poly1305 v1 envelopes. For an encrypted wallet the CLI
uses `SCRUPLE_PASSPHRASE` or prompts without terminal echo. The Rust-compatible
`--passphrase` flag is supported, but avoid it because the password may appear
in process listings and shell history. The CLI never rewrites wallets, creates
lock files, or prints private key or recovery phrase fields.

By design this is **inspection**, not a wallet import or migration tool.
It checks key/address commitments and HD seed/entropy consistency; it does
not validate unused vault and wallet lifecycle fields or normalize HD counters.
The reader requires a regular file no larger than 32 MiB; malformed
key/transaction display data and non-printable status text are not emitted.
Signing transactions and native multisig management remain separate milestones.

## Check a wallet balance

```sh
build/scruple-c-wallet balance --wallet ./wallet.json --network testnet \
  --data-dir ./c-testnet
```

`balance` uses an authenticated [local RPC connection](RPC.md#native-read-only-client)
against either C or Rust. Use `--rpc 127.0.0.1:PORT` for an explicit port and
`--cookie FILE` to override the node directory’s private cookie. It sends only
address commitments, batches requests at 1,000 hashes, deduplicates outpoints,
and formats spendable, immature, frozen and pending outgoing amounts like the
pinned Rust CLI. Like Rust, multiple RPC batches are not a single chain snapshot.
C classifies pending locks from the live inputs without saving reconciliation
changes to the wallet. It reports errors rather than partial totals if any call
fails or a response limit is exceeded (8 MiB per reply, 250,000 UTXO rows in total).

## Create or recover a wallet

Build `./nob wallet-write` (use `WALLET_LIBARGON2=1` if needed) with the
[pinned SQIsign signing build](CRYPTO.md). Set its `SQISIGN_INCLUDE_DIR`
and `SQISIGN_LIBRARY`. The resulting `build/scruple-c-wallet` supports
all read-only commands and the following fresh-wallet operations:

```sh
build/scruple-c-wallet new --wallet ./private-wallet/wallet.json --encrypt
build/scruple-c-wallet recover --wallet ./recovered/wallet.json --encrypt
```

`new` creates a 24-word BIP-39 backup and the first receive address.
It prints the backup once after the wallet was written. Run it in a
private terminal: don't redirect its output to a log or pass the backup
to anyone. The default entropy is OS randomness. For bring-your-own
entropy, the Rust-compatible dice, coin, hex and text flags are supported;
by default their input is mixed with OS randomness. Don't use public
examples, weak input, or a shell command line that others can inspect.
`recover` prompts for a valid English BIP-39 phrase and never prints it.
The default initial receive gap is 20; `--gap-limit` supports 0–1,024
(initial receiving indices 0, 2, 4, ...). Run a rescan afterwards.

### Add a receive address to an existing wallet

Run `build/scruple-c-wallet new --wallet ./private-wallet/wallet.json` again,
without creation-only entropy or encryption flags. C derives the next even
index for HD wallets (including older joint-index formats) or adds a random
key to a non-HD legacy wallet. The update keeps old key records, history,
labels, pending inputs, vault metadata, and unrecognized fields; the file is
not reconstructed from the read-only display model. Bare wallets are wrapped
in v1 on save as in Rust.

Existing encrypted wallets stay encrypted and get a fresh salt and nonce.
Existing plaintext wallets stay plaintext even if the passphrase environment
variable is set; unlike Rust, C does not use an address append to implicitly
convert the file. The C writer requires an owned mode-0600 regular file and an
owned parent not writable by other users. It uses the Rust-compatible sidecar
lock and rechecks the file identity before publishing. Don't edit it outside
that lock. This validates the keys, seed/entropy and counters it uses, not
every lifecycle or multisig invariant. Native spending remains a separate milestone.

### Discover used HD addresses after recovery

```sh
build/scruple-c-wallet rescan --wallet ./recovered/wallet.json --network testnet \
  --data-dir ./c-testnet --gap-limit 20
```

Point this at a fully synced C or Rust node. Like Rust, `rescan` walks even
(receive) and odd (change) derivations separately and continues past sparse
saved keys. It uses both live UTXOs and the ever-seen address index, so a spent
receive address still extends discovery. The node must support both RPCs; C
does not silently treat a missing ever-seen index as unused. Batch calls do not
share a chain snapshot, so re-run after a reorg or if the node was catching up.

C atomically saves discovered HD keys and receive/change counters after all
RPCs succeed. It keeps existing records, unknown fields, history and pending
state intact; unlike Rust, it does not save a full transaction reconciliation.
A legacy non-HD rescan reports matching UTXOs but does not rewrite the file.
The scanner caps derivations at index 8191, keys at 8,192, gap at 1,024, and
UTXO rows at 250,000. Failed queries and limits leave the wallet unchanged.

### Write safety

`--encrypt` prompts for a passphrase and confirmation, or uses
`SCRUPLE_PASSPHRASE` when set. Both operations create v1 wallets readable
by Rust. Use a trusted directory owned by you; C rejects a group- or
world-writable wallet parent and symlink lock files. Recovery refuses any
existing destination, including a dangling symlink. Fresh publication cannot
replace a file that appeared after the initial check. New wallet files use mode
0600, and missing parents are created privately. Publication is atomic.


## Preview a payment without signing

```sh
build/scruple-c-wallet preview --wallet ./wallet.json --network devnet \
  --rpc 127.0.0.1:18332 --cookie ./devnet/.cookie --to "$DXSL_TO" \
  --amount-grains 25000000 --fee-rate 2
```

Use `--send-max` instead of an amount to sweep economical inputs in the
quote. The recipient must be Bech32m for the selected network. The JSON
result includes the observed tip, exact transaction bytes and fee, planned
change, and the selected outpoints with their creating transaction IDs.
`--fee-floor-grains` optionally sets a minimum absolute fee.

The command works with `./nob wallet` against a trusted, authenticated
loopback C or Rust node. It pins one cookie, checks the active tip before
and after batched UTXO reads, and uses only confirmed, mature v1 outputs
from the wallet’s saved keys. Frozen and pending outpoints in the saved
wallet remain excluded even if Rust’s sending command would reconcile
them. A preview is not an atomic chain snapshot and may become stale; it
does not allocate a change address, sign, submit, or write the wallet.

## Fee and change previews (library)

`src/wallet_quote.h` quotes an already selected set of eligible v1 inputs
without private keys, a node connection, or modifying the wallet. It
handles an exact amount or Send Max, v1/v2 recipients, a fee rate in
grains per byte, and an optional fee floor. The preview returns integer
fee, send amount, change, absorbed excess, exact wire bytes, and input/
output counts. Divide fee by bytes if you need the effective fee rate.

The byte count includes the actual OutPoint and amount varint widths and
one SQIsign witness per distinct input owner. It follows pinned Rust's
change and Send Max sizing, including its refusal to burn non-dust excess
when an extra output would exceed the transaction size limit. Callers
must check ownership, maturity and reservations before quoting; this is
not an authorization or a CLI send path.

The same library can also recommend inputs from an already vetted snapshot.
Like Rust, it drops uneconomical inputs and compares the net value of the
remaining inputs, accounting for the cheaper witness cost after choosing
another input from the same address. Send Max sweeps the economical inputs.
The result includes ordered indices into the original snapshot and the
exact quote; it does not derive, reserve, or persist a change address.
`./nob wallet-quote-probe` builds the test fixture used for Rust parity.

## Native transaction builder (library)

`src/wallet_tx.h` exposes a builder for already selected v1 inputs and exact
v1/v2 outputs, including any change the caller has chosen. The builder sorts the
inputs and outputs, binds signatures to the full creating outputs and their
txids, and writes one native SQIsign authorization per distinct owner. It
checks maturity and relay policy against the caller's confirmed UTXO snapshot,
requires the exact caller-supplied fee, and verifies the final witness before
returning it. Use the pinned native signing backend from [CRYPTO.md](CRYPTO.md).
The build target `./nob wallet-sqi` includes a fixture probe (not a wallet
command). Isolated C and Rust nodes admit and confirm the same C-built spend.

The builder itself does not reconcile
pending spends, choose coins, derive change, persist reservations, or submit
transactions. Inputs controlled by v2 multisig are not supported by this builder.


The internal pending-spend writer records reserved outpoints, the exact signed
hex and the history entry together in Rust’s wallet format. The sender
must hold the wallet lock and complete both the file sync and directory sync
before broadcasting. If directory sync fails after publication, the reservation
may already be visible; the caller must not broadcast. This writer does not
send transactions or release reservations.


## Pay one recipient with automatic change on devnet

Use a dedicated local devnet and synthetic funds. `pay-devnet` (built by
`./nob wallet-write`) selects mature v1 coins with the same fee-aware policy
as `preview`. It accepts one devnet Bech32m recipient and a fixed amount.
Set a maximum fee in grains; dust change absorbed into the fee counts against
that maximum.

```sh
build/scruple-c-wallet pay-devnet --wallet ./wallet.json \
  --rpc 127.0.0.1:18332 --cookie ./devnet/.cookie \
  --to "$DXSL_TO" --amount-grains 150000000 --fee-rate 3 --max-fee-grains 3000
```

The command excludes saved frozen or reserved inputs, pins a private local
RPC credential and checks the chain tip before saving. The change key,
complete signed transaction, and input reservations are saved in one durable
wallet write before the one permitted submit. HD changes use the odd
derivation chain; already used candidates are retained in the wallet and
skipped for this payment. A failed or malformed address lookup does not
permit allocation. With no dust-free change output, no change key is derived.

Use `pending-status` below if a submit did not return an exact receipt.
Like `send-devnet`, this command retains the reservation on any unconfirmed
submission and never retries automatically. It does not implement batch
sends, send-max, vault inputs, automatic reconciliation, or public-network sends.

## Send one explicit coin on devnet

`send-devnet` is an intentionally limited command from `./nob wallet-write`.
It accepts one explicitly selected mature v1 coin and one devnet Bech32m
recipient. Specify the exact amount and fee in grains; they must consume the
whole input. The creating transaction ID is required in addition to the
outpoint so a reorg cannot silently replace the coin you meant to spend.

```sh
build/scruple-c-wallet send-devnet --wallet ./wallet.json \
  --rpc 127.0.0.1:18332 --cookie ./devnet/.cookie \
  --coin 1:0:0 --coin-txid "$CREATING_TXID" --from "$DXSL_FROM" --to "$DXSL_TO" \
  --amount-grains 99990000 --fee-grains 10000
```

Use a dedicated local devnet node with its own cookie. C pins that credential
during the call, checks the node network and tip, and durably reserves the
input before submitting. A missing or mismatched receipt never causes a
retry. The CLI prints the exact txid and keeps the reservation if submission
doesn't return a matching receipt; check that txid before any manual recovery.
No automatic release, change output, general wallet selection, or send
support on public testnet/mainnet is implemented by this command.

### Check a saved spend without resending it

```sh
build/scruple-c-wallet pending-status --wallet ./wallet.json --network devnet \
  --rpc 127.0.0.1:18332 --cookie ./devnet/.cookie --txid "$TXID"
```

`pending-status` compares the exact signed bytes saved in the wallet with
the node’s transaction record. For a confirmed result, it fetches the
**active block by height**, checks its header and body commitment, and
looks for those exact bytes at the claimed transaction index. A missing,
pruned or inconsistent record is reported as unknown; confirmed lookups
require `--txindex`. An unknown result is not evidence that a spend failed.
The command never transmits the transaction, changes wallet history, or
releases a reservation.
