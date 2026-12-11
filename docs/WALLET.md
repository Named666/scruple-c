# Native wallet inspection

Build with `./nob wallet`. Encrypted wallets need OpenSSL 3.2+ or
`WALLET_LIBARGON2=1 ./nob wallet` with the libargon2 development library.
There is no Rust runtime, node, or RPC dependency for these commands.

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
Signing transactions, wallet RPC workflows and native
multisig management remain separate milestones.

## Create or recover a wallet

Build `./nob wallet-write` (use `WALLET_LIBARGON2=1` if needed) with the
[pinned SQIsign signing build](CRYPTO.md). Set its `SQISIGN_INCLUDE_DIR`
and `SQISIGN_LIBRARY`. The resulting `build/scruple-c-wallet` supports
both read-only commands and the following fresh-wallet operations:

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
(initial receiving indices 0, 2, 4, ...). Run a rescan afterwards; the
native rescan CLI is not implemented yet.

`--encrypt` prompts for a passphrase and confirmation, or uses
`SCRUPLE_PASSPHRASE` when set. Both operations create v1 wallets readable
by Rust. Use a trusted directory owned by you; C rejects a group- or
world-writable wallet parent, a symlink lock file, and any existing
destination, including a dangling symlink. New wallet files use mode
0600, and missing parents are created privately. Publication is atomic
and cannot replace a file that appeared after the initial check.

This release only writes fresh wallets. Rust's second `wallet new`
derives another address in-place; the C implementation instead refuses
the existing wallet until safe, lossless updates are ported. Migration,
native rescan and transaction construction remain open.
