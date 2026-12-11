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
Creation, recovery, signing transactions, wallet RPC workflows and native
multisig management remain separate milestones.
