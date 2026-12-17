# Wallet v1 crypto interoperability

The C API implements the local envelope cryptography used by pinned [Rust
Scruple](https://github.com/scruple-money/scruple/blob/153f59f5d04aca57f52b8c549892c8d08be22210/src/wallet.rs#L1542)
and the [protocol spec](https://scruple.money/spec/). This is not the full wallet:
the API does not parse JSON, validate HD state, or perform file locking/writing.
It requires a caller to validate the encrypted and KDF fields before decoding
metadata, and never releases unauthenticated plaintext to the caller.

OpenSSL 3.2+ is sufficient when its OpenSSL Argon2id provider is available. For
OpenSSL 3.0/3.1 build with `-DXSL_WALLET_USE_LIBARGON2` and the reference libargon2
headers/library (`pkg-config --cflags --libs libargon2` in addition to libcrypto).

Linux test, from the C repo (use a disposable pinned **Rust** checkout for the
example and its unchanged lockfile):

```sh
RUST_REPO=/absolute/path/to/disposable/rust-scruple
mkdir -p "$RUST_REPO/examples" build
cp tests/wallet_crypto/oracle.rs "$RUST_REPO/examples/c_wallet_crypto_oracle.rs"
cargo build --manifest-path "$RUST_REPO/Cargo.toml" --locked --release -p scruple --example c_wallet_crypto_oracle
cc -std=c99 -pedantic -Wall -Wextra -Werror -shared -fPIC src/wallet_crypto.c \
  $(pkg-config --cflags --libs libcrypto) -o build/libwallet_crypto.so
python3 tests/wallet_crypto/interop.py build/libwallet_crypto.so \
  "$RUST_REPO/target/release/examples/c_wallet_crypto_oracle"
```

The harness uses keyless synthetic envelopes and discards all files on exit.
Rust is the test oracle only, not linked with the C wallet module. The fallback
accepts the same version, costs, salt and nonce, but its platform build needs
separate verification when not covered by CI.
