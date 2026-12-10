# Native cryptographic adapters

The node library uses C99. The optional SQIsign verification adapter calls the
official Level I Round 3 reference C library, which has its own C11 build. It
does not depend on the Rust Scruple runtime. The public-data field/curve code
used to expand Scruple signatures is **not** a constant-time signing library.

At this boundary the wire signature is always 176 bytes. The native code
checks the encoding, reconstructs the omitted response entry via the
challenge isogeny and pairings, and hands the resulting 200-byte reference
signature and original 32-byte spend digest to the official verifier. Expansion
alone never authorizes a spend. The stock reference API does not accept the
Scruple 176-byte wire format directly.

## Reproduce on Linux

Build the pinned Rust test oracle as described in [PARITY.md](PARITY.md). Then:

```sh
git clone https://github.com/SQISign/the-sqisign.git sqisign-ref
git -C sqisign-ref checkout --detach 6d017708db403bf83977fa70770fc4f7f9e9ff21
cmake -S sqisign-ref -B sqisign-ref/build -DCMAKE_BUILD_TYPE=Release \
  -DSQISIGN_BUILD_TYPE=ref -DENABLE_TESTS=OFF -DENABLE_SIGN=OFF -DBUILD_SHARED_LIBS=ON
cmake --build sqisign-ref/build --target sqisign_p324_3

export SQISIGN_INCLUDE_DIR="$PWD/sqisign-ref/include"
export SQISIGN_LIBRARY="$PWD/sqisign-ref/build/src/libsqisign_p324_3.so"
export LD_LIBRARY_PATH="$PWD/sqisign-ref/build/src${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
./nob signature-probe
./nob body-native-probe
python3 tests/parity/compare_sqi_verify.py build/signature-probe \
  upstream/target/release/examples/c_parity_oracle
```

Append `build/body-native-probe` to the [devnet replay](MINING.md) command to
run the block validation a second time with no Rust signature oracle.
Both replays compare fees and resulting UTXOs with the official Rust node.
This is not coverage of every Rust consensus edge case or a mainnet
readiness guarantee.

Wallet-v1 envelope encryption is independent of signing. See
[wallet crypto interoperability](../tests/wallet_crypto/README.md) for the
optional OpenSSL/Argon2 backends and Rust↔C test. Wallet file lifecycle,
key derivation and signing remain separate.
