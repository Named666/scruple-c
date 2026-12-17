# Native cryptographic adapters

The node library and wallet adapter are C. SQIsign key generation and signing
use the official Level I Round 3 reference C implementation, pinned below. The
local public-data field/curve code used to expand signatures is **not** a
constant-time signing library and is never used for secret operations.

At this boundary the wire signature is always 176 bytes. The native code
checks the encoding, reconstructs the omitted response entry via the
challenge isogeny and pairings, and hands the resulting 200-byte reference
signature and original 32-byte spend digest to the official verifier. Expansion
alone never authorizes a spend. The stock reference API does not accept the
Scruple 176-byte wire format directly.

## Reproduce on Linux

Build the pinned C SQIsign dependency and the Scruple C library:

```sh
git clone https://github.com/SQISign/the-sqisign.git sqisign-ref
git -C sqisign-ref checkout --detach 6d017708db403bf83977fa70770fc4f7f9e9ff21
python3 tools/patch_sqisign_seeded_keygen.py sqisign-ref
cmake -S sqisign-ref -B sqisign-ref/build -DCMAKE_BUILD_TYPE=Release \
  -DSQISIGN_BUILD_TYPE=ref -DENABLE_TESTS=OFF -DENABLE_SIGN=ON -DBUILD_SHARED_LIBS=ON
cmake --build sqisign-ref/build --target sqisign_p324_3

export SQISIGN_INCLUDE_DIR="$PWD/sqisign-ref/include"
export SQISIGN_LIBRARY="$PWD/sqisign-ref/build/src/libsqisign_p324_3.so"
export LD_LIBRARY_PATH="$PWD/sqisign-ref/build/src${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
./nob build
./nob wallet-sqi
python3 tests/parity/compare_wallet_sqi.py build/wallet-sqi-probe build/wallet-sqi-verify upstream/target/release/examples/c_parity_oracle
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


The CI wallet check compares deterministic seed-0x42 public keys byte for
byte against the Rust golden vector. It also tests both signing directions:
Rust verifies a C signature, then C verifies a Rust signature made from the
same C-generated secret key. The Rust executable is a test oracle only; wallet
operations are implemented in C.

`src/wallet_sqi.c` provides actual C Level 1 key generation and signing. It
returns an 83-byte public key, a 270-byte compact secret key, and Scruple's
176-byte compressed signature. `./nob wallet-sqi` builds the adapter and runs
a generated-key sign/verify probe through the official C verifier. Compression
follows the protocol's matrix entry selection and bit-196 encoding. The private
signing operation wipes temporary standard-signature bytes. Call
`xsl_sqi_secret_key_wipe` when a secret key is no longer needed.

The C wallet derivation path now composes English BIP-39 parsing and NFKD
seed derivation, Rust-compatible BLAKE3 HD child seeds, deterministic C SQIsign
key generation, and the v1 address hash. `src/wallet_key.c` exposes this
path; CI compares the resulting public key and address bytes against Rust.
Differential tests also cover BIP-39 checksums, all standard entropy sizes,
Unicode normalization, and HD seed vectors.

BIP-39 normalization uses the vendored MIT-licensed utf8proc source pinned to
`JuliaStrings/utf8proc` commit `16efa09575f5b0be9f6aa7ee6f17591d0105ebfd`.
Wallet-v1 envelope encryption remains a separate crypto adapter. See
[wallet crypto interoperability](../tests/wallet_crypto/README.md) for the
OpenSSL/Argon2 format. Full wallet JSON lifecycle, locking, recovery/rescan,
transaction construction, coin control, and GUI wallet flows remain open
parity work.
