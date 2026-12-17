# Build Scruple C from scratch

This guide starts with a fresh checkout and opens the native Linux desktop
on a private devnet. The first-run steps never join a public network or mine.
For WSL readiness and what remains unverified, see the [pre-WSL parity handoff](WSL-HANDOFF.md).

| What you are building | What you need |
| --- | --- |
| C99 core and tests | A C toolchain (`cc`, linker, and `ar`). No Rust, Cargo, CMake, or Node.js. |
| Full C daemon from dependency source | The C toolchain plus a C++ toolchain for upstream RandomX, CMake/Make, Git, curl, and unzip. No Rust or Cargo. The helper builds pinned RandomX, SQIsign and SQLite locally. |
| Native CrossWeb desktop GUI | The C toolchain, Git, `pkg-config`, GTK 3, WebKitGTK 4.1 and libsoup 3. No Node.js, npm, Rust or bundler. The managed-node launch uses the daemon built in step 2. |
| Optional browser preview | Node.js 22+ runs the development adapter separately from the daemon. |

## 1. Check out and build the C core

```sh
git clone https://github.com/Named666/scruple-c.git
cd scruple-c
cc -std=c99 -O2 nob.c -o nob
./nob build
./nob test
```

The core builds into `build/libscruple.a`. It does not contain the full node
or RandomX miner. If your tools are already installed, nothing after the
clone downloads dependencies for this step.

## 2. Build the full node on Linux

Install the system tools if they are not already present. On Debian or Ubuntu:

```sh
sudo apt-get update
sudo apt-get install build-essential cmake git curl unzip
```

From the repository root:

```sh
sh tools/build-node-from-source.sh
```

The helper downloads the pinned [RandomX](https://github.com/tevador/RandomX/tree/12f2c2ffe2108d6cf54c391fee33c8bc3646cdab)
and [SQIsign](https://github.com/SQISign/the-sqisign/tree/6d017708db403bf83977fa70770fc4f7f9e9ff21)
sources and checks the SQLite archive hash before building it. It links
these libraries into `build/scruple-c-node` and also builds the native
`build/scruple-c-rpc` client. It does not start anything. Set `JOBS=4` to
change dependency build parallelism. The verification-only SQIsign build
used here does not include wallet signing; see the [wallet guide](WALLET.md)
if you need native wallet changes or signing.

If your system already provides the three compatible libraries, you can
build the C code with `./nob node` instead. Set `*_INCLUDE_DIR` and
`*_LIBRARY` for RandomX, SQIsign and SQLite to their installed paths.
See the [native node build notes](SYNC.md#persistent-local-node).

## 3. Build and open the native desktop

On Debian-style Linux with WebKitGTK 2.40 or newer:

```sh
sudo apt-get install pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev libsoup-3.0-dev
./nob gui-native
smoke_dir=$(mktemp -d /tmp/scruple-desktop-smoke.XXXXXXXX) &&
  TMPDIR="$smoke_dir" build/gui-native/scruple-c-gui \
    build/gui-native/assets --devnet build/scruple-c-node
```

Run these from the repository root in a graphical Linux session. CrossWeb
compiles the host with your C compiler and stages the pinned HTML, BaseDOM
and CrossWeb files. The window should show **DEVNET**, validated height
**0**, and no connected peers. This is a fresh private chain, so it should
stay at genesis. The app chooses a loopback RPC port, prints the private
data directory, and stops its own node when you close the window. It does
not join a network, start mining, or create a wallet on this path.

Closing the app does not delete its data directory. After a successful
smoke, remove only the new fixture directory printed by this command:
`printf '%s\n' "$smoke_dir"`. If this is the exact directory you just
created and it contains no wallet you want to keep, remove it from the same
shell with `rm -r -- "$smoke_dir"`. On failure, keep that directory for
`scruple-gui-*/node.log`. Do not share the RPC cookie or wallet files.
Never remove all of `TMPDIR` or reuse a directory with existing data.

For pre-fetched dependency checkouts, see the [offline build options](../gui/README.md#build-and-launch-the-linux-desktop-gui).
This is a Linux source build, not a packaged release or a WSL compatibility
claim. The installed-layout smoke test validates a fresh staging directory,
genesis and child shutdown on its runner. It does not establish the
minimum supported distribution.

### Optional: stage a separate local desktop directory

Starting with the native node and desktop builds above, stage a private
installation in a new directory. No root privileges or system files are needed:

```sh
./nob rpc-client
sh tools/stage-linux-desktop.sh "$HOME/scruple-c-local"
"$HOME/scruple-c-local/bin/scruple-c-desktop"
```

The launcher works from another working directory and after moving the
installation as a unit. It starts only a fresh loopback private devnet, not
a public node or miner. The script refuses to overwrite any existing
destination. The directory uses your machine's native runtime libraries;
it is not a distributable release archive or a minimum-distro guarantee.
For a disposable run, use the dedicated `TMPDIR` and cleanup instructions
above.

### Optional: enable the native wallet toolbar

The node helper builds **verification-only** SQIsign. Use a separate
signing-enabled build for the wallet, without replacing the node's
dependency checkout. From the repository root:

```sh
sudo apt-get install python3 libssl-dev libargon2-dev
git clone https://github.com/SQISign/the-sqisign.git build/sqisign-wallet
git -C build/sqisign-wallet checkout --detach 6d017708db403bf83977fa70770fc4f7f9e9ff21
python3 tools/patch_sqisign_seeded_keygen.py build/sqisign-wallet
cmake -S build/sqisign-wallet -B build/sqisign-wallet-out -DCMAKE_BUILD_TYPE=Release \
  -DSQISIGN_BUILD_TYPE=ref -DENABLE_TESTS=OFF -DENABLE_SIGN=ON -DBUILD_SHARED_LIBS=ON
cmake --build build/sqisign-wallet-out --target sqisign_p324_3
export SQISIGN_INCLUDE_DIR="$PWD/build/sqisign-wallet/include"
export SQISIGN_LIBRARY="$PWD/build/sqisign-wallet-out/src/libsqisign_p324_3.so"
export LD_LIBRARY_PATH="$PWD/build/sqisign-wallet-out/src${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
./nob build
SCRUPLE_GUI_WALLET=1 WALLET_LIBARGON2=1 ./nob gui-native
build/gui-native/scruple-c-gui build/gui-native/assets --devnet build/scruple-c-node
```

The example uses libargon2 for encrypted wallets. If your OpenSSL 3.2+
already provides Argon2id, you can omit `WALLET_LIBARGON2=1` and the
libargon2 development package. The C wallet toolbar can create or open
a compatible private wallet.
Use a disposable wallet on this devnet. The wallet can preview estimates
against an attached node, but desktop sending is only available on its
own managed private devnet. See [native wallet behavior](../gui/NATIVE-WALLET.md).

## 4. Optional: start a standalone private node

In the first terminal, from the repository root:

```sh
build/scruple-c-node node --network devnet --data-dir ./c-devnet \
  --no-listen --no-dns-seeds --rpc 127.0.0.1:29332
```

In the second terminal:

```sh
build/scruple-c-rpc --rpc 127.0.0.1:29332 \
  --cookie-file ./c-devnet/.cookie info
```

A fresh node reports `"network":"devnet"` and `"height":0`. With the
flags above it has no peers, and it will stay at genesis. That's expected.
Keep its RPC cookie private; press Ctrl+C in the first terminal to stop it.

## 5. Optional: open the read-only browser preview

Leave the devnet node running. From a new terminal:

```sh
cd gui
npm run deps
npm start -- --rpc-port 29332 --cookie-file "$PWD/../c-devnet/.cookie"
```

Open `http://127.0.0.1:5173/`. This is the **development browser preview**,
not an installed CrossWeb desktop build. It can inspect the running node
but cannot manage wallets or start mining. Follow the [GUI guide](../gui/README.md)
for the current host and packaging status.
