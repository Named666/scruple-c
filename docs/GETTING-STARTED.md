# Build Scruple C from scratch

This guide starts with a fresh checkout and ends with a private devnet node.
It does not join a public network, create a wallet, or start mining.

| What you are building | What you need |
| --- | --- |
| C99 core and tests | A C toolchain (`cc`, linker, and `ar`). No Rust, Cargo, CMake, or Node.js. |
| Full C daemon from dependency source | The C toolchain plus a C++ toolchain for upstream RandomX, CMake/Make, Git, curl, and unzip. No Rust or Cargo. The helper builds pinned RandomX, SQIsign and SQLite locally. |
| HTML/BaseDOM GUI in a browser | The current optional loopback development adapter uses Node.js 22+. It is separate from the C daemon. |
| Native CrossWeb desktop GUI | CrossWeb uses a C-compiler/`nob` native host with the platform's webview SDK. The HTML/ES modules do not require Node.js at runtime. An integrated, release-equivalent Scruple desktop app is not yet available. |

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

## 3. Start a private node and check it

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

## 4. Optional: open the read-only browser GUI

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
