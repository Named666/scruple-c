# Scruple GUI

A separate CrossWeb/BaseDOM web workspace for Scruple, compared against the [official Rust v0.0.7 GUI](https://github.com/scruple-money/scruple/tree/v0.0.7/gui). It provides live, **read-only** Overview, Node/Peers, Explorer and Mempool screens. Wallet, mining, multisig and release packaging are not complete. See [PARITY.md](PARITY.md) for official screen-by-screen gates.

## Build and launch the Linux desktop GUI

Use a C compiler, Git, `pkg-config` and the system GTK 3, WebKitGTK 4.1 (2.40 or newer) and libsoup 3 development libraries. On Debian-style Linux distributions with those libraries available:

```sh
sudo apt install gcc git pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev libsoup-3.0-dev
```

From the repository root (or follow the [clean-checkout walkthrough](../docs/GETTING-STARTED.md)):

```sh
cc -std=c99 -O2 nob.c -o nob
./nob gui-native
```

The build stages pinned CrossWeb and BaseDOM files from Git. It needs no Node.js, npm, Rust, bundler or frontend transpiler. For an offline build, set `CROSSWEB_SOURCE` and `BASEDOM_SOURCE` to existing Git checkouts that contain the exact commits listed below.

To let CrossWeb start and stop its own private devnet, first build the C
node (see [the first-run guide](../docs/GETTING-STARTED.md)), then run:

```sh
build/gui-native/scruple-c-gui build/gui-native/assets --devnet build/scruple-c-node
```

This starts a new genesis-only devnet with a fresh private data directory,
no peer listener, no DNS seeds, and an automatically allocated loopback RPC
port. Closing the app stops and reaps only its own daemon. The terminal
reports the temporary directory so you can inspect its log. This default build does not include the optional wallet toolbar. Managed
devnet never starts mining automatically or joins a public network. See the
[optional single-block devnet mining control](MINING-DEVNET.md).

You can also connect to a separately managed node. For a C node built with
the project's normal node dependencies:

```sh
build/scruple-c-node node --network devnet --data-dir "$HOME/scruple-c-devnet" \
  --rpc 127.0.0.1:18443 --no-listen --no-dns-seeds --txindex
```

Then, in another terminal on the same Linux desktop, from the repository root:

```sh
build/gui-native/scruple-c-gui build/gui-native/assets \
  127.0.0.1:18443 "$HOME/scruple-c-devnet/.cookie"
```

The asset directory must be the trusted output from the build. The desktop host keeps the daemon's cookie in native code, exposes no HTTP RPC proxy, and exposes no wallet writes or mining controls to the WebView. This source build is Linux-only; it is not a Windows, macOS, mobile or WSL compatibility claim.

## Run in a browser for development

Requirements: Node.js 22+ and Git. There are no npm runtime dependencies.

```sh
cd gui
npm run deps                # fetch and copy the pinned BaseDOM and CrossWeb IPC sources
npm test
npm run build               # optional filesystem assets under gui/dist/
npm start                   # shell/UI with explicit disconnected state until configured
```

Open `http://127.0.0.1:5173/`. To read a **local** compatible Scruple node running its authenticated RPC endpoint:

```sh
npm start -- --rpc-port 18332 --cookie-file /absolute/path/to/node-data/.cookie
```

Use a dedicated devnet daemon for testing, with RPC on `127.0.0.1`, no P2P listener or DNS seeding. The read-only Chromium smoke test passes against both the native C daemon and the pinned Rust daemon. The browser preview does not launch a node or require Rust itself. Click a transaction ID in the block result to inspect its inputs and outputs locally. Start the connected daemon with `--txindex` for confirmed transaction details. No remote RPC or public hosting is supported.

## Frameworks and native boundary

- BaseDOM ([`39a1ef5`](https://github.com/Named666/BaseDOM/tree/39a1ef5987f6b21ff8041511d15f920f6106d6dc)): real `startApp`, `defineRoute`, `createComponent` and `signal`. Native ES modules; no runtime CDN or dynamic HTML from RPC responses.
- WebCross is published as CrossWeb ([`b61b77d`](https://github.com/Named666/crossweb/tree/b61b77d21373c381ec9a9d5df38614fb79041207)): the pinned Linux desktop host links the unmodified CrossWeb IPC broker and plug-in registry, and the HTML imports the pinned `src/plugins/ipc/ipc.js`. The generic CrossWeb development host is separate; it can use browser development mode at its default port.
- The Linux desktop build automatically selects its native `scruple.readNode` plug-in. It accepts the bounded `{method, params}` allowlist in [src/contract.js](src/contract.js), returns `{ok:true,result}` or `{ok:false,error}`, and retains credentials natively. Unknown commands are rejected before reaching the CrossWeb queue. The embedded loopback server serves only the app's assets. Native mode does not fall back to browser RPC if the plug-in is unavailable.

## Verify the native build

```sh
SCRUPLE_GUI_SMOKE_BUILD=1 ./nob gui-native
gui/test/native-smoke.sh build/scruple-c-node
gui/test/native-smoke.sh /path/to/official/v0.0.7/scruple
```

These commands exercise the real CrossWeb IPC registry and C plug-in against temporary authenticated devnet nodes. To run the WebKit window and rendered controls too, append `--desktop` in a Linux graphical session or run `xvfb-run -a gui/test/native-smoke.sh build/scruple-c-node --desktop`. Neither test uses public peers or a real wallet.

The loopback adapter checks Host, Origin when present, content type, a same-origin request marker and exact method/parameter allowlists. RPC credentials are read from the daemon’s cookie file by the adapter, never included in a client request or document. The adapter cannot broadcast, sign, create wallets, submit blocks or change node settings.

## Optional real-browser smoke test

With separately installed Playwright/Chromium, run the same smoke test against both backends:

```sh
node test/browser-smoke.mjs /absolute/path/to/rust/scruple
node test/browser-smoke.mjs ../build/scruple-c-node c     # build with ./nob node at repo root
```

If Playwright was installed outside this project, supply its absolute ESM entry path as `PLAYWRIGHT_MODULE`. Set `CHROMIUM_BIN` to select an installed Chromium executable. The test launches a temporary loopback-only devnet without seeding or listening for P2P, and checks live node/peer data, genesis block lookup, its indexed coinbase transaction, a missing transaction, the wallet gate, theme switching, and a phone-width layout. This checks the browser-to-node RPC path, not the native CrossWeb host or public testnet.

### Preview a public multisig backup

In the Linux desktop, choose **Preview vault backup…**, select the expected network,
and choose the local `.scruple-vault.json` file. **Verify** checks the backup and
shows the vault policy, address and security code without changing the wallet.
With the optional wallet toolbar and an open managed private devnet wallet,
**Save restored vault…** presents a separate review before saving the public
metadata. It does not prove control of any key or import private keys.
**Saved vaults** lists that wallet’s stored receive addresses. It does not check
whether an address is already used or advance its index. **Check receive address**
looks up rotating candidates in the isolated node’s seen-address index and pending
outputs. The result applies to that node at the displayed height; it is not an
address reservation or a guarantee that no other node has seen it. A legacy or
exhausted pool doesn’t show a fresh candidate. In that list, explicitly choose **Copy public backup JSON** or **Save public backup…** for a vault. The app
rechecks the exact selected wallet revision and exports only its public configuration.
Use a new filename in a folder you own; the Linux desktop does not overwrite an existing
backup. The file contains public keys and labels, not spending keys or recovery words.
Never select a seed backup or private wallet file for this public-backup workflow.

### Native wallet files (Linux)

Enable the native wallet toolbar with `SCRUPLE_GUI_WALLET=1`. First run
`./nob build` and use the same signing-enabled SQIsign build as
`./nob wallet-write` (`SQISIGN_INCLUDE_DIR` and `SQISIGN_LIBRARY`).
Use OpenSSL 3.2+ or set `WALLET_LIBARGON2=1` and link libargon2 for the
encrypted file format. Then run:

```sh
SCRUPLE_GUI_WALLET=1 ./nob gui-native
```

In managed private devnet, **Browse wallets** shows the app's `wallets/` directory
and its default `wallet.json` when present. Browsing never unlocks, writes, or
sends a wallet. Choose an entry to open it; encrypted files prompt for their
passphrase. **Open wallet** still lets you choose a file directly. An attached
node does not cause the desktop to scan its filesystem. Append
`--wallets /path/to/wallets` to either native launch command to choose a
different local discovery directory explicitly. To select an existing wallet
at launch, append `--wallet /path/to/test-wallet.json`, or use
`--wallets /path/to/test-wallets --open test-wallet` (the wallet name without
`.json`). The explicit file takes precedence. A plaintext wallet opens
without a prompt; an encrypted one asks for its passphrase in a native
dialog. A missing file is not created. Use disposable test wallets for the
managed devnet.

**Create wallet** uses OS randomness by default. **Create with custom entropy**
accepts dice, coins, hex, or freeform text in a masked native field; OS
randomness is mixed by default. Only disable mixing for a deliberate
deterministic setup with genuinely random private input. Custom entropy,
passphrases, and recovery words are not sent to the web view.



Launch as above. **Create wallet** generates 24 recovery words and derives
receive index 0. Write the words down offline when prompted. **Open wallet**
opens or switches to an existing private file (mode 0600). The toolbar names the selected
wallet and shows whether its file is encrypted. **Close wallet** clears the
selection and disables wallet actions until another file is opened. It does
not delete or rewrite the file. **Lock wallet** does the same for an
encrypted wallet and shows that it is locked; reopening requires the
passphrase. **New receive address** writes the
next receive address back to that file. The UI prompts again for a passphrase
on each operation; it does not keep a decrypted wallet open in memory. These
controls are native GTK, not WebView IPC. **Recovery words** reopens the
stored mnemonic after a privacy confirmation and a fresh passphrase prompt.
There is no clipboard copy. Older wallets without stored words show the
file location for manual backup. Only legacy HD wallets offer a separate,
initially hidden seed display; no substitute words are generated. **Recover wallet** restores from
BIP-39 words with the official 20-address gap, then scans the attached local
node. **Rescan wallet** retries independently if the node is unavailable. A
scan is a view of that node's current tip, not proof that it is synchronized.
**Wallet balance** reads the local confirmed outputs with spendable, immature,
frozen mature and locally reserved amounts listed separately. A changed tip
makes the result unavailable rather than mixing two chain views. The **Wallet history** dialog lists up to 20 recent transactions reported by
the local node, including pending activity, but it is not full reconciliation.
The browser preview cannot create, open, or modify a wallet.

Only a wallet-enabled desktop launched with `--devnet` can send a test
payment, from a fresh `wallet.json` in that session's default private
directory. **Send on private devnet** opens a read-only review, then asks
you to verify the exact quote and explicitly sign. **Payment preview**
works without submission; attaching to an external node never enables
sending. See [native wallet checks](NATIVE-WALLET.md).

Receive dialogs show a QR and copyable checksummed address for the active
network. **Show official legacy format** switches both the address and QR
to the format used by the Rust receive screen. No online QR service is used.

The toolbar is not yet the full official Wallet view. Wallet discovery,
wallet-file migration, BYOE, complete history and reconciliation, address
book and labels, a persistent writer lock, and public-network sending
are still open.
