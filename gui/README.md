# Scruple GUI

A separate WebCross/BaseDOM web workspace for Scruple, based on the pinned official Rust GUI. It currently provides live, **read-only** Overview, Node/Peers, Explorer and Mempool screens. Wallet, mining controls, multisig, and native packaging are not complete. See [PARITY.md](PARITY.md) for official screen-by-screen gates.

## Run locally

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

Use a dedicated devnet daemon for testing, with RPC on `127.0.0.1`, no P2P listener or DNS seeding. The read-only Chromium smoke test passes against both the native C daemon and the pinned Rust daemon. This GUI does not launch a node or require Rust itself. Click a transaction ID in the block result to inspect its inputs and outputs locally. Start the connected daemon with `--txindex` for confirmed transaction details. No remote RPC or public hosting is supported.

## Frameworks and native boundary

- BaseDOM ([`39a1ef5`](https://github.com/Named666/BaseDOM/tree/39a1ef5987f6b21ff8041511d15f920f6106d6dc)): real `startApp`, `defineRoute`, `createComponent` and `signal`. Native ES modules; no runtime CDN or dynamic HTML from RPC responses.
- WebCross is published as CrossWeb ([`b61b77d`](https://github.com/Named666/crossweb/tree/b61b77d21373c381ec9a9d5df38614fb79041207)): its unmodified `src/plugins/ipc/ipc.js` is pinned and imported locally. Its dev host loads `http://localhost:5173`; start this GUI on the default port to use loopback mode in that host.
- A packaged host must install a native `scruple.readNode` command before opening the GUI with `?transport=native`. The command accepts the same bounded `{method, params}` allowlist in [src/contract.js](src/contract.js), returns `{ok:true,result}` or `{ok:false,error}`, and retains credentials natively. Native mode fails closed if the plug-in is unavailable. Only the IPC client and contract exist in this release; no packaged native host or wallet plug-in is included.

The loopback adapter checks Host, Origin when present, content type, a same-origin request marker and exact method/parameter allowlists. RPC credentials are read from the daemon’s cookie file by the adapter, never included in a client request or document. The adapter cannot broadcast, sign, create wallets, submit blocks or change node settings.

## Optional real-browser smoke test

With separately installed Playwright/Chromium, run the same smoke test against both backends:

```sh
node test/browser-smoke.mjs /absolute/path/to/rust/scruple
node test/browser-smoke.mjs ../build/scruple-c-node c     # build with ./nob node at repo root
```

If Playwright was installed outside this project, supply its absolute ESM entry path as `PLAYWRIGHT_MODULE`. Set `CHROMIUM_BIN` to select an installed Chromium executable. The test launches a temporary loopback-only devnet without seeding or listening for P2P, and checks live node/peer data, genesis block lookup, its indexed coinbase transaction, a missing transaction, the wallet gate, theme switching, and a phone-width layout. This checks the browser-to-node RPC path, not the native CrossWeb host or public testnet.
