#!/bin/sh
# Native contract and optional desktop end-to-end check. No Node.js needed.
set -eu
cd "$(dirname "$0")/../.."
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "Usage: $0 DAEMON_BINARY [--desktop]" >&2
    exit 2
fi
daemon=$1
case "${2:-}" in '--desktop') desktop=1 ;; '') desktop=0 ;; *) exit 2 ;; esac
temp=$(mktemp -d)
pid=
cleanup() {
    if [ -n "$pid" ]; then
        kill -INT "$pid" 2>/dev/null || :
        wait "$pid" 2>/dev/null || :
    fi
    rm -rf "$temp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
"$daemon" node --network devnet --data-dir "$temp/node" --rpc 127.0.0.1:0 --no-listen \
    --no-dns-seeds --txindex > "$temp/node.log" 2>&1 &
pid=$!
port=
for n in $(seq 100); do
    # Do not mistake the Rust node's private P2P bind for its RPC port.
    port=$(sed -nE '/[Rr][Pp][Cc]/s/.*[Ll]istening on (http:\/\/)?127\.0\.0\.1:([0-9]+).*/\2/p' "$temp/node.log" | tail -1)
    if [ -n "$port" ] && [ -s "$temp/node/.cookie" ]; then break; fi
    if ! kill -0 "$pid" 2>/dev/null; then cat "$temp/node.log" >&2; exit 1; fi
    sleep .05
done
if [ -z "$port" ] || [ ! -s "$temp/node/.cookie" ]; then cat "$temp/node.log" >&2; exit 1; fi
(umask 077; printf '%064d\n' 0 > "$temp/rejected-cookie")
build/gui-native/native-ipc-test "127.0.0.1:$port" "$temp/node/.cookie" "$temp/rejected-cookie"
if [ "${SCRUPLE_GUI_TEST_RESCAN:-0}" = 1 ]; then
    payout=$(build/gui-native/native-wallet-test recover "$temp/synthetic-wallet.json")
    next_receive() {
        before=$(sha256sum "$temp/synthetic-wallet.json")
        build/gui-native/native-wallet-test next-receive "$temp/synthetic-wallet.json" \
            "127.0.0.1:$port" "$temp/node/.cookie" "$1" "$2"
        test "$before" = "$(sha256sum "$temp/synthetic-wallet.json")"
    }
    next_receive 0 fresh
    build/gui-native/native-wallet-test rescan "$temp/synthetic-wallet.json" "127.0.0.1:$port" "$temp/node/.cookie" >/dev/null
    build/gui-native/native-wallet-test desktop-balance "$temp/synthetic-wallet.json" \
        "127.0.0.1:$port" "$temp/node/.cookie" 0 0
    if [ -n "${SCRUPLE_GUI_TEST_MINER:-}" ]; then
        "$SCRUPLE_GUI_TEST_MINER" mine --network devnet --rpc "127.0.0.1:$port" --data-dir "$temp/node" \
            --blocks 1 --to "$payout" >/dev/null
        next_receive 38 fallback
        build/gui-native/native-wallet-test funded-rescan "$temp/synthetic-wallet.json" \
            "127.0.0.1:$port" "$temp/node/.cookie" >/dev/null
        next_receive 40 fresh
        build/gui-native/native-wallet-test desktop-balance "$temp/synthetic-wallet.json" \
            "127.0.0.1:$port" "$temp/node/.cookie" 1 0
        build/gui-native/native-wallet-test desktop-freeze "$temp/synthetic-wallet.json" \
            "127.0.0.1:$port" "$temp/node/.cookie"
        build/gui-native/native-wallet-test payment-preview "$temp/synthetic-wallet.json" \
            "127.0.0.1:$port" "$temp/node/.cookie" immature
        "$SCRUPLE_GUI_TEST_MINER" mine --network devnet --rpc "127.0.0.1:$port" --data-dir "$temp/node" \
            --blocks 1 --to "xsl1:1111111111111111111111111111111111111111111111111111111111111111" >/dev/null
        build/gui-native/native-wallet-test desktop-balance "$temp/synthetic-wallet.json" \
            "127.0.0.1:$port" "$temp/node/.cookie" 2 100000000
        build/gui-native/native-wallet-test desktop-coin-label "$temp/synthetic-wallet.json" \
            "127.0.0.1:$port" "$temp/node/.cookie"
        build/gui-native/native-wallet-test desktop-selected-preview "$temp/synthetic-wallet.json" \
            "127.0.0.1:$port" "$temp/node/.cookie"
        build/gui-native/native-wallet-test desktop-freeze "$temp/synthetic-wallet.json" \
            "127.0.0.1:$port" "$temp/node/.cookie"
        before=$(sha256sum "$temp/synthetic-wallet.json")
        build/gui-native/native-wallet-test payment-preview "$temp/synthetic-wallet.json" \
            "127.0.0.1:$port" "$temp/node/.cookie" mature
        test "$before" = "$(sha256sum "$temp/synthetic-wallet.json")"
    fi
fi
if [ "$desktop" = 1 ]; then
    case "${SCRUPLE_GUI_TEST_ANALYTICS:-}" in
        1) printf 'const expectSupply = true;\n' > "$temp/prelude.js" ;;
        0) printf 'const expectSupply = false;\n' > "$temp/prelude.js" ;;
        "") : > "$temp/prelude.js" ;;
        *) echo 'Invalid analytics test mode.' >&2; exit 2 ;;
    esac
    cat "$temp/prelude.js" "$PWD/gui/test/native-smoke.js" > "$temp/native-smoke.js"
    build/gui-native/scruple-c-gui-smoke "$PWD/build/gui-native/assets" "127.0.0.1:$port" \
        "$temp/node/.cookie" "$temp/native-smoke.js"
fi
if [ "${SCRUPLE_GUI_TEST_RESCAN:-0}" = 1 ] && [ -n "${SCRUPLE_GUI_TEST_MINER:-}" ]; then
    python3 gui/test/native-wallet-reviewed.py build/gui-native/native-wallet-reviewed-test \
        "$temp/synthetic-wallet.json" "127.0.0.1:$port" "$temp/node/.cookie" "$SCRUPLE_GUI_TEST_MINER" "$payout"
fi
