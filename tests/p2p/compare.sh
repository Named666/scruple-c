#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
if [ "$#" -ne 1 ]; then
    echo "Usage: sh tests/p2p/compare.sh /path/to/pinned-scruple-rust-checkout" >&2
    exit 2
fi
rust=$(CDPATH='' cd -- "$1" && pwd)
pin=153f59f5d04aca57f52b8c549892c8d08be22210
if [ "$(git -C "$rust" rev-parse HEAD)" != "$pin" ]; then
    echo "Expected the Rust reference at $pin" >&2
    exit 2
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/ref"
git -C "$rust" archive --format=tar "$pin" > "$work/ref.tar"
tar -xf "$work/ref.tar" -C "$work/ref"
mkdir -p "$work/ref/examples"
cp "$root/tests/p2p/rust_oracle.rs" "$work/ref/examples/p2p_oracle.rs"
"${CC:-cc}" -std=c99 -Wall -Wextra -Werror -pedantic -I "$root/src" \
    "$root/src/p2p_wire.c" "$root/tests/p2p/wire_test.c" -o "$work/wire_test"
"$work/wire_test"
"$work/wire_test" --vectors > "$work/c-vectors"
(
    cd "$work/ref"
    CARGO_NET_OFFLINE=${CARGO_NET_OFFLINE:-true} CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$work/target"} \
        "${CARGO:-cargo}" run --quiet --locked --release --example p2p_oracle
) > "$work/rust-vectors"
diff -u "$work/rust-vectors" "$work/c-vectors"
printf '%s\n' 'p2p wire: all 17 vectors match the pinned Rust reference'
