#!/bin/sh
set -eu
launcher=$(readlink -f -- "$0")
prefix=$(CDPATH='' cd -- "$(dirname -- "$launcher")/.." && pwd -P)
if [ "$#" -eq 1 ] && [ "$1" = --help ]; then
    printf 'Usage: %s [--devnet]\n' "$0"
    printf '%s\n' 'Start a fresh loopback-only private devnet; no wallet, peers, or mining.'
    exit 0
fi
if [ "$#" -ne 0 ] && { [ "$#" -ne 1 ] || [ "$1" != --devnet ]; }; then
    printf '%s\n' 'Only private devnet launch is supported. See --help.' >&2
    exit 2
fi
exec "$prefix/libexec/scruple-c-gui" "$prefix/share/scruple/assets" --devnet "$prefix/bin/scruple-c-node"
