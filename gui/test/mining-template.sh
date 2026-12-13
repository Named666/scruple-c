#!/bin/sh
# Native-only private-devnet block-job parity; no WebKit, desktop SDK, or
# public endpoint. Arguments are executable paths to C and pinned Rust nodes.
set -eu
cd "$(dirname "$0")/../.."
if [ "$#" -ne 2 ]; then
    printf '%s\n' "Usage: $0 C_DAEMON RUST_V007_DAEMON" >&2
    exit 2
fi
: "${RANDOMX_INCLUDE_DIR:?Set the pinned upstream RandomX include directory}"
: "${RANDOMX_LIBRARY:?Set the pinned upstream RandomX static library}"
"${CC:-cc}" -std=c99 -pedantic -Wall -Wextra -Werror -O2 -pthread \
    -Isrc -Igui/native -I"$RANDOMX_INCLUDE_DIR" \
    gui/test/mining-template.c gui/native/mining_template.c gui/native/solo_job.c src/rpc_client.c src/rpc_json.c \
    src/mining.c src/proof.c build/libscruple.a "$RANDOMX_LIBRARY" -lstdc++ -lm \
    -o build/gui-mining-template-probe
python3 gui/test/mining-template.py build/gui-mining-template-probe "$1" "$2"
