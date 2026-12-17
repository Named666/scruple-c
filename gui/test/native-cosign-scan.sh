#!/bin/sh
set -eu
if [ "$#" -ne 3 ]; then
    printf 'usage: %s Rust-cosign-oracle Rust-chunk-oracle upstream-webcam-source\n' "$0" >&2
    exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"${CC:-cc}" -std=c99 -pedantic -O2 -Wall -Wextra -Werror -Igui/native -Igui/vendor-src/qrcode \
    gui/test/native-cosign-scan.c gui/native/cosign_scan.c gui/vendor-src/qrcode/qrcodegen.c \
    -ldl -o "$work/probe"
"$work/probe"
"$1" > "$work/requests"
python3 - "$2" "$3" "$work/requests" "$work/probe" <<'PY'
import pathlib
import re
import subprocess
import sys

chunk_oracle, webcam_src, requests, probe = sys.argv[1:]
codes = pathlib.Path(requests).read_text().splitlines()
requests = [code for code in codes if code.startswith("xslms1:p:") and len(code) <= 2953]
assert len(requests) == 24, len(requests)
source = pathlib.Path(webcam_src).read_text()
responses = sorted(set(re.findall(r'let golden_response = "(xslms1:r:[A-Za-z0-9_-]+)"', source)))
assert len(responses) == 1, len(responses)
data = requests[-1].encode("ascii").hex() + "\n"
frames = subprocess.run([chunk_oracle, "emit", "360"], input=data, text=True,
                        capture_output=True, check=True, timeout=20).stdout.splitlines()
assert len(frames) > 2, len(frames)
animated = [bytes.fromhex(frame).decode("ascii") for frame in frames]
assert all(frame.startswith("xslms1:c:") for frame in animated)
fixtures = requests + responses + animated
subprocess.run([probe, "--rust-vectors", str(len(fixtures))],
               input="\n".join(fixtures) + "\n", text=True, check=True, timeout=35)
PY
