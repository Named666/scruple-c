"""Exact Rust public multisig response, PoP digests, and real SQIsign proofs."""
import base64
from pathlib import Path
import subprocess
import sys

c, rust = (str(Path(arg).resolve()) for arg in sys.argv[1:])


def call(binary, *args, data=None):
    return subprocess.check_output([binary, *args], input=data, timeout=40)


assert call(c) == call(rust)  # 1024 v1/v2 and key-share digest vectors
probe = call(rust, "verify")
assert len(probe.splitlines()) == 60
assert call(c, "verify", data=probe) == b"matched\n" * 60

wire = call(rust, "wire").splitlines()
assert len(wire) == 6
raw = [base64.urlsafe_b64decode(row[9:] + b"===")[:-8] for row in wire]
legacy, rotating = raw[:2]
assert legacy[0] == 1 and rotating[0] == 2
retag = [
    legacy[:4], legacy + b"\x00", b"\x04" + legacy[1:],
    legacy[:1] + b"\x03" + legacy[2:], legacy[:2] + b"\x00"*8 + legacy[10:],
    legacy[:10] + b"\x04" + legacy[11:], legacy[:11] + b"\x21" + legacy[12:],
    b"\x02" + legacy[1:] + b"\x00\x00",  # accepted nonpreferred version, normalizes to v1
    b"\x02" + legacy[1:] + b"\xff\xff",
    rotating[:-1],
]
# Rust and C both allow the format's largest pool, independently of whether
# its public keys pass proof verification. The body remains bounded.
max_pool = b"\x02" + legacy[1:] + (19999).to_bytes(2, "little") + bytes(19999 * 83)
retag.append(max_pool)
examples = call(rust, "tag", data=b"\n".join(body.hex().encode() for body in retag) + b"\n").splitlines()
for frame in wire:
    examples.extend((frame, b"XSLMS1:R:" + frame[9:], frame + b"=", b" " + frame,
                     frame[:-1] + (b"B" if frame[-1:] != b"B" else b"A")))
examples.extend((b"", b"xslms1:r:AAA", b"xslms1:i:AAA", b"xslms1:r:???"))
uri = b"\n".join(examples) + b"\n"
outputs = call(c, "decode", data=uri)
assert outputs == call(rust, "decode", data=uri)
assert outputs.splitlines()[len(retag) - 1] == examples[len(retag) - 1]
print(f"Multisig responses matched Rust v0.0.7: 1024 digest sets, 60 signed case checks and {len(examples)} wire cases.")
