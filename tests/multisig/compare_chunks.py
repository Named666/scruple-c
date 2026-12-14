"""Exact animated QR frame interoperability with the Rust v0.0.7 assembler."""
from pathlib import Path
from random import Random
import subprocess
import sys
c, rust = (str(Path(arg).resolve()) for arg in sys.argv[1:])


def call(binary, *args, rows):
    data = b"\n".join(value.hex().encode() for value in rows) + b"\n"
    return subprocess.check_output([binary, *args], input=data, timeout=30)


bounded = [b"", b"hello", "🌐 café".encode(), b"x"*63, b"x"*64, b"x"*65,
           ("🌐"*32).encode(), (b"xslms1:v:abcdef012345" * 31),
           b"x"*131072, b"x"*131073]
for chunk in (0, 64, 360, 2953):
    assert call(c, "emit", str(chunk), rows=bounded) == call(rust, "emit", str(chunk), rows=bounded)


def emitted(payload, size):
    encoded = call(rust, "emit", str(size), rows=[payload]).splitlines()
    return [bytes.fromhex(line.decode()) for line in encoded]


dense = b"xslms1:v:" + bytes(range(34, 125)) * 29
a = emitted(dense, 64)
b = emitted(b"xslms1:r:" + b"b" * 509, 64)
rnd = Random(466)
out_of_order = a[:]
rnd.shuffle(out_of_order)
unicode_edge = "　".encode()
unrelated = b"xslms1:c:0fc1:1/2:header:colon"
inputs = [
    b"", b"xslms1:v:static", b"xslms1:c:zzzz:1/2:bad id", b"xslms1:c:ff00:0/2:bad seq",
    b"xslms1:c:ff00:2/1:bad seq", b"xslms1:c:ff00:1/2049:bad total",
    b"xslms1:c:ff00:1/2: ", b"xslms1:c:ff00:1/2:" + "雪".encode(),
    unrelated, b"xslms1:c:0fc1:+2/0002:bad transfer id",
]
inputs.extend([a[0], a[0], b[0], out_of_order[0], *out_of_order[1:]])
inputs.extend(a[:-1] + [a[-1] + b"wrong"] + a)
inputs.extend([unicode_edge + elem[:9].upper() + elem[9:] + unicode_edge for elem in b])
maximum = emitted(b"x" * 131072, 64)
assert len(maximum) == 2048
inputs.extend(maximum[::-1])
assert call(c, "feed", rows=inputs) == call(rust, "feed", rows=inputs)
print(f"Animated QR framing matched 40 Rust encode cases and {len(inputs)} assembly steps.")
