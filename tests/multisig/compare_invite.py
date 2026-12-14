"""Compare the offline public QR invite codec to the exact Rust release."""
import base64
from pathlib import Path
import subprocess
import sys

c, rust = (str(Path(arg).resolve()) for arg in sys.argv[1:])


def run(binary, *args, data=None):
    return subprocess.check_output([binary, *args], input=data, timeout=25)


actual = run(c)
reference = run(rust)
assert actual == reference
lines = reference.splitlines()
assert len(lines) == 1001
valid = [line for line in lines if line != b"invalid"]
assert len(valid) > 30

inputs = []
for value in valid:
    inputs.extend((value, b"XSLMS1:I:" + value[9:], value + b"=",
                   b" " + value, value[:-1] + (b"A" if value[-1:] != b"A" else b"B")))
v1 = next(line for line in valid if base64.urlsafe_b64decode(line[9:] + b"===")[0] == 1)
v2 = next(line for line in valid if base64.urlsafe_b64decode(line[9:] + b"===")[0] == 2)
legacy = base64.urlsafe_b64decode(v1[9:] + b"===")[:-8]
pooled = base64.urlsafe_b64decode(v2[9:] + b"===")[:-8]
examples = [
    legacy[:3], legacy + b"\x00", bytes([3]) + legacy[1:], legacy[:1] + bytes([5]) + legacy[2:],
    legacy[:2] + bytes(8) + legacy[10:], legacy[:10] + bytes(1) + legacy[11:],
    legacy[:11] + bytes([16]) + legacy[12:], pooled[:-2] + bytes(2),
    pooled[:-2] + (20_001).to_bytes(2, "little"),
    bytes([2]) + legacy[1:] + bytes(4) + bytes([1, 0]),  # nonpreferred v2, normalized to v1
]
name_len = legacy[12]
body = legacy[:12] + bytes([2, 0xC0, 0xAF]) + legacy[13 + name_len:]  # overlong UTF-8
examples.append(body)
examples.append(legacy[:12] + bytes([1, 0x7F]) + legacy[13 + name_len:])
role = 13 + name_len
examples.append(legacy[:role] + bytes([4]) + legacy[role+1:])
tags = run(rust, "tag", data=b"\n".join(msg.hex().encode() for msg in examples) + b"\n").splitlines()
inputs.extend(tags)
inputs.extend((b"", b"xslms1:i:0", b"xslms1:ii:AAAA", b"xslms1:k:AAAA"))
encoded = b"\n".join(inputs) + b"\n"
assert run(c, "decode", data=encoded) == run(rust, "decode", data=encoded)
print(f"Public QR invites matched Rust v0.0.7: {len(lines)} encode and {len(inputs)} decode cases.")
