"""Compare canonical base64url and rejection behavior against the actual Rust crate."""
import base64
import itertools
from random import Random
import subprocess
import sys

alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
cases = ["", "a", "ab=", "+/", "A A", "ABC\t", "AAé"]
cases.extend("".join(pair) for pair in itertools.product(alphabet, repeat=2))
cases.extend("".join(triple) for triple in itertools.product(alphabet, repeat=3))
rng = Random(70)
cases.extend(base64.urlsafe_b64encode(rng.randbytes(n)).decode().rstrip("=")
             for n in range(1025))
payload = "\n".join(cases).encode() + b"\n"
c, rust = [subprocess.check_output([binary], input=payload, timeout=30) for binary in sys.argv[1:]]
assert c == rust
print(f"Strict base64url matched Rust v0.0.7 across {len(cases):,} cases.")
