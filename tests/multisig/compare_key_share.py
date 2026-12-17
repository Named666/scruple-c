"""Exact v0.0.7 public key-share framing and proof comparison."""
import base64
import subprocess
import sys


def run(program, *args, data=None):
    return subprocess.run([program, *args], input=data, text=True, check=True,
                          capture_output=True, timeout=90).stdout.splitlines()


probe, oracle = sys.argv[1:]
signed = run(oracle)
codes = [line.split()[-1] for line in signed]
assert len(signed) == 60
assert run(probe, data="\n".join(signed) + "\n") == codes
sample = codes[0].split(":")[-1]
raw = base64.urlsafe_b64decode(sample + "=" * (-len(sample) % 4))[:-8]
mutations = [bytes([2]) + raw[1:], raw[:1] + bytes([3]) + raw[2:],
             raw[:2] + bytes([4]) + raw[3:], raw[:-1], raw + b"x",
             raw[:3] + bytes([33]) + b"a" * 33 + raw[4 + raw[3]:],
             raw[:3] + bytes([1, 255]) + raw[4 + raw[3]:],
             raw[:3] + bytes([1, 0]) + raw[4 + raw[3]:]]
tagged = run(oracle, "tag", data="\n".join(case.hex() for case in mutations) + "\n")
cases = codes + tagged + ["XSLMS1:K:" + sample, "xslms1:k:" + sample + "=",
                          "xslms1:r:" + sample, "xslms1:k:" + sample[:-5] + "AAAAA"]
data = "\n".join(cases) + "\n"
assert run(probe, "parse", data=data) == run(oracle, "parse", data=data)
print(f"Rust v0.0.7 key share: {len(signed)} verified or rejected proofs, {len(cases)} wire cases.")
