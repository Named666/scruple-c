"""Drive rendered GTK with exact public fixtures from the Rust v0.0.7 oracle."""
import subprocess
import sys


def run(*args, data=None):
    return subprocess.run(args, text=True, input=data, capture_output=True,
                          check=True, timeout=30).stdout.splitlines()


binary, final_oracle, frame_oracle = sys.argv[1:]
# Fourth devnet fixture: rotating 2-of-4 with reserve keys.
vault = run(final_oracle)[11]
address, code, _ = run(final_oracle, "inspect", data=vault + "\n")[0].split()
frames = [bytes.fromhex(frame).decode("ascii") for frame in
          run(frame_oracle, "emit", "360", data=vault.encode().hex() + "\n")]
assert len(frames) > 2
bad = vault[:-4] + ("A" if vault[-4] != "A" else "B") + vault[-3:]
subprocess.run([binary, vault, address, code, bad, *frames], check=True, timeout=35)
