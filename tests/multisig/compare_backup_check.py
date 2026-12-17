"""Check actual Rust v0.0.7 backup values and independently validated curves."""
from pathlib import Path
import subprocess
import sys
import tempfile

c, oracle, rust = [str(Path(arg).resolve()) for arg in sys.argv[1:]]
with tempfile.TemporaryDirectory(prefix="scruple-vault-validation-") as root:
    keys = []
    for i in range(3):
        wallet = Path(root) / f"fixture-{i}.json"
        subprocess.run([rust, "wallet", "new", "--wallet", wallet], check=True,
                       capture_output=True, timeout=30)
        keys.append(subprocess.check_output(
            [rust, "wallet", "pubkey", "--wallet", wallet], text=True, timeout=30).strip())
expected = subprocess.check_output([oracle, *keys], text=True, timeout=30).split()
subprocess.run([c, *keys, *expected], check=True, timeout=20)
print("Public backup guard matched a Rust v0.0.7 rotating vault; checksum, network, cancellation and invalid reserve rejected.")
