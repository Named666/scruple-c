"""Cross-open native GUI and exact Rust release wallets; never read real wallets."""
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

gui = str(Path(sys.argv[1]).resolve())
rust = str(Path(sys.argv[2]).resolve())
env = dict(os.environ, SCRUPLE_PASSPHRASE="native-wallet-fixture-only")


def run(args, label):
    result = subprocess.run(args, check=False, input=b"", capture_output=True, env=env, timeout=90)
    assert result.returncode == 0, label  # Never print captured mnemonic or wallet data.
    return result.stdout.strip()


with TemporaryDirectory(prefix="scruple-native-wallet-test-") as root:
    c_wallet, rust_wallet = (str(Path(root) / f"{name}.json") for name in ("c", "rust"))
    c_addr = run([gui, "create", c_wallet], "native create, reopen and append")
    found = run([rust, "wallet", "list", "--wallet", c_wallet], "Rust opens C encrypted wallet")
    assert c_addr in found and c_addr
    args = [rust, "wallet", "new", "--wallet", rust_wallet]
    run(args + ["--entropy-hex", "ae" * 32, "--no-mix-os-rng"], "Rust creates encrypted wallet")
    run(args, "Rust generates second address")
    os.chmod(rust_wallet, 0o600)
    rust_addr = run([gui, "open", rust_wallet], "C opens Rust encrypted wallet")
    found = run([rust, "wallet", "list", "--wallet", rust_wallet], "Rust lists its addresses")
    assert rust_addr in found and rust_addr
print("Native wallet create/open/receive matched official Rust wallet files.")
