"""Cross-open native GUI and exact Rust release wallets; never read real wallets."""
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

gui = str(Path(sys.argv[1]).resolve())
rust = str(Path(sys.argv[2]).resolve())
env = dict(os.environ, SCRUPLE_PASSPHRASE="native-wallet-fixture-only")


def run(args, label, data=b""):
    result = subprocess.run(args, check=False, input=data, capture_output=True, env=env, timeout=90)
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

    recovered = str(Path(root) / "c-recovered.json")
    control = str(Path(root) / "rust-recovered.json")
    c_addr = run([gui, "recover", recovered], "native recovery")
    words = (b"abandon " * 23) + b"art\n"  # Published all-zero entropy fixture.
    run([rust, "wallet", "recover", "--wallet", control, "--gap-limit", "20"],
        "official Rust recovery", data=words)
    c_list = run([rust, "wallet", "list", "--wallet", recovered], "Rust opens native restored wallet")
    rust_list = run([rust, "wallet", "list", "--wallet", control], "Rust opens its restored wallet")
    assert c_list.splitlines()[1:] == rust_list.splitlines()[1:]
    assert c_addr in rust_list
    for path in (recovered, control):
        before = Path(path).read_bytes()
        assert not run([gui, "backup-zero", path], "encrypted mnemonic recovery")
        assert Path(path).read_bytes() == before
    # Disposable fixtures: old files without entropy, mismatched fields, and
    # an inaccessible mode must not reveal a phrase or mutate the wallet.
    synthetic = Path(root) / "synthetic.json"
    seed = "00" * 64
    for mode, payload, permissions in [
        ("missing", {"master_seed_hex": seed}, 0o600),
        ("missing", {"keys": []}, 0o600),
        ("invalid", {"master_seed_hex": seed, "mnemonic_entropy_hex": "00" * 32}, 0o600),
        ("invalid", {"mnemonic_entropy_hex": "00"}, 0o600),
        ("unsafe", {"master_seed_hex": seed}, 0o644),
    ]:
        raw = json.dumps(payload).encode()
        synthetic.write_bytes(raw)
        synthetic.chmod(permissions)
        assert not run([gui, f"backup-{mode}", str(synthetic)], f"backup {mode}")
        assert synthetic.read_bytes() == raw
print("Native wallet lifecycle and mnemonic backup matched official Rust wallet files.")
