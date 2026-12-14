"""Exercise the manual vault input with three disposable v0.0.7 public keys."""
from pathlib import Path
import subprocess
import sys
import tempfile


def test(c, rust):
    keys = []
    with tempfile.TemporaryDirectory(prefix="scruple-manual-pubkey-") as root:
        for i in range(3):
            wallet = Path(root) / f"fixture-{i}.json"
            # Never print or retain the fixture's private recovery words.
            subprocess.run([rust, "wallet", "new", "--wallet", wallet],
                           capture_output=True, check=True, timeout=30)
            keys.append(subprocess.check_output(
                [rust, "wallet", "pubkey", "--wallet", wallet], text=True, timeout=30).strip())

    args = [rust, "multisig", "address", "--network", "devnet", "--threshold", "2"]
    for key in keys:
        args += ["--pubkey", key]
    expected = subprocess.check_output(args, text=True, timeout=30).strip()

    def run(text):
        return subprocess.check_output([c, "2", "2"], input=text, text=True, timeout=10).strip()

    assert run("\u3000# comment\r\n  " + keys[2].upper() + "\u2009\n\n" +
               keys[0] + "\n" + keys[1] + "\r\n") == expected
    for text, code in [
        ("# comment\n", 2), ("f" * 166 + "\n" + "\n".join(keys), 6),
        (keys[0] + "\n" + keys[0], 5), (keys[0] + "\nxyz", 4),
        ("\n".join(keys * 6), 3), ("  " + keys[0] + "\0 " + keys[1], 1),
    ]:
        assert run(text) == f"invalid:{code}"
    print("Manual multisig derivation matched the Rust address with six rejection paths checked.")


if __name__ == "__main__":
    test(*(str(Path(arg).resolve()) for arg in sys.argv[1:]))
