"""Catalog of distinct fixture vaults using only official Rust public keys."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

c, oracle, rust, export_oracle = [str(Path(arg).resolve()) for arg in sys.argv[1:]]
with tempfile.TemporaryDirectory(prefix="scruple-vault-catalog-") as tmp:
    root = Path(tmp)
    rows = []
    for i in range(17):
        seed_fixture = root / f"cosigner-{i}.json"
        subprocess.run([rust, "wallet", "new", "--wallet", seed_fixture], check=True,
                       capture_output=True, timeout=30)
        key = subprocess.check_output([rust, "wallet", "pubkey", "--wallet", seed_fixture],
                                      text=True, timeout=30).strip()
        rows.append(json.loads(subprocess.check_output([oracle, key], timeout=15)))
    assert len(set(r["id"] for r in rows)) == 17
    addresses = [subprocess.check_output([oracle], input=json.dumps(rows[i]).encode(),
                                         timeout=15).decode().split()[1] for i in (0, 16)]
    path = root / "wallet.json"
    path.write_text(json.dumps({"keys": [], "multisig_vaults": rows}))
    path.chmod(0o600)
    before = path.read_bytes()
    info = path.stat()
    encoded = subprocess.check_output([c, path, *addresses], timeout=30)
    decoded = json.loads(encoded)
    expected = json.loads(subprocess.check_output([export_oracle, "2", "export"],
                          input=json.dumps(rows[-1]).encode(), timeout=30))
    assert decoded == expected
    readback = subprocess.check_output([export_oracle, "2"], input=encoded, timeout=30)
    assert readback.decode().split()[0] == addresses[1]
    print("Saved vault catalog and selected public export matched Rust, with unchanged wallet.")
    assert path.read_bytes() == before
    assert path.stat().st_ino == info.st_ino
