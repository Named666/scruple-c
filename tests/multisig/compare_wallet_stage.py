"""Compare in-memory vault upsert with Rust and prove unrelated fields survive."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

c, oracle, backup_oracle, rust = [str(Path(arg).resolve()) for arg in sys.argv[1:]]
with tempfile.TemporaryDirectory(prefix="scruple-vault-stage-") as root:
    keys = []
    for i in range(3):
        wallet = Path(root) / f"fixture-{i}.json"
        subprocess.run([rust, "wallet", "new", "--wallet", wallet], check=True, capture_output=True, timeout=30)
        keys.append(subprocess.check_output(
            [rust, "wallet", "pubkey", "--wallet", wallet], text=True, timeout=30).strip())
cfg = json.loads(subprocess.check_output([backup_oracle, "rotating", *keys], timeout=30))
other = json.loads(subprocess.check_output([backup_oracle, "legacy", *keys[::-1]], timeout=30))
modified = deepcopy(cfg)
modified["vault"]["name"] = "New vault ☃"
modified["vault"]["cosigners"][0]["label"] = "Offline"
modified["vault"]["unrecognized_note"] = "Not copied"
modified["vault"]["cosigners"][0]["unrecognized_note"] = "Not copied"


def run(wallet, backup, flag):
    request = json.dumps({"wallet": wallet, "backup": backup}).encode()
    response = subprocess.check_output([c], input=request, timeout=30).split(b"\n", 1)
    assert response[0].decode() == flag, response[0]
    if flag in ("unchanged", "invalid"):
        assert not response[1]
        return {}
    result = json.loads(response[1])
    rust_vaults = json.loads(subprocess.check_output([oracle], input=request, timeout=30))
    assert result["multisig_vaults"] == rust_vaults
    assert {k: v for k, v in result.items() if k != "multisig_vaults"} == {
        k: v for k, v in wallet.items() if k != "multisig_vaults"}
    return result


wallet = {"keys": [], "labels": {"synthetic": "Keep"}, "unrecognized_local_field": {"keep": True}}
one = run(wallet, cfg, "added")
two = run(one, other, "added")
replaced = run(two, modified, "replaced")
assert replaced["multisig_vaults"][1] == two["multisig_vaults"][1]
# Keep the original C-canonical bytes to test the exact-output no-op path.
raw = subprocess.check_output([c], input=json.dumps({"wallet": two, "backup": modified}).encode(), timeout=30)
raw_payload = raw.split(b"\n", 1)[1]
request = b'{"wallet":' + raw_payload + b',"backup":' + json.dumps(modified).encode() + b'}'
assert subprocess.check_output([c], input=request, timeout=30) == b"unchanged\n"
run({"keys": [], "multisig_vaults": None}, cfg, "invalid")
run({"keys": [], "multisig_vaults": [{"id": "not canonical"}]}, cfg, "invalid")
run(wallet, {"format": "unsupported"}, "invalid")
print("In-memory vault upsert matched Rust; unrelated fields preserved, unknown backup fields dropped, exact repeat unchanged.")
