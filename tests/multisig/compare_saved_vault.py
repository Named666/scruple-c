"""Compare a saved vault's initial displayed address and default cursors."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

c, oracle, rust = [str(Path(arg).resolve()) for arg in sys.argv[1:]]
with tempfile.TemporaryDirectory(prefix="scruple-saved-vault-") as tmp:
    keys = []
    for i in range(3):
        wallet = Path(tmp) / f"fixture-{i}.json"
        subprocess.run([rust, "wallet", "new", "--wallet", wallet], check=True,
                       capture_output=True, timeout=30)
        keys.append(subprocess.check_output([rust, "wallet", "pubkey", "--wallet", wallet],
                                           text=True, timeout=30).strip())
legacy = json.loads(subprocess.check_output([oracle, *keys[:1]], timeout=20))
rotating = json.loads(subprocess.check_output([oracle, *keys], timeout=20))
cases = 0
for fixture in (legacy, rotating):
    for cursor in (None, 0, 1, 2, 3, 4, 2**32-1):
        obj = deepcopy(fixture)
        if cursor is None:
            obj.pop("next_receive_index", None)
            obj.pop("next_change_index", None)
        else:
            obj["next_receive_index"] = obj["next_change_index"] = cursor
        raw = json.dumps(obj).encode()
        expect = subprocess.check_output([oracle], input=raw, timeout=15)
        assert subprocess.check_output([c], input=raw, timeout=15) == expect
        cases += 1
rotating["id"] = "00" * 32
assert subprocess.check_output([c], input=json.dumps(rotating).encode(), timeout=15) == b"invalid\n"
print(f"Matched Rust saved-vault selection in {cases} cases; wrong vault ID rejected.")
