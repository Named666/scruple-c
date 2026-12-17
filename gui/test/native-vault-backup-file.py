"""Exercise the Linux native read worker with disposable reference fixtures."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

c, oracle, rust, *gtk = [str(Path(arg).resolve()) for arg in sys.argv[1:]]
with tempfile.TemporaryDirectory(prefix="xsl-vault-file-test-") as d:
    root = Path(d)
    keys = []
    for i in range(3):
        wallet = root / f"fixture-{i}.json"
        subprocess.run([rust, "wallet", "new", "--wallet", wallet], capture_output=True,
                       check=True, timeout=30)
        keys.append(subprocess.check_output(
            [rust, "wallet", "pubkey", "--wallet", wallet], text=True, timeout=30).strip())
    backup = subprocess.check_output([oracle, "rotating", *keys], timeout=20)
    address = subprocess.check_output([oracle, "2"], input=backup, timeout=20).decode().split()[0]
    normal, symlink, fifo, large, empty, changed = (
        root / name for name in ("backup.json", "link", "fifo", "large", "empty", "changed"))
    normal.write_bytes(backup)
    symlink.symlink_to(normal)
    os.mkfifo(fifo)
    with large.open("wb") as out:
        out.truncate(40 * 1024 * 1024 + 1)
    empty.touch()
    changed.write_bytes(backup)
    subprocess.run([c, normal, address, symlink, fifo, root, large, empty, changed], check=True, timeout=15)
    if gtk:
        subprocess.run([gtk[0], normal, address], check=True, timeout=25)
    assert normal.read_bytes() == backup and changed.read_bytes() == backup[:8]
