"""Local database faults must fail startup without publication or repair."""
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile

from named_node_roundtrip import launched
from sync_roundtrip import rpc


def height(n):
    return n.to_bytes(8, "big")


def flags(path):
    return ("--network", "devnet", "--data-dir", str(path), "--no-dns-seeds",
            "--no-listen", "--rpc", "127.0.0.1:0")


def snapshot(db):
    with sqlite3.connect(db) as con:
        return (con.execute("SELECT h,id,header,length(body) FROM active ORDER BY h").fetchall(),
                con.execute("SELECT * FROM prune_state").fetchall(),
                con.execute("SELECT count(*) FROM utxo").fetchone())


def main(node, store_probe):
    with tempfile.TemporaryDirectory(prefix="xsl-retained-startup-") as tmp:
        root = Path(tmp)
        healthy = root / "healthy"
        healthy.mkdir()
        database = healthy / "chain.sqlite3"
        subprocess.run([store_probe, database, "devnet", "retained-chain"], check=True, timeout=10,
                       capture_output=True)
        # Expected tombstones below the prune floor do not block node startup.
        log = root / "healthy.log"
        with launched(node, flags(healthy), log) as port:
            token = (healthy / ".cookie").read_text().strip()
            assert rpc(port, token, "info")["height"] == 4

        rewind = root / "rewound"
        rewind.mkdir()
        subprocess.run([store_probe, rewind / database.name, "devnet", "retention"], check=True,
                       timeout=10, capture_output=True)
        (rewind / ".cookie").unlink(missing_ok=True)
        with launched(node, flags(rewind), root / "rewound.log") as port:
            token = (rewind / ".cookie").read_text().strip()
            assert rpc(port, token, "info")["height"] == 2

        def rejected(label, sql, args):
            folder = root / label
            folder.mkdir()
            clone = folder / database.name
            shutil.copyfile(database, clone)
            with sqlite3.connect(clone) as con:
                assert con.execute(sql, args).rowcount == 1
            before = snapshot(clone)
            run = subprocess.run([node, "node", *flags(folder)], capture_output=True, timeout=8)
            assert run.returncode == 1 and b"Retained active chain is incomplete" in run.stderr, run
            assert not (folder / ".cookie").exists()
            assert snapshot(clone) == before

        rejected("missing-retained-body", "UPDATE active SET body=x'' WHERE h=?", (height(3),))
        rejected("missing-retained-height", "DELETE FROM active WHERE h=?", (height(3),))
        rejected("floor-past-tip", "UPDATE prune_state SET below=? WHERE id=0", (height(6),))
        rejected("unexplained-tombstone", "UPDATE prune_state SET below=? WHERE id=0", (height(0),))
        rejected("missing-pruned-header", "DELETE FROM active WHERE h=?", (height(1),))
        rejected("wrong-header-id", "UPDATE active SET id=zeroblob(32) WHERE h=?", (height(1),))
        rejected("wrong-accumulated-work",
                 "UPDATE active SET header=CAST(substr(header,1,85)||zeroblob(32) AS BLOB) WHERE h=?",
                 (height(1),))
        # The trusted storage fixture also has one legitimate detached
        # height-3 header. It cannot replace the active parent of height 4.
        rejected("detached-parent",
                 "UPDATE active SET (id,header,body)=(SELECT id,header,body FROM side WHERE h=?) WHERE h=?",
                 (height(3), height(3)))
    print("C node starts on a valid pruned chain and rejects inconsistent active state")


if __name__ == "__main__":
    main(*(str(Path(p).resolve(strict=True)) for p in sys.argv[1:]))
