"""Slow differential test: use a real Rust peer across the 512-header wire limit."""
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

from follow_roundtrip import following, wait_until
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wait_peer, wallet


def main(rust, native, fixture):
    with tempfile.TemporaryDirectory(prefix="xsl-full-pages-") as temp:
        work = Path(temp)
        source = work / "rust"
        source.mkdir()
        subprocess.run([fixture, source], check=True, timeout=900)
        own = wallet(rust, work / "miner.json")
        db, log = work / "c.sqlite3", work / "c.log"
        with node(rust, source, p2p=True) as (rpc_port, cookie):
            peer_port = wait_peer(source)
            subprocess.run([rust, "mine", "--blocks", "1", "--to", own,
                            "--network", "devnet", "--rpc", f"127.0.0.1:{rpc_port}",
                            "--data-dir", str(source)], capture_output=True, check=True, timeout=90)
            blocks = [rpc(rpc_port, cookie, "get_block", height=h, verbose=True) for h in (1, 513)]
            with following(native, db, [peer_port], log):
                def caught_up():
                    with sqlite3.connect(db) as conn:
                        tip = conn.execute("SELECT hex(id) FROM active ORDER BY h DESC LIMIT 1").fetchone()
                    return tip == (blocks[-1]["hash"].upper(),)

                wait_until(caught_up, 180)
                peers = rpc(rpc_port, cookie, "peers")
                assert len(peers) == 1 and peers[0]["direction"] == "inbound"
                assert disk_utxos(db) == rust_utxo_set(rpc_port, cookie, blocks)
                assert "Registered 512 requested live headers." in log.read_text()
                assert "Registered 1 requested live headers." in log.read_text()
                assert log.read_text().count(" connected.") == 1
                print(f"C matched Rust at height 513 on one C-initiated socket: {blocks[-1]['hash']}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: python3 tests/p2p/full_header_pages.py RUST_NODE C_NODE RUST_PAGE_FIXTURE")
    main(*[str(Path(path).resolve(strict=True)) for path in sys.argv[1:]])
