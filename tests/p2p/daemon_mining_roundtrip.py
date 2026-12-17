"""A native devnet daemon mines and pushes bodies without a Rust RPC backend."""
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile

from follow_roundtrip import following, wait_tip, wait_until
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wallet, wait_peer

PAYOUT = "42" * 32


def receive(stream):
    def exact(size):
        result = bytearray()
        while len(result) < size:
            chunk = stream.recv(size - len(result))
            assert chunk, "EOF on the original peer connection"
            result.extend(chunk)
        return bytes(result)

    magic, kind, size = struct.unpack("<4sBI", exact(9))
    assert magic == b"XSLD" and size <= 1000128
    return kind, exact(size)


def signed_worker_spend(rust, c_node, sync, root):
    data = root / "fees-rust"
    data.mkdir()
    owner_path, recipient_path = root / "owner.json", root / "recipient.json"
    owner, recipient = wallet(rust, owner_path), wallet(rust, recipient_path)
    db, log = root / "worker-fees.sqlite3", root / "worker-fees.log"
    with node(rust, data, p2p=True) as (port, cookie):
        def cli(*args):
            subprocess.run([rust, *args, "--network", "devnet", "--rpc", f"127.0.0.1:{port}",
                            "--data-dir", str(data)], capture_output=True, check=True, timeout=45)

        cli("mine", "--blocks", "3", "--to", owner)
        remote_peer = wait_peer(data)
        subprocess.run([sync, "devnet", str(db), "127.0.0.1", remote_peer],
                       capture_output=True, check=True, timeout=30)
        cli("send", "--wallet", str(owner_path), "--to", recipient, "--amount", "0.25",
            "--fee", "0.001", "--coin", "1:0:0")
        txid = rpc(port, cookie, "mempool")["txs"][0]["txid"]
        tx = rpc(port, cookie, "get_tx", txid=txid)
        raw = bytes.fromhex(tx["raw_hex"])
        with following(c_node, db, [remote_peer], log,
                       extra=("--mine-devnet", PAYOUT, "25")) as (_, listen):
            with socket.create_connection(("127.0.0.1", int(listen)), timeout=10) as publisher:
                kind, hello = receive(publisher)
                assert kind == 1
                publisher.sendall(struct.pack("<4sBI", b"XSLD", 1, 42) + hello[:40] + b"\0\0" +
                                  struct.pack("<4sBI", b"XSLD", 7, len(raw)) + raw)

                def confirmed():
                    # The recipient starts empty. Read the Rust active chain,
                    # then find the exact C-mined block that created its output.
                    outs = rpc(port, cookie, "utxos", addr_hashes=[recipient.split(":")[1]])
                    if not outs:
                        return None
                    return rpc(port, cookie, "get_block", height=outs[0]["outpoint"]["height"],
                               verbose=True)

                block = wait_until(confirmed, 35)
                assert [item["txid"] for item in block["txs"][1:]] == [txid]
                assert block["txs"][0]["outputs"][0]["amount"] == 100100000
                assert f"Mined devnet block {block['height']} {block['hash']}." in log.read_text()
    print("Native daemon included the signed P2P spend; Rust confirmed the exact block and fee.")


def main(rust, c_node, sync=None, mining_opts=(), continuous=False):
    with tempfile.TemporaryDirectory(prefix="xsl-daemon-mining-") as tmp:
        root = Path(tmp)
        db, log, rust_data = (root / f for f in ("chain.sqlite3", "c.log", "rust"))
        rust_data.mkdir()

        for network, count in (("mainnet", "1"), ("testnet", "1"), ("devnet", "0"),
                               ("devnet", "101"), ("devnet", "-1")):
            refused = subprocess.run(
                [c_node, network, str(db), "127.0.0.1", "0", "--mine-devnet", PAYOUT, count],
                capture_output=True, timeout=5)
            assert refused.returncode == 2 and not db.exists(), refused

        for mode_args in (("--mining-threads", "0", "--mine-devnet", PAYOUT, "1"),
                          ("--mining-threads", "65", "--mine-devnet", PAYOUT, "1"),
                          ("--mining-threads", "2", "--mining-threads", "2", "--mine-devnet", PAYOUT, "1"),
                          ("--mining-full-memory",)):
            result = subprocess.run([c_node, "node", "--network", "devnet", "--data-dir", str(db),
                                     "--p2p", "127.0.0.1:0", "--rpc", "127.0.0.1:0", *mode_args],
                                    capture_output=True, timeout=5)
            assert result.returncode == 2 and not db.exists(), result
        limit = "continuous" if continuous else "2"
        with following(c_node, db, [], log, extra=("--mine-devnet", PAYOUT, limit, *mining_opts),
                       named=bool(mining_opts) or continuous) as (proc, port):
            assert not disk_utxos(db) and "Mined devnet" not in log.read_text()
            # A handshaken witness forces deterministic observation of live
            # announcements even if Rust connects after the first block.
            with socket.create_connection(("127.0.0.1", int(port)), timeout=120 if "--mining-full-memory" in mining_opts else 20) as witness:
                kind, genesis = receive(witness)
                assert kind == 1 and int.from_bytes(genesis[:8], "little") == 0
                assert not disk_utxos(db)
                witness.sendall(struct.pack("<4sBI", b"XSLD", 1, 42) + genesis[:40] + b"\0\0")
                with node(rust, rust_data, p2p=True, peer=f"127.0.0.1:{port}") as (r_port, cookie):
                    def mined():
                        found = re.findall(r"Mined devnet block (\d+) ([a-f0-9]{64})\.", log.read_text())
                        count = 3 if continuous else 2
                        return found[:count] if len(found) >= count else None

                    block_ids = wait_until(mined, 120 if "--mining-full-memory" in mining_opts else 30)
                    if mining_opts:
                        threads = mining_opts[mining_opts.index("--mining-threads") + 1]
                        mode = "full-memory" if "--mining-full-memory" in mining_opts else "light"
                        assert f"Standalone miner: {threads} RandomX worker(s), {mode} mode." in log.read_text()
                    if continuous:
                        assert "Standalone miner: continuous mode" in log.read_text()
                    assert [int(h) for h, _ in block_ids] == list(range(1, len(block_ids) + 1))
                    wait_until(lambda: rpc(r_port, cookie, "info")["height"] >= len(block_ids))
                    blocks = [rpc(r_port, cookie, "get_block", height=int(h), verbose=True)
                              for h, _ in block_ids]
                    assert [block["hash"] for block in blocks] == [block_id for _, block_id in block_ids]
                    observed = []
                    while len(observed) < len(blocks):
                        kind, body = receive(witness)
                        if kind == 5:
                            observed.append(body.hex())
                    assert observed == [block["raw_hex"] for block in blocks]
                    if continuous:
                        proc.terminate()
                        assert proc.wait(timeout=8) == 0
                        # A fast miner may already be ahead when stopped.
                        # No spends exist, so original-height UTXOs compare directly.
                        height = len(blocks)
                        native = {coin for coin in disk_utxos(db) if coin[0] <= height}
                        reference = {coin for coin in rust_utxo_set(r_port, cookie, blocks) if coin[0] <= height}
                        assert native == reference and len(native) == height
                    else:
                        wait_tip(db, blocks[-1])
                        assert disk_utxos(db) == rust_utxo_set(r_port, cookie, blocks)
                        assert rpc(r_port, cookie, "info")["height"] == len(blocks)
                        assert proc.poll() is None
            if not continuous:
                proc.terminate()
                assert proc.wait(timeout=8) == 0
        with following(c_node, db, [], root / "reopen.log"):
            if continuous:
                assert {coin for coin in disk_utxos(db) if coin[0] <= len(blocks)} == native
            else:
                wait_tip(db, blocks[-1])
                assert disk_utxos(db)
        if sync:
            signed_worker_spend(rust, c_node, sync, root)
        print(f"Daemon devnet mining: Rust and C adopted the same {len(blocks)} blocks and UTXO set; live relay verified.")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust")
    parser.add_argument("node")
    parser.add_argument("sync", nargs="?")
    parser.add_argument("--workers", type=int)
    parser.add_argument("--full-memory", action="store_true")
    parser.add_argument("--continuous", action="store_true")
    args = parser.parse_args()
    if args.full_memory and not args.workers:
        parser.error("--full-memory requires --workers")
    paths = [str(Path(p).resolve(strict=True)) if p else None for p in (args.rust, args.node, args.sync)]
    opts = ("--mining-threads", str(args.workers)) if args.workers else ()
    if args.full_memory:
        opts += ("--mining-full-memory",)
    main(*paths, mining_opts=opts, continuous=args.continuous)
