"""Compare peer score, ban threshold and ban_list with pinned Rust."""
from pathlib import Path
import socket
import sys
import tempfile

from announce_roundtrip import frame, receive
from follow_roundtrip import following, wait_until
from rpc_roundtrip import request, rpc_address
from sync_roundtrip import node, rpc, wait_peer


def check_scores(rpc_port, token, p2p_port):
    stream = socket.create_connection(("127.0.0.1", p2p_port), timeout=5)
    stream.settimeout(5)
    try:
        assert request("127.0.0.1", rpc_port, payload=b'{"method":"ban_list"}')[0] == 401
        with stream.makefile("rb") as wire:
            assert receive(wire)[0] == 1
            stream.sendall(frame(8, b"12345678"))
            assert receive(wire) == (9, b"12345678")
        def send_prehello(count):
            for _ in range(count):
                stream.sendall(frame(10, b""))  # GET_PEERS before HELLO: +25 in Rust.

        send_prehello(3)
        peers = wait_until(lambda: next((rows for rows in [rpc(rpc_port, token, "peers")]
                                         if any(row["misbehavior_score"] == 75 for row in rows)), None))
        assert any(row["misbehavior_score"] == 75 for row in peers)

        send_prehello(1)
        bans = wait_until(lambda: rpc(rpc_port, token, "ban_list"))
        assert len(bans) == 1
        ban = bans[0]
        assert ban["ip"] == "127.0.0.1"
        assert ban["score"] == 100
        assert ban["reason"] == "P2P message kind 10 received before HELLO"
        assert ban["expires_at"] - ban["banned_at"] == 3600
        assert 0 <= ban["remaining_secs"] <= 3600
        assert rpc(rpc_port, token, "info")["ban_count"] == 1
        status, result, _ = request("127.0.0.1", rpc_port, token=token,
                                    payload=b'{"method":"add_peer","params":{"peer":"127.0.0.1:23456"}}')
        assert status == 200 and result == {"ok": False, "error": "peer IP 127.0.0.1 is currently banned"}
        with socket.create_connection(("127.0.0.1", p2p_port), timeout=5) as incoming:
            assert incoming.recv(1) == b""
    finally:
        stream.close()


def main(rust, binary):
    with tempfile.TemporaryDirectory(prefix="xsl-peer-policy-") as directory:
        root = Path(directory)
        rust_dir = root / "rust"
        rust_dir.mkdir()
        db, log = root / "chain.sqlite3", root / "node.log"
        with node(rust, rust_dir, p2p=True) as (rust_rpc, rust_token):
            rust_p2p = wait_peer(rust_dir)
            check_scores(rust_rpc, rust_token, rust_p2p)
            with following(binary, db, [], log, extra=("--rpc", "127.0.0.1:0")) as (_, c_p2p):
                c_rpc = rpc_address(log)
                c_token = (root / ".cookie").read_text().strip()
                check_scores(c_rpc, c_token, c_p2p)
    print("Peer score threshold, one-hour ban and ban_list match pinned Rust.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: peer_policy_roundtrip.py RUST_NODE C_NODE")
    main(*(str(Path(p).resolve(strict=True)) for p in sys.argv[1:]))
