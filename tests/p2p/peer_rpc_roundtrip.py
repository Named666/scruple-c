"""Compare live peer session RPC with an independent Rust devnet peer."""
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile

from announce_roundtrip import frame, peer_session, ping_pong
from follow_roundtrip import following, wait_until
from rpc_roundtrip import request, rpc_address
from sync_roundtrip import node, rpc, wait_peer


def main(rust, binary):
    with tempfile.TemporaryDirectory(prefix="xsl-peer-rpc-") as directory, socket.socket() as nonlistening:
        work = Path(directory)
        observer = work / "rust"
        observer.mkdir()
        db, log = work / "chain.sqlite3", work / "node.log"
        with node(rust, observer, p2p=True) as (rp, rt):
            rust_peer = wait_peer(observer)
            # Keep our advertised address stable across restarts while testing
            # persistent operator peers, independently of port-zero gossip.
            nonlistening.bind(("127.0.0.1", 0))
            own_advertised = f"127.0.0.1:{nonlistening.getsockname()[1]}"
            options = ("--rpc", "127.0.0.1:0", "--external-addr", own_advertised)
            with following(binary, db, [], log, options) as (_, peer_port):
                port, token = rpc_address(log), (work / ".cookie").read_text().strip()
                tip = rpc(port, token, "info")["tip_hash"]
                assert request("127.0.0.1", port, payload=b'{"method":"peers"}')[0] == 401

                def peers():
                    return rpc(port, token, "peers")

                def established():
                    rows = peers()
                    return rows if any(p["advertised_addr"] for p in rows) else None

                assert peers() == []

                def add_response(at, auth, **params):
                    body = json.dumps({"method": "add_peer", "params": params}).encode()
                    return request("127.0.0.1", at, token=auth, payload=body)[:2]

                endpoint = f"127.0.0.1:{rust_peer}"
                assert add_response(port, None, peer=endpoint)[0] == 401
                for malformed in ({}, {"peer": False, "address": endpoint}, {"peer": None},
                                  {"address": []}, {"peer": ""}, {"peer": "x" * 129}):
                    assert add_response(port, token, **malformed) == add_response(rp, rt, **malformed)
                own_error = {"ok": False, "error": "cannot connect to self"}
                assert add_response(port, token, peer=f"127.0.0.1:{peer_port}")[1] == own_error
                assert add_response(rp, rt, peer=endpoint)[1] == own_error
                mapped = f"[::ffff:127.0.0.1]:{peer_port}"
                assert "cannot connect to self" in add_response(port, token, peer=mapped)[1]["error"]
                assert "invalid peer address" in add_response(port, token, peer="http://localhost:80")[1]["error"]
                assert peers() == []
                assert rpc(port, token, "add_peer", address=f" \t{endpoint}  ") == {
                    "peer": endpoint, "added": True}
                alias = f"[::ffff:127.0.0.1]:{rust_peer}"
                assert rpc(port, token, "add_peer", peer=alias, address="invalid") == {
                    "peer": alias, "added": True}

                [outbound] = wait_until(established)
                assert outbound["direction"] == "outbound"
                assert outbound["addr"] == outbound["advertised_addr"] == f"127.0.0.1:{rust_peer}"
                [other] = wait_until(lambda: rpc(rp, rt, "peers"))
                assert other["direction"] == "inbound"
                assert outbound.keys() == other.keys()
                for key in ("id", "best_height", "misbehavior_score", "connected_secs", "last_seen_secs"):
                    assert type(outbound[key]) is int and outbound[key] >= 0
                assert outbound["rtt_ms"] is None or type(outbound["rtt_ms"]) is int

                with peer_session(peer_port) as (sender, wire):
                    observed = f"127.0.0.1:{sender.getsockname()[1]}"
                    rows = wait_until(lambda: peers() if len(peers()) == 2 else None)
                    assert [p["id"] for p in rows] == sorted(p["id"] for p in rows)
                    inbound = rows[1]
                    assert inbound["direction"] == "inbound" and inbound["addr"] == observed
                    assert inbound["advertised_addr"] is None and inbound["best_height"] == 0
                    advert = b"127.0.0.1:1"  # A privileged port is not accepted as gossip.
                    sender.sendall(frame(1, struct.pack("<Q32sH", 3, bytes.fromhex(tip), len(advert)) + advert))
                    ping_pong(sender, wire)
                    assert peers()[1]["best_height"] == 3
                    assert peers()[1]["addr"] == observed
                    assert peers()[1]["advertised_addr"] is None
                    sender.sendall(frame(1, struct.pack("<Q32sH", 99, bytes.fromhex(tip), 0)))
                    ping_pong(sender, wire)
                    assert peers()[1]["best_height"] == 3
                    entries = [b"127.0.0.1:1", b"localhost:12345"]
                    sender.sendall(frame(11, struct.pack("<H", len(entries)) + b"".join(
                        struct.pack("<H", len(entry)) + entry for entry in entries)))
                    ping_pong(sender, wire)
                    assert all(entry.decode() not in rpc(port, token, "info")["peers"]
                               for entry in entries)
                wait_until(lambda: len(peers()) == 1)

            # The operator did not specify any command-line peers on either startup.
            with following(binary, db, [], log, options):
                port, token = rpc_address(log), (work / ".cookie").read_text().strip()
                [restored] = wait_until(established)
                assert restored["direction"] == "outbound" and restored["addr"] == endpoint

                # Fill the remaining managed slots without starting additional nodes.
                with ExitStack() as sockets:
                    names = []
                    for _ in range(8):
                        listener = sockets.enter_context(socket.socket())
                        listener.bind(("127.0.0.1", 0))
                        listener.listen(1)
                        names.append(f"127.0.0.1:{listener.getsockname()[1]}")
                    for name in names[:-1]:
                        assert rpc(port, token, "add_peer", peer=name) == {"peer": name, "added": True}
                    assert add_response(port, token, peer=names[-1])[1] == {
                        "ok": False, "error": "outbound peer slot limit reached"}
                    assert rpc(port, token, "add_peer", peer=endpoint) == {"peer": endpoint, "added": True}


    print("Authenticated peers/add_peer: Rust schema, alias, self rejection, duplicate, slot cap, and restart passed.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: peer_rpc_roundtrip.py RUST_NODE C_NODE")
    main(*(str(Path(p).resolve(strict=True)) for p in sys.argv[1:]))
