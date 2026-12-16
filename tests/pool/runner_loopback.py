"""Verify actual C-mined shares against the pinned Rust RandomX miner."""
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from ws_loopback import header, recv_frame, send, upgrade

BITS = {"devnet": 0x207FFFFF, "mainnet": 0x1E0FFFFF}
DIFF = 1
PAYOUT = "xsl1:" + "11" * 32
SEED = b"\x5a" * 32
RANGES = [(75, 82), (300, 304), (700, 705)]


def expected(oracle, network):
    lines = "\n".join(f"w {BITS[network]:08x} {DIFF} {first} {last} 3" for first, last in RANGES) + "\n"
    out = subprocess.check_output([oracle], input=lines, text=True, timeout=30)
    result = []
    for line, (first, last) in zip(out.splitlines(), RANGES, strict=True):
        count, *hits = line.split()
        assert int(count) == last - first + 1 and len(hits) == int(count), line
        result.append({int(n): digest for n, digest, _ in (hit.split(":") for hit in hits)})
    return result


def msg(ws, item):
    send(ws, 1, json.dumps(item, ensure_ascii=False).encode())


def job(network, first, last, clean):
    raw = struct.pack("<B32s32sQIQ", 1, b"\x11" * 32, b"\x22" * 32,
                      1796256000, BITS[network], 77)
    return dict(type="job", job_id="reused-\u0394", height=10, header_hex=raw.hex(),
                seed_hash=SEED.hex(), share_difficulty=DIFF,
                nonce_start=first, nonce_end=last, clean_jobs=clean)


def read(file):
    op, body = recv_frame(file)
    assert op == 1
    return json.loads(body)


def start(ws, file):
    upgrade(ws, file)
    hello = read(file)
    assert hello["type"] == "hello" and hello["protocol"] == "scruple-pool-v1"
    assert hello["address"] == PAYOUT and hello["worker"] == "oracle-fixture"


def welcome(ws, net="devnet"):
    msg(ws, dict(type="welcome", protocol="scruple-pool-v1", network=net,
                 share_difficulty=DIFF))


def verify(ws, file, hits, req, reject_first=False):
    remaining = dict(hits)
    for k in range(len(hits)):
        value = read(file)
        while value["type"] == "ping":
            msg(ws, dict(type="pong", ts=value["ts"]))
            value = read(file)
        req += 1
        assert value["type"] == "submit" and value["req_id"] == req, value
        assert value["job_id"] == "reused-\u0394", value
        nonce = value["nonce"]
        assert nonce in remaining, ("stale, duplicate or out-of-range", value, remaining)
        assert value["hash_hex"] == remaining.pop(nonce), value
        accept = not (reject_first and k == 0)
        msg(ws, dict(type="share_ack", req_id=req, accepted=accept, pending_grains=23))
    assert not remaining
    return req


def framed(item):
    body = json.dumps(item, ensure_ascii=False).encode()
    return header(1, len(body)) + body


def command(binary, listener, network, mode="light"):
    return [binary, "--pool", f"ws://127.0.0.1:{listener.getsockname()[1]}/ws",
            "--network", network, "--to", PAYOUT, "--threads", "3", "--worker", "oracle-fixture", "--mode", mode]


def run(binary, hits, mode, network):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(10)
        with subprocess.Popen(command(binary, listener, network, mode), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=os.environ, bufsize=0) as proc:
            try:
                conn, _ = listener.accept()
                with conn, conn.makefile("rb") as file:
                    conn.settimeout(90 if mode == "full" else 10)
                    start(conn, file)
                    msg(conn, job(network, 0, 70, True))
                    welcome(conn, network)
                    msg(conn, job(network, *RANGES[0], True))
                    req = verify(conn, file, hits[0], 0, reject_first=True)
                    # Both jobs are delivered in one read burst; only the clean
                    # replacement is eligible, even though it reuses the ID.
                    conn.sendall(framed(job(network, 200, 299, False)) + framed(job(network, *RANGES[1], True)))
                    req = verify(conn, file, hits[1], req)
                    # A last job before CLOSE must not cross the reconnect.
                    conn.sendall(framed(job(network, 600, 699, True)) + b"\x88\x02\x03\xe8")
                conn, _ = listener.accept()
                with conn, conn.makefile("rb") as file:
                    conn.settimeout(10)
                    start(conn, file)
                    welcome(conn, network)
                    msg(conn, job(network, *RANGES[2], True))
                    req = verify(conn, file, hits[2], req)
                    assert req == sum(map(len, hits))
                    # Wait for the last accepted acknowledgement to be applied.
                    deadline = time.monotonic() + 5
                    while True:
                        remaining = deadline - time.monotonic()
                        assert remaining > 0 and select.select([proc.stderr], [], [], remaining)[0]
                        line = proc.stderr.readline()
                        assert line, "miner stopped before accounting was reported"
                        if f"accepted={req - 1} rejected=1".encode() in line:
                            break
                    proc.send_signal(signal.SIGTERM)
                    output, _ = proc.communicate(timeout=5)
                    assert proc.returncode == 0
                    stats = json.loads(output)
                    assert stats["total_hashes"] >= req and stats["accepted_shares"] == req - 1
                    assert stats["rejected_shares"] == 1
            finally:
                if proc.poll() is None:
                    proc.kill()


def wrong_network(binary, network):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        with subprocess.Popen(command(binary, listener, network), stderr=subprocess.PIPE) as proc:
            try:
                conn, _ = listener.accept()
                with conn, conn.makefile("rb") as file:
                    conn.settimeout(5)
                    start(conn, file)
                    welcome(conn, "testnet")
                    _, err = proc.communicate(timeout=5)
                    assert proc.returncode == 1 and b"incompatible Welcome" in err, err
            finally:
                if proc.poll() is None:
                    proc.kill()


if __name__ == "__main__":
    binary, oracle = (Path(arg).resolve() for arg in sys.argv[1:3])
    mode = sys.argv[3] if len(sys.argv) > 3 else "light"
    network = sys.argv[4] if len(sys.argv) > 4 else "devnet"
    assert mode in ("light", "full") and network in BITS and len(sys.argv) <= 5
    run(binary, expected(oracle, network), mode, network)
    wrong_network(binary, network)
    print(f"native pool miner ({network}, {mode}): Rust-exact RandomX shares, clean replacement, reconnect and shutdown")
