"""Exercise the optional C transport against an isolated scripted pool."""
import base64
import hashlib
import json
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from threading import Thread

LIMIT = 256 * 1024


def recv_frame(f):
    head = f.read(2)
    assert len(head) == 2 and head[0] & 128 and head[1] & 128, head
    size = head[1] & 127
    if size == 126:
        size = int.from_bytes(f.read(2), "big")
    elif size == 127:
        size = int.from_bytes(f.read(8), "big")
    assert size <= LIMIT
    key = f.read(4)
    data = f.read(size)
    assert len(data) == size
    return head[0] & 15, bytes(value ^ key[i % 4] for i, value in enumerate(data))


def header(op, n, fin=True):
    flags = op | (128 if fin else 0)
    if n < 126:
        return bytes((flags, n))
    if n <= 65535:
        return bytes((flags, 126)) + struct.pack(">H", n)
    return bytes((flags, 127)) + struct.pack(">Q", n)


def send(ws, opcode, data, fin=True):
    ws.sendall(header(opcode, len(data), fin) + data)


def upgrade(ws, file):
    assert file.readline().startswith(b"GET /ws HTTP/1.1")
    request = {}
    while (line := file.readline()) != b"\r\n":
        k, v = line.split(b":", 1)
        request[k.lower()] = v.strip()
    assert request[b"upgrade"].lower() == b"websocket"
    accept = base64.b64encode(hashlib.sha1(
        request[b"sec-websocket-key"] + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    ).digest())
    ws.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
               b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")


def serve(ws, limit):
    with ws.makefile("rb") as file:
        upgrade(ws, file)
        op, msg = recv_frame(file)
        hello = json.loads(msg)
        assert op == 1 and hello["type"] == "hello" and hello["worker"] == "c-fixture", hello

        if limit:
            send(ws, 1, b" " * 256, False)
            # Send only the size header and a byte; no oversized allocation is necessary.
            ws.sendall(header(0, LIMIT) + b" ")
            return
        # Split a frame across TCP reads, then insert a websocket ping
        # between text fragments. The discarded binary message is separate.
        welcome = json.dumps(dict(type="welcome", protocol="scruple-pool-v1",
                                  network="devnet", share_difficulty=1)).encode()
        ws.sendall(header(1, 31, False) + welcome[:13])
        time.sleep(.02)
        ws.sendall(welcome[13:31])
        ws.sendall(header(9, 5) + b"al")
        time.sleep(.02)
        ws.sendall(b"ive")
        assert recv_frame(file) == (10, b"alive")
        send(ws, 9, b"")
        assert recv_frame(file) == (10, b"")
        send(ws, 0, welcome[31:])
        send(ws, 2, b"discard me")
        raw_header = struct.pack("<B32s32sQIQ", 1, bytes(32), bytes(32), 42, 0x01010000, 0)
        job = dict(type="job", job_id="fixture\u0394", height=10, header_hex=raw_header.hex(),
                   seed_hash="01" + "00" * 31, share_difficulty=1,
                   nonce_start=1, nonce_end=1000, clean_jobs=True)
        send(ws, 1, json.dumps(job).encode())
        op, msg = recv_frame(file)
        share = json.loads(msg)
        assert op == 1 and share["type"] == "submit" and share["job_id"] == job["job_id"]
        assert share["nonce"] == 5
        ack = dict(type="share_ack", req_id=share["req_id"], accepted=True, pending_grains=23)
        send(ws, 1, json.dumps(ack).encode())
        send(ws, 8, b"\x03\xe8")


def run(probe, mode, context=None, cafile="-", host="127.0.0.1"):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(4)
        errors = []

        def worker():
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(4)
                    if context is None:
                        serve(conn, mode == "limit")
                    else:
                        try:
                            with context.wrap_socket(conn, server_side=True) as ws:
                                if mode == "reject":
                                    assert not ws.recv(1), "HTTP request sent to untrusted TLS peer"
                                else:
                                    serve(ws, False)
                        except (ssl.SSLError, BrokenPipeError, ConnectionResetError):
                            if mode != "reject":
                                raise
            except Exception as exc:
                errors.append(exc)

        thread = Thread(target=worker, daemon=True)
        thread.start()
        scheme = "wss" if context else "ws"
        result = subprocess.run([probe, mode, f"{scheme}://{host}:{listener.getsockname()[1]}/ws",
                                 cafile], capture_output=True, timeout=6)
        thread.join(5)
        assert not thread.is_alive()
        assert not errors, errors
        assert result.returncode == 0, result.stderr.decode()
        if mode == "reject":
            assert b"SSL" in result.stderr or b"certificate" in result.stderr, result.stderr


if __name__ == "__main__":
    probe = Path(sys.argv[1] if len(sys.argv) > 1 else "build/pool-ws-probe").resolve()
    pool_miner = probe.with_name("scruple-c-pool-mine")
    if pool_miner.is_file():
        rejected = subprocess.run([str(pool_miner), "--pool", "wss://pool.invalid/ws",
                                   "--network", "mainnet", "--to", "xsl1:" + "00" * 32],
                                  capture_output=True, timeout=5)
        assert rejected.returncode == 2 and b"network devnet|testnet" in rejected.stderr, rejected.stderr
    run(probe, "good")
    run(probe, "limit")
    with tempfile.TemporaryDirectory() as tmp:
        key, cert = str(Path(tmp) / "key.pem"), str(Path(tmp) / "cert.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        run(probe, "good", tls, cert, "localhost")
        run(probe, "reject", tls, "-", "localhost")
        run(probe, "reject", tls, cert, "127.0.0.1")
    print("pool WS/WSS loopback: transcript, split frames, ping, bounds and TLS identity passed")
