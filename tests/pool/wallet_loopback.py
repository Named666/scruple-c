"""Compare chosen pool payout in C and pinned Rust WebSocket Hellos."""
import json
import os
import signal
import socket
import subprocess as sp
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from ws_loopback import recv_frame, send, upgrade


def hello(binary, env, flags):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(8)
        args = ["--pool", f"ws://127.0.0.1:{listener.getsockname()[1]}/ws", "--network", "devnet", *flags]
        with sp.Popen([*binary, *args], stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, env=env) as proc:
            try:
                conn, _ = listener.accept()
                with conn, conn.makefile("rb") as file:
                    conn.settimeout(4)
                    upgrade(conn, file)
                    op, body = recv_frame(file)
                    value = json.loads(body)
                    assert op == 1 and value["type"] == "hello"
                    welcome = dict(type="welcome", protocol="scruple-pool-v1", network="devnet",
                                   share_difficulty=1)
                    send(conn, 1, json.dumps(welcome).encode())
                    proc.send_signal(signal.SIGINT)
                    _, error = proc.communicate(timeout=8)
                    assert proc.returncode == 0, error
                    return value["address"]
            finally:
                if proc.poll() is None:
                    proc.kill()


def run(native, rust, root):
    env = dict(os.environ)
    env.pop("SCRUPLE_PASSPHRASE", None)
    locked = dict(env, SCRUPLE_PASSPHRASE="disposable-pool-payout-fixture")
    plain, encrypted = root / "plain.json", root / "encrypted.json"
    for file, context in ((plain, env), (encrypted, locked)):
        for _ in range(2):
            sp.run([rust, "wallet", "new", "--wallet", file], env=context, stdin=sp.DEVNULL,
                   capture_output=True, check=True, timeout=30)

    def compare(file, context):
        before = file.read_bytes()
        flags = ["--wallet", file]
        reference = hello([rust, "mine"], context, flags)
        actual = hello([native], context, flags)
        assert actual == reference and actual.startswith("dxsl1")
        assert file.read_bytes() == before
        return actual

    compare(encrypted, locked)
    original = compare(plain, env)
    doc = json.loads(plain.read_bytes())
    keys = doc["wallet"]["keys"]
    keys[0]["index"] = 1
    plain.write_text(json.dumps(doc))
    assert compare(plain, env) != original, "payout must skip the leading change key"
    keys[1]["index"] = 3
    plain.write_text(json.dumps(doc))
    assert compare(plain, env) == original, "all-change wallet must fall back to the first key"
    payout_override = "xsl1:" + "a5" * 32
    flags = ["--wallet", root / "nonexistent.json", "--address", payout_override]
    assert hello([native], env, flags) == hello([rust, "mine"], env, flags) == payout_override

    invalid_port = "ws://127.0.0.1:1/ws"  # Fail before any attempted pool connection.
    result = sp.run([native, "--network", "devnet", "--pool", invalid_port, "--wallet", encrypted],
                    env=dict(env, SCRUPLE_PASSPHRASE="incorrect"), capture_output=True, timeout=5)
    assert result.returncode == 1 and b"cannot decrypt wallet" in result.stderr
    assert b"connect failed" not in result.stderr
    result = sp.run([native, "--network", "devnet", "--pool", invalid_port,
                     "--wallet", root / "nonexistent.json"], env=env, capture_output=True, timeout=5)
    assert result.returncode == 1 and b"wallet does not exist" in result.stderr


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        run(*(Path(arg).resolve() for arg in sys.argv[1:]), Path(tmp))
    print("pool wallet: exact pinned-Rust Hello payout, encrypted wallet and change fallback")
