"""Test the native read-only client against local C and pinned Rust RPC."""
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from threading import Thread

from follow_roundtrip import following
from rpc_roundtrip import rpc_address
from sync_roundtrip import node


def main(rust, daemon, client):
    with tempfile.TemporaryDirectory(prefix="xsl-rpc-client-") as directory, ExitStack() as stack:
        root = Path(directory)
        rustdir, cdir = root / "rust", root / "c"
        rustdir.mkdir()
        cdir.mkdir()
        rp, _ = stack.enter_context(node(rust, rustdir))
        log = root / "native.log"
        stack.enter_context(following(daemon, cdir / "chain.sqlite3", [], log,
                                      ("--no-dns-seeds",), named=True))
        cp = rpc_address(log)
        reference, native = rustdir / ".cookie", cdir / ".cookie"

        def call(address, cookie, *args, timeout=3000):
            return subprocess.run([client, "--rpc", address, "--cookie-file", str(cookie),
                                   "--timeout-ms", str(timeout), *args], capture_output=True,
                                  timeout=8)

        def cli(port, cookie, *args):
            r = call(f"127.0.0.1:{port}", cookie, *args)
            assert r.returncode == 0, (args, r.stderr.decode())
            return json.loads(r.stdout)

        def reject(r, message=None):
            assert r.returncode != 0 and not r.stdout
            if message:
                assert message in r.stderr, r.stderr

        nodes = [(cp, native), (rp, reference)]
        info = [cli(port, key, "info") for port, key in nodes]
        assert all(x["network"] == "devnet" and x["height"] == 0 for x in info)
        assert info[0]["tip_hash"] == info[1]["tip_hash"]
        genesis = [cli(port, key, "get-block", "0") for port, key in nodes]
        assert all(x["height"] == 0 and x["hash"] == info[0]["tip_hash"] for x in genesis)
        assert genesis[0]["raw_hex"] == genesis[1]["raw_hex"]
        for port, key in nodes:
            assert cli(port, key, "seen-addresses", "14" * 32) == []
            assert cli(port, key, "utxos") == []
            reject(call(f"127.0.0.1:{port}", key, "verify-testnet-block", "1", "42" * 32),
                   b"not on testnet")
            reject(call(f"127.0.0.1:{port}", key, "get-block", "1"))

        wrong = root / "wrong.cookie"
        wrong.touch(0o600)
        wrong.write_text("z" * 40 + "\n")
        for port, _ in nodes:
            reject(call(f"127.0.0.1:{port}", wrong, "info"), b"authentication failed")
        wrong.chmod(0o644)
        reject(call(f"127.0.0.1:{cp}", wrong, "info"), b"unsafe RPC cookie")
        link = root / "symlink.cookie"
        link.symlink_to(native)
        reject(call(f"127.0.0.1:{cp}", link, "info"), b"unsafe RPC cookie")
        for invalid in ("localhost:1", "192.0.2.5:1", "[2001:db8::1]:1", "127.0.0.1:65536"):
            reject(call(invalid, native, "info"), b"numeric loopback")

        def fake(reply, *, timeout=3000, address="127.0.0.1", family=socket.AF_INET, wait_for_end=False):
            with socket.socket(family) as listener:
                listener.bind((address, 0))
                listener.listen(1)
                listener.settimeout(4)
                p = listener.getsockname()[1]
                errors = []

                def serve():
                    try:
                        with listener.accept()[0] as sock:
                            sock.settimeout(4)
                            with sock.makefile("rb") as stream:
                                headers = {}
                                line = stream.readline()
                                assert line == b"POST / HTTP/1.1\r\n"
                                while (line := stream.readline()) != b"\r\n":
                                    assert line
                                    name, value = line.split(b":", 1)
                                    headers[name.lower()] = value.strip()
                                body = stream.read(int(headers[b"content-length"]))
                                assert json.loads(body) == {"method": "info", "params": {}}
                                if reply:
                                    sock.sendall(reply)
                                if wait_for_end:
                                    assert not stream.read(1)
                    except Exception as error:
                        errors.append(type(error).__name__)

                t = Thread(target=serve, daemon=True)
                t.start()
                host = f"[{address}]" if family == socket.AF_INET6 else address
                result = call(f"{host}:{p}", native, "info", timeout=timeout)
                t.join(5)
                assert not t.is_alive() and not errors, errors
                return result

        valid = b'{"ok":true,"result":{}}'
        header = f"HTTP/1.1 200 OK\r\nContent-Length: {len(valid)}".encode()
        assert json.loads(fake(header + b"\r\n\r\n" + valid).stdout) == {}
        try:
            with socket.socket(socket.AF_INET6) as probe:
                probe.bind(("::1", 0))
        except OSError:
            pass
        else:
            assert json.loads(fake(header + b"\r\n\r\n" + valid, address="::1",
                                   family=socket.AF_INET6).stdout) == {}
        reject(fake(header + b"\r\nContent-Length: 23\r\n\r\n" + valid), b"invalid")
        reject(fake(header + b"\r\nTransfer-Encoding: chunked\r\n\r\n" + valid), b"invalid")
        reject(fake(header + b"\r\n\r\n" + valid[:-1]), b"invalid")
        reject(fake(b"HTTP/1.1 200 OK\r\nContent-Length: 8388609\r\n\r\n"), b"oversized")
        reject(fake(b"", timeout=180, wait_for_end=True), b"timed out")
    print("Native RPC client: Rust/C block and wallet queries, private auth, framing limits, and deadline passed.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: rpc_client_roundtrip.py RUST_NODE C_NODE C_RPC_CLIENT")
    main(*(str(Path(p).resolve(strict=True)) for p in sys.argv[1:]))
