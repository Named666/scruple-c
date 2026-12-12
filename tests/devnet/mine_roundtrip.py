"""Mine against a real isolated Rust node, confirm a spend, and check restart."""
from contextlib import contextmanager
import json
from pathlib import Path
import re
import signal
import sqlite3
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from devnet_mine import rpc  # noqa: E402


@contextmanager
def node(binary, data, network="devnet", p2p=False, peer=None, p2p_port=0, seeds=(), txindex=False, extra=()):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    log = data / "node.log"
    # No public P2P listener, peers, or DNS discovery.
    listen = ["--p2p", f"127.0.0.1:{p2p_port}"] if p2p else ["--no-listen"]
    if txindex:
        listen += ["--txindex"]
    if peer:
        listen += ["--peer", peer]
    for seed in seeds:
        listen += ["--seed", seed]
    with log.open("w+") as stream:
        p = subprocess.Popen([binary, "node", "--network", network,
                              "--data-dir", str(data), "--rpc", f"127.0.0.1:{port}",
                              "--no-dns-seeds", *listen, *extra],
                             stdout=stream, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if p.poll() is not None:
                    raise RuntimeError("Rust devnet daemon exited")
                try:
                    token = (data / ".cookie").read_text().strip()
                    if rpc(port, token, "info").get("network") == network:
                        break
                except (OSError, RuntimeError):
                    time.sleep(0.05)
            else:
                raise RuntimeError("Rust devnet startup timed out")
            yield port, token
        except Exception:
            stream.seek(0)
            print(stream.read()[-6000:], file=sys.stderr)
            raise
        finally:
            if p.poll() is None:
                p.send_signal(signal.SIGINT)
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()


def wallet(binary, path):
    # The ephemeral mnemonic is captured but never printed or put in CI artifacts.
    out = subprocess.run([binary, "wallet", "new", "--wallet", str(path)],
                         capture_output=True, text=True, timeout=30)
    address = re.search(r"^\s*\[0\]\s+(xsl1:[0-9a-f]{64})$", out.stdout, re.MULTILINE)
    if out.returncode != 0 or not address:
        raise RuntimeError("could not create the ephemeral devnet wallet")
    return address.group(1)


def mine(port, data, address, miner, count):
    p = subprocess.run([sys.executable, str(ROOT / "tools/devnet_mine.py"),
                        "--port", str(port), "--cookie-file", str(data / ".cookie"),
                        "--address", address, "--miner", miner, "--blocks", str(count)],
                       check=True, capture_output=True, text=True, timeout=120)
    return [json.loads(line) for line in p.stdout.splitlines()]


def c_replay(probe, oracle, blocks):
    signatures = 0
    with subprocess.Popen([probe], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, encoding="ascii") as proc:
        try:
            for block in blocks:
                proc.stdin.write(block["raw_hex"] + "\n")
                proc.stdin.flush()
                while True:
                    line = proc.stdout.readline().strip().split()
                    if not line:
                        raise RuntimeError("C body replay failed")
                    if line[0] == "accepted":
                        assert int(line[1]) == block["height"]
                        assert int(line[2]) == sum(tx["fee"] for tx in block["txs"])
                        break
                    assert line[0] == "signature" and oracle is not None
                    verdict = subprocess.run([oracle], input=f"signature {line[1]}\n",
                                             text=True, capture_output=True, check=True,
                                             timeout=30).stdout.strip()
                    assert verdict == "yes", "Rust rejected signature over C digest"
                    signatures += 1
                    proc.stdin.write(verdict + "\n")
                    proc.stdin.flush()
            proc.stdin.close()
            result = set()
            for row in proc.stdout:
                tag, height, tx_index, out_index, txid, ver, addr, amount, coinbase = row.split()
                assert tag == "utxo"
                result.add((int(height), int(tx_index), int(out_index), txid, int(ver),
                            addr, int(amount), int(coinbase)))
            assert proc.wait(timeout=30) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    if oracle is not None:
        assert signatures > 0, "expected Rust to verify at least one signature"
    else:
        assert signatures == 0, "native C replay must not ask for an oracle"
    return result


def rust_utxo_set(port, cookie, blocks):
    address_hashes = sorted({o["addr_hash"] for b in blocks for tx in b["txs"] for o in tx["outputs"]})
    records = rpc(port, cookie, "utxos", addr_hashes=address_hashes)
    ans = set()
    for record in records:
        point, item = record["outpoint"], record["utxo"]
        o = item["output"]
        ans.add((point["height"], point["tx_index"], point["out_index"], bytes(item["txid"]).hex(),
                 o["addr_version"], bytes(o["addr_hash"]).hex(), o["amount"], int(item["is_coinbase"])))
    return ans


def disk_utxos(db):
    # Read an independent snapshot after the C process exits. Use the exact
    # unsigned encodings audited against Rust's storage.rs.
    with sqlite3.connect(db) as con:
        rows = con.execute("SELECT k,v FROM utxo").fetchall()
    return {(int.from_bytes(k[:8], "big"), int.from_bytes(k[8:12], "big"),
             int.from_bytes(k[12:], "big"), v[:32].hex(), v[33], v[34:66].hex(),
             int.from_bytes(v[66:], "little"), v[32]) for k, v in rows}


def durable_replay(probe, root, genesis_hash, blocks, before_spend, final, fork, fork_utxos):
    db = root / "chain.sqlite3"

    def call(*args, network="devnet", error=None):
        child = subprocess.run([probe, str(db), network, *map(str, args)],
                               text=True, capture_output=True, timeout=45)
        if error:
            assert child.returncode == 1 and error in child.stderr, child
        else:
            assert child.returncode == 0, child.stderr
            return child.stdout.strip()

    assert call("tip") == f"0 {genesis_hash}"
    assert not disk_utxos(db)  # genesis burn must not enter the state
    call("tip", network="testnet", error="open 3")
    call("disconnect", error="disconnect 4")
    for block in blocks:
        height = block["height"]
        path = root / f"block-{height}.bin"
        path.write_bytes(bytes.fromhex(block["raw_hex"]))
        if height == 4:
            assert disk_utxos(db) == before_spend
            assert call("header", path) == f"4 {block['hash']}"
            call("backend", path, error="connect 5 body 10")
            assert call("best") == f"4 {block['hash']}"
            with sqlite3.connect(db) as con:
                assert con.execute("SELECT count(*) FROM invalid_header").fetchone() == (0,)
            with sqlite3.connect(db) as con:
                # The first insert into UTXOs occurs after header and spend
                # undo writes and after deleting the spent coin.
                con.execute("CREATE TRIGGER inject_fault BEFORE INSERT ON utxo "
                            "BEGIN SELECT RAISE(ABORT, 'test failure'); END")
            call("connect", path, error="connect 1")
            assert call("tip") == f"3 {blocks[2]['hash']}"
            assert disk_utxos(db) == before_spend
            with sqlite3.connect(db) as con:
                assert con.execute("SELECT count(*) FROM undo WHERE h=x'0000000000000004'").fetchone() == (0,)
                con.execute("DROP TRIGGER inject_fault")
        assert call("connect", path) == f"{height} {block['hash']}"
    assert call("tip") == f"4 {blocks[3]['hash']}"
    assert disk_utxos(db) == final
    assert call("disconnect") == f"3 {blocks[2]['hash']}"
    assert disk_utxos(db) == before_spend
    assert call("connect", root / "block-4.bin") == f"4 {blocks[3]['hash']}"
    assert disk_utxos(db) == final
    print("SQLite: process restart, exact Rust UTXOs, mid-write rollback, and disconnect/reconnect passed.")

    def archived():
        with sqlite3.connect(db) as con:
            return {row[0].hex() for row in con.execute("SELECT id FROM side")}

    # Re-create the v1 active-store schema and confirm it upgrades in place
    # without changing the accumulated active chain or UTXOs.
    assert not archived()
    with sqlite3.connect(db) as con:
        # Restore the complete v1 schema. Remove every table introduced by
        # later versions before lowering user_version; leaving newer tables in
        # place creates an impossible mixed-version database and correctly makes
        # CREATE TABLE migrations fail.
        for table in ("tx_index", "store_config", "addr_utxo", "seen_addr",
                      "peer", "invalid_header", "pending_header", "best_height", "side"):
            con.execute(f"DROP TABLE {table}")
        con.execute("DROP TABLE prune_state")
        con.execute("PRAGMA user_version=1")
    assert call("tip") == f"4 {blocks[3]['hash']}" and disk_utxos(db) == final
    assert not archived()

    b4, b5 = fork
    path4, path5 = root / "fork-4.bin", root / "fork-5.bin"
    path4.write_bytes(bytes.fromhex(b4["raw_hex"]))
    b5_bytes = bytes.fromhex(b5["raw_hex"])
    path5.write_bytes(b5_bytes)
    incumbent = f"4 {blocks[3]['hash']}"
    assert call("submit", path4) == incumbent
    assert archived() == {b4["hash"]} and disk_utxos(db) == final
    call("submit", path4, error="connect 6")
    # Keep the valid proof/header and damage only the advertised body.
    path5.write_bytes(b5_bytes[:-1] + bytes([b5_bytes[-1] ^ 1]))
    call("submit", path5, error="connect 5")
    assert call("tip") == incumbent
    assert archived() == {b4["hash"]} and disk_utxos(db) == final
    path5.write_bytes(b5_bytes)
    # Fail only after disconnecting A4 and replaying B4 on the new path.
    with sqlite3.connect(db) as con:
        con.execute("CREATE TRIGGER inject_fork_fault BEFORE INSERT ON utxo "
                    "WHEN substr(NEW.k,1,8)=x'0000000000000005' "
                    "BEGIN SELECT RAISE(ABORT, 'reorg test failure'); END")
    call("submit", path5, error="connect 1")
    assert call("tip") == incumbent
    assert archived() == {b4["hash"]} and disk_utxos(db) == final
    with sqlite3.connect(db) as con:
        con.execute("DROP TRIGGER inject_fork_fault")
    assert call("submit", path5) == f"5 {b5['hash']}"
    assert call("tip") == f"5 {b5['hash']}"
    assert archived() == {blocks[3]["hash"]}
    assert disk_utxos(db) == fork_utxos
    print("Fork parity: equal work kept the tip; higher work reorged atomically and matched Rust after restart.")


def headers_replay(probe, oracle, root, genesis, blocks, fork):
    a1, a2, a3, a4 = blocks
    b4, b5 = fork
    actions = [("header", a1), ("header", a2), ("header", a3),
               ("submit", a1), ("submit", a2), ("submit", a3),
               ("header", b4), ("header", a4), ("submit", a4),
               ("header", b5), ("submit", b4), ("submit", b5)]
    raws = [(kind, b["raw_hex"][:170] if kind == "header" else b["raw_hex"])
            for kind, b in actions]
    wire = ";".join(f"{kind}:{raw}" for kind, raw in raws)
    ref = subprocess.run([oracle], input=f"headers_devnet {wire}\n",
                         text=True, capture_output=True, check=True, timeout=60)
    db = root / "headers.sqlite3"

    def call(*args):
        out = subprocess.run([probe, str(db), "devnet", *map(str, args)], text=True,
                             check=True, capture_output=True, timeout=45)
        if args == ("missing",):
            return out.stdout.strip()
        height, block_id = out.stdout.split()
        return f"{height},{block_id}"

    assert call("best") == call("tip") == f"0,{genesis}"
    snapshots = []
    path = root / "headers-wire.bin"
    for kind, raw in raws:
        path.write_bytes(bytes.fromhex(raw))
        call(kind, path)
        snapshots.append(f"{call('best')}:{call('tip')}:{call('missing')}")
        if kind == "header":
            # A proof-bearing header never changes the active UTXO view.
            with sqlite3.connect(db) as con:
                assert con.execute("SELECT count(*) FROM pending_header").fetchone()[0] > 0
    assert ";".join(snapshots) == ref.stdout.strip(), (snapshots, ref.stdout)
    assert snapshots[2] == f"3,{a3['hash']}:0,{genesis}:{a1['hash']},{a2['hash']},{a3['hash']}"
    assert snapshots[7] == f"4,{b4['hash']}:3,{a3['hash']}:{b4['hash']}"
    assert snapshots[8] == f"4,{a4['hash']}:4,{a4['hash']}:"
    assert snapshots[9] == f"5,{b5['hash']}:4,{a4['hash']}:{b4['hash']},{b5['hash']}"
    assert call("best-at", 4) == f"4,{b4['hash']}"
    assert call("best-at", 5) == f"5,{b5['hash']}"
    with sqlite3.connect(db) as con:
        assert con.execute("SELECT count(*) FROM pending_header").fetchone() == (0,)
    print("Headers-first: C matched Rust at each staged header and body, including both equal-work rules.")


def native_solo(binary, solo, data):
    # Build and mine from C genesis before any Rust node exists.
    out = subprocess.run([solo, str(int(time.time())), "3"], text=True,
                         capture_output=True, check=True, timeout=120)
    frames = out.stdout.splitlines()
    assert len(frames) == 3
    data.mkdir()
    with node(binary, data) as (port, cookie):
        assert rpc(port, cookie, "info")["height"] == 0
        last = None
        for height, block in enumerate(frames, 1):
            last = rpc(port, cookie, "submit_block", block_hex=block)
            assert last["height"] == height and last["became_tip"]
        assert rpc(port, cookie, "info")["tip_hash"] == last["hash"]
    print("Fully C-built coinbase templates and C-mined blocks 1–3 accepted by fresh Rust devnet.")


def local_testnet(binary, solo, store, root):
    data = root / "isolated-testnet"
    data.mkdir()
    # Testnet genesis + one target interval. Stable timestamp means the
    # nonce search is reproducible and does not touch the public chain.
    frame = subprocess.run([solo, "1796256300", "1", "testnet"], text=True,
                           capture_output=True, check=True, timeout=300).stdout.strip()
    recovered = subprocess.run([solo, "cancel-fixture"], text=True,
                               capture_output=True, timeout=30, check=True)
    assert recovered.stdout.strip() == frame
    path = root / "testnet-1.bin"
    path.write_bytes(bytes.fromhex(frame))
    db = root / "testnet.sqlite3"
    native = subprocess.run([store, str(db), "testnet", "submit", str(path)],
                            text=True, capture_output=True, check=True, timeout=30)
    with node(binary, data, "testnet") as (port, cookie):
        assert rpc(port, cookie, "info")["height"] == 0
        block = rpc(port, cookie, "submit_block", block_hex=frame)
        assert block["height"] == 1 and block["became_tip"]
        assert native.stdout.strip() == f"1 {block['hash']}"
    print("C mined and persisted an exact-testnet block offline; an isolated Rust testnet node accepted it.")


def compare_fee_template(binary, miner, store, root):
    data = root / "fee-template-reference"
    data.mkdir()
    alice, bob = (root / name for name in ("fee-payer.json", "fee-recipient.json"))
    owner, recipient = wallet(binary, alice), wallet(binary, bob)
    payout = "xsl1:" + "42" * 32
    db = root / "fee-template.sqlite3"
    path = root / "fee-template.block"
    with node(binary, data) as (port, cookie):
        def cli(*args):
            subprocess.run([binary, *args, "--network", "devnet", "--rpc", f"127.0.0.1:{port}",
                            "--data-dir", str(data)], check=True, capture_output=True, timeout=45)

        def persist(raw):
            path.write_bytes(raw)
            subprocess.run([store, str(db), "devnet", "submit", str(path)],
                           check=True, capture_output=True, timeout=30)

        cli("mine", "--blocks", "3", "--to", owner)
        before = [rpc(port, cookie, "get_block", height=i, verbose=True) for i in (1, 2, 3)]
        for b in before:
            persist(bytes.fromhex(b["raw_hex"]))
        cli("send", "--wallet", str(alice), "--to", recipient, "--amount", "0.25",
            "--fee", "0.001", "--coin", "1:0:0")
        cli("send", "--wallet", str(alice), "--to", recipient, "--amount", "0.25",
            "--fee", "0.009", "--coin", "2:0:0")
        txs = [rpc(port, cookie, "get_tx", txid=tx["txid"])
               for tx in rpc(port, cookie, "mempool")["txs"]]
        assert sorted(t["fee"] for t in txs) == [100000, 900000], txs
        low, high = sorted(txs, key=lambda t: t["fee"])
        assert low["fee"] * high["bytes"] < high["fee"] * low["bytes"]

        rust_template = rpc(port, cookie, "get_block_template", address=payout)
        assert rust_template["height"] == 4 and rust_template["tx_count"] == 3
        # Deliberately insert lowest fee first. The only allowed byte difference
        # is Rust's randomized starting nonce versus C's unsolved placeholder.
        entries = [bytes.fromhex(t["raw_hex"]) for t in (low, high)]
        manifest = rust_template["timestamp"].to_bytes(8, "little")
        manifest += b"".join(len(entry).to_bytes(4, "little") + entry for entry in entries)
        native = subprocess.run([store, str(db), "devnet", "template"], input=manifest,
                                check=True, capture_output=True, timeout=30).stdout
        expected = bytes.fromhex(rust_template["block_hex"])
        assert native[:77] == expected[:77] and native[85:] == expected[85:]
        assert native[77:85] == bytes(8)
        solved = subprocess.run([miner, rust_template["seed_hash"], "8192"], input=native,
                                check=True, capture_output=True, timeout=30).stdout
        accepted = rpc(port, cookie, "submit_block", block_hex=solved.hex())
        assert accepted["became_tip"] and accepted["height"] == 4, accepted
        block = rpc(port, cookie, "get_block", height=4, verbose=True)
        assert block["raw_hex"] == solved.hex()
        assert [tx["txid"] for tx in block["txs"][1:]] == [high["txid"], low["txid"]]
        assert block["txs"][0]["outputs"][0]["amount"] == 101000000
        after = rpc(port, cookie, "get_block_template", address=payout)
        assert after["height"] == 5 and after["tx_count"] == 1
        path.write_bytes(solved)
        stale_manifest = after["timestamp"].to_bytes(8, "little") + manifest[8:]
        rebuilt = subprocess.run([store, str(db), "devnet", "template", str(path)],
                                 input=stale_manifest, check=True, capture_output=True,
                                 timeout=30).stdout
        next_rust = bytes.fromhex(after["block_hex"])
        assert rebuilt[:77] == next_rust[:77] and rebuilt[85:] == next_rust[85:]
        assert disk_utxos(db) == rust_utxo_set(port, cookie, before + [block])
    print("Fee-ranked native template matched Rust byte-for-byte except nonce, including both spends and reward.")


def main():
    args = [str(Path(x).resolve()) for x in sys.argv[1:]]
    binary, miner, checker, body_probe, oracle, solo = args[:6]
    native_body = args[6] if len(args) > 6 else None
    store_probe = args[7] if len(args) > 7 else None
    with tempfile.TemporaryDirectory(prefix="scruple-devnet-") as temp:
        root = Path(temp)
        native_solo(binary, solo, root / "native-solo-check")
        data = root / "node"
        data.mkdir()
        alice, bob = root / "alice.json", root / "bob.json"
        payout, recipient = wallet(binary, alice), wallet(binary, bob)
        with node(binary, data) as (port, cookie):
            fixture = subprocess.run([oracle], input="invalid_version_block fixture\n",
                                     text=True, capture_output=True, check=True, timeout=60)
            tag, rust_version, invalid_block_hex = fixture.stdout.strip().split()
            assert tag == "bad-version"
            before_rejection = rpc(port, cookie, "info")
            try:
                rpc(port, cookie, "submit_block", block_hex=invalid_block_hex)
            except RuntimeError as error:
                assert f"unsupported block version: {rust_version}" in str(error), str(error)
            else:
                raise AssertionError("C accepted a Rust-generated invalid-version block")
            after_rejection = rpc(port, cookie, "info")
            assert after_rejection["height"] == before_rejection["height"] == 0
            assert after_rejection["tip_hash"] == before_rejection["tip_hash"]
            genesis_hash = before_rejection["tip_hash"]
            history = mine(port, data, payout, miner, 3)
            assert [b["height"] for b in history] == [1, 2, 3]
            prefix = [rpc(port, cookie, "get_block", height=i, verbose=True) for i in range(1, 4)]
            before_spend = rust_utxo_set(port, cookie, prefix)
            subprocess.run([binary, "send", "--network", "devnet", "--rpc", f"127.0.0.1:{port}",
                            "--data-dir", str(data), "--wallet", str(alice), "--to", recipient,
                            "--amount", "0.25", "--coin", "1:0:0"],
                           check=True, capture_output=True, text=True, timeout=30)
            assert rpc(port, cookie, "info")["mempool_len"] == 1
            mined = mine(port, data, payout, miner, 1)[0]
            assert mined["height"] == 4
            block = rpc(port, cookie, "get_block", height=4)
            assert block["tx_count"] == 2
            assert block["hash"] == mined["hash"]
            assert rpc(port, cookie, "info")["mempool_len"] == 0
            recipient_utxos = rpc(port, cookie, "utxos", addr_hashes=[recipient.split(":")[1]])
            assert len(recipient_utxos) == 1, recipient_utxos
            stored = [rpc(port, cookie, "get_block", height=i, verbose=True) for i in range(1, 5)]
            headers = b"".join(bytes.fromhex(b["raw_hex"][:170]) for b in stored)
            verified = subprocess.run([checker, str(int(time.time()))], input=headers,
                                      capture_output=True, timeout=60, check=True)
            assert verified.stdout.decode().splitlines() == [
                f"{b['height']} {b['hash']}" for b in stored
            ]
            expected = rust_utxo_set(port, cookie, stored)
            assert c_replay(body_probe, oracle, stored) == expected
            if native_body:
                assert c_replay(native_body, None, stored) == expected
                print("Native C SQIsign verified the spend; no Rust signature oracle in that replay.")
        with node(binary, data) as (port, cookie):
            state = rpc(port, cookie, "info")
            assert state["height"] == 4 and state["tip_hash"] == mined["hash"]
            assert rpc(port, cookie, "utxos", addr_hashes=[recipient.split(":")[1]]) == recipient_utxos
            if store_probe:
                other = root / "fork"
                other.mkdir()
                with node(binary, other) as (alt_port, alt_cookie):
                    for b in prefix:
                        assert rpc(alt_port, alt_cookie, "submit_block", block_hex=b["raw_hex"])["became_tip"]
                    mine(alt_port, other, recipient, miner, 2)
                    branch = [rpc(alt_port, alt_cookie, "get_block", height=i, verbose=True)
                              for i in (4, 5)]
                assert not rpc(port, cookie, "submit_block", block_hex=branch[0]["raw_hex"])["became_tip"]
                assert rpc(port, cookie, "info")["tip_hash"] == mined["hash"]
                assert rpc(port, cookie, "submit_block", block_hex=branch[1]["raw_hex"])["became_tip"]
                state = rpc(port, cookie, "info")
                assert state["tip_hash"] == branch[1]["hash"] and state["height"] == 5
                changes = rust_utxo_set(port, cookie, stored + branch)
                restored = [coin for coin in changes if coin[:3] == (1, 0, 0)]
                assert len(restored) == 1 and restored[0] in before_spend
                durable_replay(store_probe, root, genesis_hash, stored, before_spend, expected,
                               branch, changes)
                headers_replay(store_probe, oracle, root, genesis_hash, stored, branch)
        if store_probe:
            subprocess.run([store_probe, str(root / "eligibility.sqlite3"), "devnet", "eligibility"],
                           check=True, timeout=20)
            subprocess.run([store_probe, str(root / "retention.sqlite3"), "devnet", "retention"],
                           check=True, timeout=20)
            local_testnet(binary, solo, store_probe, root)
            compare_fee_template(binary, miner, store_probe, root)
        print(f"Rust accepted C-mined blocks 1–4; C verified all four accepted headers; block 4 included the signed spend.")
        print(f"C UTXO replay and undo matched Rust; Rust tip and spend persisted: {mined['hash']}")


if __name__ == "__main__":
    main()
