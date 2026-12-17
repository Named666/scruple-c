"""Run the built Linux desktop from a clean installed layout, not its checkout."""
from argparse import ArgumentParser
from contextlib import suppress
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time


def wait_for(action, host):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and host.poll() is None:
        value = action()
        if value:
            return value
        time.sleep(0.05)
    raise RuntimeError("Staged desktop or private devnet did not become ready")


def requirement(binary):
    output = subprocess.check_output(["readelf", "--version-info", binary], text=True)
    # Only requirements of these binaries, not a supported-distro assertion.
    versions = [tuple(map(int, version.split(".")))
                for version in re.findall(r"Name: GLIBC_(\d+(?:\.\d+)+)", output)]
    assert versions, binary
    return ".".join(map(str, max(versions)))


def children(pid, executable):
    path = Path(f"/proc/{pid}/task/{pid}/children")
    with suppress(FileNotFoundError, ProcessLookupError):
        for kid in path.read_text().split():
            with suppress(FileNotFoundError, ProcessLookupError):
                if Path(f"/proc/{kid}/exe").readlink() == executable:
                    return int(kid)
    return None


def observed_wallet_lease(path):
    with suppress(FileNotFoundError):
        with path.open("rb") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            fcntl.flock(lock, fcntl.LOCK_UN)
    return False


def startup_wallet_check(bins, share, state, env):
    wallets = state / "synthetic wallets"
    wallets.mkdir(mode=0o700)
    direct = state / "external fixture.json"
    named = wallets / "named-fixture.json"
    for path in (direct, named):
        path.write_text('{"keys":[]}\n')
        path.chmod(0o600)
    fixture = b'{"keys":[]}\n'
    options = [("--wallet", str(direct), "--open", "named-fixture", "--wallets", str(wallets)),
                ("--wallets", str(wallets), "--open", "named-fixture")]
    for target, args in zip((direct, named), options):
        lock = target.with_name(target.name + ".lock")
        log = state / "startup-wallet.log"
        with log.open("w") as out:
            # Wallet support is compiled into the smoke host in hosted CI.
            # No JS smoke script is supplied; this drives the real startup path.
            host = subprocess.Popen([bins / "scruple-c-gui-smoke", share / "assets", "--devnet",
                                    bins / "scruple-c-node", *args], cwd=state, env=env,
                                    stdout=out, stderr=subprocess.STDOUT)
        try:
            wait_for(lambda: observed_wallet_lease(lock), host)
            other = named if target == direct else direct
            assert not observed_wallet_lease(other.with_name(other.name + ".lock"))
            assert target.read_bytes() == fixture
            host.terminate()
            assert host.wait(timeout=10) == 0
            assert not observed_wallet_lease(lock)
        except Exception:
            print(log.read_text())
            raise
        finally:
            if host.poll() is None:
                host.terminate()
                try:
                    host.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    host.kill()
                    host.wait(timeout=5)
    print("Staged desktop startup selects the explicit or named wallet and releases its lease.")


def installed_check(bins, state, env):
    log = state / "production.log"
    node = bins / "scruple-c-node"
    child = None
    with log.open("w") as out:
        host = subprocess.Popen([bins / "scruple-c-desktop", "--devnet"],
                                cwd=state, env=env, stdout=out, stderr=subprocess.STDOUT)
    try:
        child = wait_for(lambda: children(host.pid, node), host)
        managed = wait_for(lambda: next(iter(state.glob("scruple-gui-*/.cookie")), None), host)
        assert managed.parent.parent == state
        node_log = managed.parent / "node.log"

        def rpc_port():
            with suppress(FileNotFoundError):
                return re.search(r"^RPC listening on 127\.0\.0\.1:(\d+)\.$",
                                 node_log.read_text(), re.MULTILINE)
            return None

        port = wait_for(rpc_port, host).group(1)
        result = subprocess.check_output([bins / "scruple-c-rpc", "--rpc", f"127.0.0.1:{port}",
                                          "--cookie-file", managed, "info"],
                                         cwd=state, env=env, timeout=8)
        info = json.loads(result)
        assert (info["network"], info["height"], info["connected_peers"]) == ("devnet", 0, 0)
        host.terminate()
        assert host.wait(timeout=10) == 0
        assert not Path(f"/proc/{child}").exists(), "Installed host left its daemon running"
    except Exception:
        if log.exists():
            print(log.read_text())
        raise
    finally:
        if host.poll() is None:
            host.terminate()
            try:
                host.wait(timeout=10)
            except subprocess.TimeoutExpired:
                host.kill()
                host.wait(timeout=5)
        if child and Path(f"/proc/{child}/exe").exists():
            # Never signal an unrelated or recycled process.
            with suppress(FileNotFoundError, ProcessLookupError):
                if Path(f"/proc/{child}/exe").readlink() == node:
                    os.kill(child, signal.SIGTERM)


def rendered_check(bins, share, state, env):
    host = subprocess.Popen(
        [bins / "scruple-c-gui-smoke", share / "assets", "--devnet",
         bins / "scruple-c-node", share / "native-smoke.js"],
        cwd=state, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True)
    try:
        stdout, stderr = host.communicate(timeout=45)
    except subprocess.TimeoutExpired:
        # This process group contains only the fixture host and its children.
        with suppress(ProcessLookupError):
            os.killpg(host.pid, signal.SIGKILL)
        host.wait(timeout=5)
        raise
    if host.returncode != 0 or "Scruple native GUI smoke passed" not in stdout:
        raise RuntimeError(f"Staged rendering failed ({host.returncode}):\n{stdout}\n{stderr}")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--stage-only", action="store_true", help="only verify layout and ELF metadata")
    options = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    build = root / "build"
    with tempfile.TemporaryDirectory(prefix="scruple-installed-") as tmp:
        scratch = Path(tmp)
        prefix = scratch / "test prefix"
        staging = root / "tools" / "stage-linux-desktop.sh"
        subprocess.run(["sh", staging, prefix], cwd=scratch, check=True)
        marker = prefix / "keep"
        marker.write_text("staging must not replace this directory")
        conflict = subprocess.run(["sh", staging, prefix], cwd=scratch, capture_output=True, text=True)
        assert conflict.returncode == 2 and "Refusing to replace" in conflict.stderr
        assert marker.read_text() == "staging must not replace this directory"
        marker.unlink()
        relocated = scratch / "relocated copy"
        prefix.rename(relocated)
        bins = relocated / "bin"
        share = relocated / "share" / "scruple"
        state = scratch / "state"
        state.mkdir()
        preflight = subprocess.check_output([bins / "scruple-c-desktop", "--help"], cwd=state, text=True)
        assert "private devnet" in preflight
        refusal = subprocess.run([bins / "scruple-c-desktop", "--mainnet"], cwd=state,
                                 capture_output=True, text=True)
        assert refusal.returncode == 2 and "Only private devnet" in refusal.stderr
        assert not list(state.iterdir())
        for binary in (relocated / "libexec" / "scruple-c-gui", bins / "scruple-c-node", bins / "scruple-c-rpc"):
            print(f"{binary.name} direct ELF GLIBC requirement: {requirement(binary)}", flush=True)
        print("Source-built Linux layout staged and relocated; refused to overwrite an existing destination.", flush=True)
        if options.stage_only:
            return
        env = {**os.environ, "TMPDIR": str(state)}
        installed_check(bins, state, env)
        # Test-only host and scripts are not part of the staged product.
        shutil.copy2(build / "gui-native" / "scruple-c-gui-smoke", bins / "scruple-c-gui-smoke")
        shutil.copy2(root / "gui" / "test" / "native-smoke.js", share / "native-smoke.js")
        startup_wallet_check(bins, share, state, env)
        rendered_check(bins, share, state, env)
        print("Staged desktop renders genesis; production host stops its owned devnet on close.")


if __name__ == "__main__":
    main()
