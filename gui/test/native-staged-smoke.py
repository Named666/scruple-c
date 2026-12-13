"""Run the built Linux desktop from a clean installed layout, not its checkout."""
from argparse import ArgumentParser
from contextlib import suppress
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


def installed_check(bins, share, state, env):
    log = state / "production.log"
    node = bins / "scruple-c-node"
    child = None
    with log.open("w") as out:
        host = subprocess.Popen([bins / "scruple-c-gui", share / "assets", "--devnet", node],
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
        prefix = Path(tmp) / "test prefix"
        bins = prefix / "bin"
        share = prefix / "share" / "scruple"
        state = prefix / "state"
        for path in (bins, share, state):
            path.mkdir(parents=True)
        for name, folder in [("scruple-c-node", build), ("scruple-c-rpc", build),
                             ("scruple-c-gui", build / "gui-native"),
                             ("scruple-c-gui-smoke", build / "gui-native")]:
            shutil.copy2(folder / name, bins / name)
        shutil.copytree(build / "gui-native" / "assets", share / "assets")
        shutil.copy2(root / "gui" / "test" / "native-smoke.js", share / "native-smoke.js")
        for name in ("scruple-c-gui", "scruple-c-node", "scruple-c-rpc"):
            print(f"{name} direct ELF GLIBC requirement: {requirement(bins / name)}", flush=True)
        if options.stage_only:
            return
        env = {**os.environ, "TMPDIR": str(state)}
        installed_check(bins, share, state, env)
        rendered_check(bins, share, state, env)
        print("Staged desktop renders genesis; production host stops its owned devnet on close.")


if __name__ == "__main__":
    main()
