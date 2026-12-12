"""Compare the portable pool work engine with pinned Rust + official RandomX."""
from pathlib import Path
import random
import subprocess
import sys


def main(native, rust):
    maximum = (1 << 64) - 1
    bits = [0, 0x01010000, 0x0100ABCD, 0x1D00FFFF, 0x207FFFFF, 0x20800000, 0x21010000]
    difficulties = [0, 1, 2, 3, 4, 7, 8, 31, 512, 1 << 32, 1 << 63, maximum - 1, maximum]
    fixture = [f"t {b:08x} {d}" for b in bits for d in difficulties]
    rng = random.Random(0xC99)
    for _ in range(800):
        b = rng.randrange(1, 33) << 24 | rng.randrange(1 << 23)
        d = rng.getrandbits(rng.choice((8, 16, 32, 64)))
        fixture.append(f"t {b:08x} {d}")
    ranges = [
        (0x207FFFFF, 1, 0, 47, 3),             # includes both shares and block candidates
        (0x207FFFFF, 32, 100, 119, 7),         # share target clamped to block target
        (0x01010000, 8, 1000, 1047, 4),        # typical shares, vanishingly small network target
        (0x207FFFFF, 1, maximum - 4, maximum, 8),  # overflow and empty lanes
        (0x01010000, maximum, maximum, maximum, 2), # complete even with no hits
    ]
    fixture += [f"w {b:08x} {d} {a} {z} {n}" for b, d, a, z, n in ranges]
    inputs = "\n".join(fixture) + "\n"

    def run(binary):
        return subprocess.check_output([binary], input=inputs, text=True, timeout=150).splitlines()

    c, r = run(native), run(rust)
    assert len(c) == len(r) == len(fixture)
    for command, left, right in zip(fixture, c, r):
        assert left == right, (command, left, right)
    for (_, _, start, end, _), line in zip(ranges, c[-len(ranges):]):
        assert int(line.split()[0]) == end - start + 1
    assert {hit.rsplit(":", 1)[1] for hit in c[-len(ranges)].split()[1:]} == {"0", "1"}
    print(f"Pool Rust parity: {len(fixture) - len(ranges)} targets and {len(ranges)} RandomX ranges matched.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: compare.py C_POOL_PROBE RUST_POOL_ORACLE")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
