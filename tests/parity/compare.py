"""Deterministic wire parity between the native C probe and upstream Rust."""
import random
import subprocess
import sys


def encode(n):
    chunks = []
    while n >= 128:
        chunks.append((n & 127) | 128)
        n >>= 7
    return bytes([*chunks, n])


def fixtures():
    rng = random.Random(0x58534C)
    header = bytes(range(85))
    coinbase = b"\x01\x00\x01\x01" + bytes(32) + encode(100_000_000)
    empty = bytes(4)
    single = bytes([0, 1, 9, 0, 0, 0, 1, 1]) + bytes(range(83)) + bytes(176)
    multi = bytes([0, 0, 0, 1, 2, 2, 3]) + b"".join(bytes([i]) * 83 for i in range(3))
    multi += b"\x02\x00" + bytes(176) + b"\x02" + bytes(176)

    for n in [0, 1, 127, 128, 129, 16383, 16384, *(2**i - 1 for i in range(65))]:
        yield "varint", encode(n)
    for encoded in [b"", b"\x80\x00", b"\x81\x00", b"\xff" * 10, b"\x80" * 9 + b"\x02"]:
        yield "varint", encoded
    objects = [("header", header), ("tx", coinbase), ("tx", single), ("tx", multi),
               ("block", header + b"\x04" + coinbase + single + multi + empty)]
    for mode, raw in objects:
        for i in range(len(raw) + 1):
            yield mode, raw[:i]
        yield mode, raw + b"\x00"

    for count in [*range(100), 127, 128, 255, 256, 10000]:
        txs = b"".join(b"\x01" + encode(i) + b"\x00" for i in range(count))
        yield "block", header + encode(count) + txs
    yield "block", header + encode(10001)

    for _ in range(2500):
        mode, raw = rng.choice(objects + [("varint", encode(2**63))])
        case = bytearray(raw)
        for _ in range(rng.randrange(1, 6)):
            case[rng.randrange(len(case))] = rng.randrange(256)
        yield mode, case
        yield mode, case[:rng.randrange(len(case))]


def run(executable, inputs):
    return subprocess.run(
        [executable], input=inputs, capture_output=True, text=True, check=True
    ).stdout.splitlines()


def main():
    c, rust = sys.argv[1:]
    cases = ["genesis 0", "genesis 1", "genesis 2"]
    cases += [f"{mode} {raw.hex()}" for mode, raw in fixtures()]
    initial = run(rust, "\n".join(cases[:3]) + "\n")
    for line in initial:
        genesis = line.split()[0]
        cases.extend([f"header {genesis[:170]}", f"block {genesis}"])
    inputs = "\n".join(cases) + "\n"
    actual, expected = run(c, inputs), run(rust, inputs)
    assert len(actual) == len(expected) == len(cases)
    for i, (left, right) in enumerate(zip(actual, expected)):
        if left != right:
            raise SystemExit(f"case {i}: {cases[i][:160]}\nC: {left}\nRust: {right}")
    print(f"{len(cases)} wire/commitment cases matched Rust byte-for-byte")


if __name__ == "__main__":
    main()
