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


def bump_fixtures():
    rng = random.Random(0x524246)
    # Canonical wire only; these zero signatures intentionally prove nothing.
    single = b"\x01" + bytes(83 + 176)
    multi = b"\x02\x02\x03" + b"".join(bytes([i]) * 83 for i in range(3))
    multi += b"\x02\x00" + bytes(176) + b"\x02" + bytes(176)
    tx = b"\x00\x01\x09\x00\x01\x01\x01" + rng.randbytes(32) + encode(9000) + b"\x01" + single
    proofs = [rng.randbytes(32) + auth for auth in (single, multi, single, multi)]
    bundles = [tx + bytes([n]) + b"".join(proofs[:n]) for n in range(5)]
    for bundle in bundles:
        yield "bump", bundle
        yield "bump", bundle + b"\x00"
        for i in range(len(bundle)):
            yield "bump", bundle[:i]
    for count in (b"\x05", b"\xff" * 10, b"\x80\x00"):
        yield "bump", tx + count
    for bad_auth in (b"\x03", b"\x02\x00\x01", multi[:-177] + b"\x00" + multi[-176:]):
        yield "bump", tx + b"\x01" + bytes(32) + bad_auth
    for _ in range(80):
        bundle = bytearray(rng.choice(bundles))
        for _ in range(rng.randrange(1, 5)):
            bundle[rng.randrange(len(bundle))] = rng.randrange(256)
        yield "bump", bundle


def difficulty_fixtures():
    rng = random.Random(0x2048)
    edge_bits = [0, 0x01010000, 0x01800000, 0x01000100, 0x03000001,
                 0x1e0fffff, 0x1f0fffff, 0x200fffff, 0x207fffff, 0x21000001]
    for exponent in range(34):
        for mantissa in [0, 1, 0x100, 0x10000, 0x7fffff, 0x800000, rng.randrange(1 << 24)]:
            edge_bits.append(exponent << 24 | mantissa)
    for bits in edge_bits:
        yield "compact", bits.to_bytes(4, "big")
        yield "work", bits.to_bytes(4, "big")
    for value in [0, 1, 127, 128, 255, 256, 2**255, 2**256 - 1,
                  *(rng.getrandbits(256) for _ in range(900))]:
        yield "target", value.to_bytes(32, "big")
    for height in [0, 1, 2047, 2048, 2111, 2112, 2113, 4159, 4160, 2**64 - 1]:
        yield "epoch", height.to_bytes(8, "big")

    def header(time, bits):
        return bytes(65) + time.to_bytes(8, "little") + bits.to_bytes(4, "little") + bytes(8)

    for network in range(3):
        for count in [0, 1, 2, 3, 60, 61, 62, 128]:
            for delta in [0, 1, 150, 300, 600, 1800, 1801, 2**60]:
                start = 2**64 - 100_000 if delta == 2**60 else 100_000
                hs = b"".join(header(min(2**64 - 1, start + i * delta), 0x1e0fffff)
                              for i in range(count))
                yield "lwma", bytes([network]) + hs
        for _ in range(150):
            n = rng.randrange(2, 70)
            hs = b"".join(header(rng.randrange(100_000), rng.choice(edge_bits))
                          for _ in range(n))
            yield "lwma", bytes([network]) + hs


def sighash_fixtures():
    rng = random.Random(0x512A)
    for count in [0, 1, 2, 3, 15, 32]:
        for case in range(10):
            ins = b"".join(encode(i + 1) + b"\x00\x00" for i in range(count))
            tx = b"\x00" + encode(count) + ins + b"\x01\x01" + bytes(32) + encode(5000) + b"\x00"
            spent = b"".join(rng.randbytes(32) + bytes([1 + i % 2]) + rng.randbytes(32)
                             + [1, 127, 128, 16384, 2**64 - 1][(i + case) % 5].to_bytes(8, "little")
                             for i in range(count))
            frame = len(tx).to_bytes(4, "big") + tx
            yield "sighash", frame + spent
            if count:
                yield "sighash", frame + spent[:-73]


def run(executable, inputs):
    return subprocess.run(
        [executable], input=inputs, capture_output=True, text=True, check=True
    ).stdout.splitlines()


def main():
    c, rust = sys.argv[1:]
    cases = ["genesis 0", "genesis 1", "genesis 2"]
    cases += [f"{mode} {raw.hex()}" for corpus in (fixtures, difficulty_fixtures, sighash_fixtures, bump_fixtures)
              for mode, raw in corpus()]
    [signed] = run(rust, "rbf_signed_fixture fixture\n")
    old, bump = signed.split()
    cases.extend([f"tx {old}", f"bump {bump}"])
    [signed_proof] = run(rust, "dsproof_fixture genuine\n")
    raw_proof = signed_proof.split()[-1]
    cases.extend(f"dsproof {raw_proof[:2*i]}" for i in range(len(raw_proof)//2 + 1))
    cases.append(f"dsproof {raw_proof}00")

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
    print(f"{len(cases)} wire, commitment, sighash and difficulty cases matched Rust byte-for-byte")


if __name__ == "__main__":
    main()
