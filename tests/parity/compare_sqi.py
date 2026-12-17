"""Compare canonical SQIsign bytes and partial response reconstruction."""
import random
import subprocess
import sys


def run(exe, lines):
    return subprocess.run([exe], input="\n".join(lines) + "\n", text=True,
                          capture_output=True, check=True, timeout=180).stdout.splitlines()


def compare(left, right):
    assert len(left) == len(right), (len(left), len(right))
    for a, b in zip(left, right):
        assert a == b, (a, b)


def main():
    c, rust = sys.argv[1:]
    pairs = run(rust, [f"sqi_fixture {i}" for i in range(1, 7)])
    decoding, matrices, expected, expanded_checks, expanded_expected = [], [], [], [], []
    modulus = 2**196
    policy = ["sqicosigner " + (bytes(82) + bytes([hint])).hex() for hint in (0, 1, 2)]
    for line in pairs:
        key, compressed, plain = map(bytes.fromhex, line.split())
        expanded_checks.append("sqiexpand " + (key + compressed).hex())
        expanded_expected.append(plain.hex())
        for kind, value in (("sqikey", key), ("sqisig", compressed)):
            decoding.extend(f"{kind} {value[:i].hex()}" for i in range(len(value) + 1))
            decoding.append(f"{kind} {(value + bytes(1)).hex()}")
        policy.append("sqicosigner " + key.hex())
        for hint in (0, 1, key[-1] ^ 1, key[-1] ^ 2, 254, 255):
            policy.append("sqicosigner " + (key[:-1] + bytes([hint])).hex())
            policy.append("sqihints " + (key[:-1] + bytes([hint]) + compressed).hex())
        for position in (-2, -1):
            for hint in (0, 1):
                changed = bytearray(compressed)
                changed[position] = hint
                policy.append("sqihints " + (key + changed).hex())
        policy.append("sqihints " + (key + compressed).hex())
        oracle_matrix = plain[82:182]
        m = [int.from_bytes(oracle_matrix[i:i+25], "little") for i in range(0, 100, 25)]
        determinant = (m[0] * m[3] - m[1] * m[2]) % modulus
        matrices.append("sqimatrix " + (compressed + determinant.to_bytes(25, "little")).hex())
        expected.append(oracle_matrix.hex())

    field = 3 * 2**324 - 1
    for number in [0, 1, field - 2, field - 1, field, field + 1, 2**328 - 1]:
        decoding.append("sqikey " + (number.to_bytes(41, "little") + bytes(42)).hex())
        decoding.append("sqikey " + (bytes(41) + number.to_bytes(41, "little") + bytes(1)).hex())

    rng = random.Random(83)
    encode = lambda x: x.to_bytes(25, "little")
    for i in range(1000):
        a, b, v, det = [rng.randrange(modulus) for _ in range(4)]
        det |= 1
        flags = i % 16
        if i % 2:
            a |= 1
            row = [a, b, v, ((det + b * v) * pow(a, -1, modulus)) % modulus]
        else:
            a &= ~1
            b |= 1
            row = [a, b, ((a * v - det) * pow(b, -1, modulus)) % modulus, v]
        sig = bytes(82) + encode(a) + encode(b) + encode(v) + bytes(16) + bytes([flags, 0, 0])
        decoding.append("sqisig " + sig.hex())
        matrices.append("sqimatrix " + (sig + encode(det)).hex())
        expected.append(b"".join(encode(x | (((flags >> j) & 1) << 196))
                                 for j, x in enumerate(row)).hex())

    compare(run(c, decoding), run(rust, decoding))
    compare(run(c, matrices), expected)
    compare(run(c, expanded_checks), expanded_expected)
    compare(run(c, policy), run(rust, policy))
    print(f"SQIsign: {len(policy)} relay-only hint and cosigner curve cases matched Rust.")

    print(f"SQIsign: {len(expanded_checks)} real signatures expanded byte-for-byte;")
    print(f"SQIsign: {len(decoding)} canonical encoding and {len(matrices)} matrix cases matched.")


if __name__ == "__main__":
    main()
