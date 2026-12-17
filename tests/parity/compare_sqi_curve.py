"""Compare the public-data Montgomery ladders with the official Rust paths."""
import random
import subprocess
import sys


def run(exe, cases):
    return subprocess.run([exe], input="\n".join(cases) + "\n", text=True,
                          capture_output=True, check=True, timeout=180).stdout.splitlines()


def main():
    c, rust = sys.argv[1:]
    bases = run(rust, [f"sqi_curve_fixture {i}" for i in range(1, 6)])
    rng = random.Random(0xC0F)
    cases = []
    for basis in bases:
        coords = bytes.fromhex(basis)
        cases.extend("sqi_curve " + (bytes([op]) + coords + bytes(24)).hex()
                     for op in [0, 1])
        for k in [0, 1, 2, 3, 17, 2**127, 2**128, 2**192 - 1,
                  *(rng.getrandbits(192) for _ in range(15))]:
            for op in [2, 3]:
                cases.append("sqi_curve " + (bytes([op]) + coords +
                                               k.to_bytes(24, "little")).hex())
    keys = run(rust, [f"sqi_key_fixture {i}" for i in range(1, 21)])
    for key in [bytes(83).hex(), *keys]:
        for degree in [2, 130, 198, 324]:
            cases.append(f"sqi_basis {key}{degree.to_bytes(2, 'little').hex()}")
    curves = len(cases)
    for key in [bytes(83).hex(), *keys[:4]]:
        for degree in [3, 16, 130, 198, 324]:
            for k in [0, 1, (1 << degree) - 1, rng.getrandbits(degree)]:
                cases.append(f"sqi_pairing {key}{degree.to_bytes(2, 'little').hex()}{k.to_bytes(41, 'little').hex()}")
    a, b = run(c, cases), run(rust, cases)
    assert len(a) == len(b) == len(cases)
    for i, (left, right) in enumerate(zip(a, b)):
        if left != right:
            raise SystemExit(f"curve case {i}: {cases[i]}\nC: {left}\nRust: {right}")
    print(f"SQIsign: {curves} curve/basis and {len(cases)-curves} pairing/discrete-log cases matched Rust.")


if __name__ == "__main__":
    main()
