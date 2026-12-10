"""Finite-field arithmetic against pinned Rust and a Python integer oracle."""
import random
import subprocess
import sys

P = 3 * 2**324 - 1
rng = random.Random(0x3243)


def wire(f):
    return b"".join(x.to_bytes(41, "little") for x in f)


def frame(mode, op, a, b):
    return mode + " " + (bytes([op]) + wire(a) + wire(b)).hex()


def square(z):
    a, b = z
    return ((a*a-b*b) % P, (2*a*b) % P)


def run(exe, cases):
    return subprocess.run([exe], input="\n".join(cases) + "\n", text=True,
                          capture_output=True, check=True, timeout=180).stdout.splitlines()


def main():
    c, rust = sys.argv[1:]
    cases, independent = [], []
    edge = [0, 1, 2, 3, 2**32, 2**64, 2**320, P//2, P-2, P-1, P, P+1, 2**328-1]
    for a in edge:
        for b in edge:
            for op in range(6):
                cases.append(frame("fp", op, [a], [b]))
    for _ in range(140):
        a, b = (rng.randrange(P) for _ in range(2))
        for op, result in [(1, a+b), (2, a-b), (3, a*b), (4, pow(a, P-2, P))]:
            independent.append((len(cases), wire([result % P]).hex()))
            cases.append(frame("fp", op, [a], [b]))
    two = [(0,0),(1,0),(0,1),(P-1,0),(0,P-1),(P-1,P-1),(P,1),(1,P)]
    for a in two:
        for b in two:
            for op in range(7):
                cases.append(frame("fp2", op, a, b))
    for _ in range(140):
        x, y, a, b = (rng.randrange(P) for _ in range(4))
        mul = ((x*a-y*b) % P, (x*b+y*a) % P)
        independent.append((len(cases), wire(mul).hex()))
        cases.append(frame("fp2", 3, (x,y), (a,b)))
        cases.extend(frame("fp2", op, (x,y), (a,b)) for op in [1,2,4,6])
        cases.append(frame("fp2", 5, square((x,y)), (a,b)))
        cases.append(frame("fp2", 5, (x,y), (a,b)))
    a, b = run(c, cases), run(rust, cases)
    assert len(a) == len(b) == len(cases)
    for i, (left, right) in enumerate(zip(a, b)):
        if left != right:
            raise SystemExit(f"field case {i}: {cases[i]}\nC: {left}\nRust: {right}")
    for i, expected in independent:
        assert a[i] == expected, i
    print(f"SQIsign field: {len(cases)} Rust cases matched ({len(independent)} independently checked).")


if __name__ == "__main__":
    main()
