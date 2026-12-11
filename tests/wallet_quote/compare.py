"""Run exact fee, size, change and dust cases against pinned Rust."""
import random
import subprocess
import sys


def fixture(amount, rate, fee, entries, version=1):
    values = [version, int(amount is not None), amount or 0, rate, fee, len(entries)]
    return " ".join(map(str, values + [x for row in entries for x in row]))


def coin(amount, height=1, tx=0, out=0, signer=0, version=1):
    return height, tx, out, signer, version, amount


def run(probe, cases):
    return subprocess.run([probe], input="\n".join(cases) + "\n", text=True,
                          capture_output=True, check=True, timeout=90).stdout.splitlines()


def main(c, rust):
    u64 = 2**64 - 1
    tests = [
        fixture(5000, 1, 0, [coin(100000)]),  # Normal change.
        fixture(5000, 1, 0, [coin(7999)]),  # Excess below dust.
        fixture(None, 0, 0, [coin(5000)]),  # Sweep under dust.
        fixture(None, u64, 0, [coin(100000)]),  # Fee multiplication overflows.
        fixture(5000, 1, u64, [coin(100000)]),  # Amount + fee overflows.
        fixture(5000, 1, 0, [coin(u64), coin(1, height=2)]),  # Sum overflows.
        fixture(5000, 1, 0, [coin(5000)]),  # Insufficient.
        fixture(5000, 1, 0, [coin(6000)], version=3),
        fixture(5000, 1, 0, [coin(6000, version=2)]),
        fixture(4999, 1, 0, [coin(6000)]),
        fixture(5000, 1, 0, [coin(0)]),
        fixture(5000, 1, 0, []),
        fixture(None, 1, 0, [coin(10000), coin(10000, height=2)]),  # Dedup witness.
        fixture(None, 1, 0, [coin(10000), coin(10000, height=2, signer=1)]),
        fixture(None, 1, 0, [coin(10000), coin(0, version=2)]),  # Keep first row.
        fixture(None, 2, 0, [coin(2**21 + 10, height=u64, tx=2**32 - 1, out=128)]),
        fixture(None, 1, 0, [coin(900000, height=i + 1) for i in range(1025)]),
    ]
    # 379 unique witnesses put the first output close to the size ceiling.
    dense = [coin(100000, height=i + 1, signer=i) for i in range(379)]
    dense_index = len(tests)
    tests += [fixture(amount, 1, 0, dense) for amount in
              (None, 1_000_000, 37_796_000, 37_799_000)]
    randomizer = random.Random(20261211)
    for _ in range(900):
        total = randomizer.randrange(1, 2**24)
        entries = [coin(total, height=randomizer.choice([1, 127, 128, 16_383, 16_384]),
                        tx=i, out=randomizer.choice([0, 127, 128]), signer=randomizer.randrange(4))
                   for i in range(randomizer.randrange(1, 11))]
        randomizer.shuffle(entries)
        if randomizer.randrange(4) == 0:
            entries += entries[:1]
        amount = randomizer.choice([None, 5000, 16_383, 16_384, 2**21,
                                    total * len(entries) - randomizer.randrange(10_000)])
        if amount is not None:
            amount = max(1, amount)
        tests.append(fixture(amount, randomizer.randrange(100), randomizer.randrange(3000),
                             entries, randomizer.choice([1, 2])))
    expected, got = run(rust, tests), run(c, tests)
    assert len(expected) == len(got) == len(tests), (len(expected), len(got))
    for i, (ref, result) in enumerate(zip(expected, got)):
        assert ref == result, (i, tests[i], ref, result)
    assert got[dense_index:dense_index + 4] == [
        "99972 99972 37800028 0 0 379 1", "error",
        "99972 104000 37796000 0 4028 379 1", "99972 101000 37799000 0 1028 379 1",
    ]
    assert any(row.endswith(" 2") for row in got)
    assert any(row == "error" for row in got)
    print(f"C and official Rust agree on {len(tests)} selected-coin wallet quotes.")


if __name__ == "__main__":
    main(*sys.argv[1:])
