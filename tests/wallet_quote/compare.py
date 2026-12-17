"""Run exact fee, size, change and dust cases against pinned Rust."""
import random
import subprocess
import sys


def fixture(amount, rate, fee, entries, version=1):
    values = [version, int(amount is not None), amount or 0, rate, fee, len(entries)]
    return " ".join(map(str, values + [x for row in entries for x in row]))


def coin(amount, height=1, tx=0, out=0, signer=0, version=1):
    return height, tx, out, signer, version, amount


def run(probe, cases, *args):
    return subprocess.run([probe, *args], input="\n".join(cases) + "\n", text=True,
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

    selections = tests + [
        # Once the first signature is paid a smaller same-address input wins.
        fixture(16000, 20, 0, [coin(15000, 3), coin(8000, 4), coin(12000, 2, signer=1)]),
        # Effective-value tie with different face values uses the larger coin.
        fixture(17000, 10, 0, [coin(16000, 3), coin(6000, 4), coin(8600, 2, signer=1)]),
        # Both individually marginal-negative at the first-input rate, but
        # together one signer makes the group economical.
        fixture(None, 100, 0, [coin(21000, 2), coin(15000, 1)]),
        fixture(5000, 100, 0, [coin(15500, 4), coin(15500, 3),
                                coin(17000, 2, signer=1), coin(17000, 1, signer=1)]),
        fixture(None, 100, 0, [coin(26500, 2, signer=1), coin(27000, 1)]),
        fixture(None, 100, 0, [coin(500, 2), coin(26500, 1)]),
        fixture(None, 2**64 - 1, 0, [coin(2**64 - 1, 1)]),
        fixture(None, 1, 0, [coin(0, 1), coin(100000, 1), coin(6000, 2)]),
        fixture(None, 1, 0, [coin(40000, i + 1) for i in range(1024)]),
        fixture(5_000, 1, 0, [coin(40000, i + 1) for i in range(1025)]),
    ]
    for _ in range(850):
        entries = [coin(randomizer.randrange(1, 35_000), i + 1, out=randomizer.randrange(2),
                        signer=randomizer.randrange(12)) for i in range(randomizer.randrange(4, 35))]
        randomizer.shuffle(entries)
        rate = randomizer.choice([1, 3, 25, 50, 100, 150, 255, 500])
        amount = randomizer.choice([None, 5000, 10_000, 90_000, 300_000])
        selections.append(fixture(amount, rate, randomizer.randrange(10_000), entries))
    expected, got = run(rust, selections, "select"), run(c, selections, "select")
    assert len(expected) == len(got) == len(selections)
    for i, (ref, result) in enumerate(zip(expected, got)):
        assert ref == result, (i, selections[i], ref, result)
    at = len(tests)
    assert got[at].split()[7:9] == ["3:0:0", "4:0:0"]
    assert got[at + 1].split()[7:9] == ["3:0:0", "2:0:0"]
    print(f"C and official Rust agree on {len(selections)} exact coin selections and quotes.")


if __name__ == "__main__":
    main(*sys.argv[1:])
