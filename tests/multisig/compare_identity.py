"""Compare canonical public descriptors and vault identity with Rust v0.0.7."""
import random
import subprocess
import sys


def fixtures():
    r = random.Random(0x58324D53)
    cases = [(2, 1, ["00" * 83])]
    for i in range(1000):
        n = r.randrange(1, 16)
        keys = [r.randbytes(83).hex() for _ in range(n)]
        threshold = r.randrange(1, n + 1)
        if not i % 7:
            keys = [key.upper() for key in keys]
        if not i % 11:
            keys.append(keys[0])
        if not i % 13:
            threshold = 0
        if not i % 17:
            threshold = n + 1
        if not i % 19:
            keys[0] = "zz" + keys[0][2:]
        cases.append((i % 3, threshold, keys))
    cases.extend([(3, 1, ["ab" * 83]), (0, 1, []), (1, 256, ["ab" * 83])])
    return cases


def compare(c, rust):
    cases = fixtures()
    payload = "".join(f"{net} {m} {len(keys)}" +
                      "".join(" " + key for key in keys) + "\n" for net, m, keys in cases)
    answers = [
        subprocess.run([program], input=payload, text=True, capture_output=True, check=True).stdout.splitlines()
        for program in (c, rust)
    ]
    assert all(len(a) == len(cases) for a in answers)
    for i, (actual, expected) in enumerate(zip(*answers)):
        assert actual == expected, (i, actual, expected)
    print(f"{len(cases)} public multisig identities matched Rust v0.0.7.")


if __name__ == "__main__":
    compare(*sys.argv[1:])
