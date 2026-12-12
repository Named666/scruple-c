"""Compare scruple-pool-v1 frame semantics with pinned Rust serde."""
import json
from pathlib import Path
import random
import subprocess
import sys

MAX = (1 << 64) - 1
BITS = 0x207FFFFF
NET = ((BITS & 0x7fffff) << (8 * ((BITS >> 24) - 3)))
HEADER = (bytes([1]) + bytes(64) + (1796256000).to_bytes(8, "little")
          + BITS.to_bytes(4, "little") + bytes(8)).hex()
SEED = "5a" * 32
BASE_JOB = dict(type="job", job_id="range-℈", height=12, header_hex=HEADER,
                seed_hash=SEED, share_difficulty=8, nonce_start=MAX-10, nonce_end=MAX)

MESSAGES = [
    dict(type="welcome", protocol="scruple-pool-v1", network="testnet", share_difficulty=MAX),
    dict(type="welcome", protocol="scruple-pool-v1", network="devnet", share_difficulty=5,
         pool_name="pøøl😀", fee_bps=65535, maturity=20, worker_id="id", min_payout_grains=100),
    dict(type="set_difficulty", share_difficulty=MAX),
    dict(type="share_ack", req_id=7, accepted=True),
    dict(type="share_ack", req_id=8, accepted=False, block_found=True, reason="stale ✅",
         share_difficulty=None, pending_grains=0, paid_grains=MAX, accepted_shares=4, rejected_shares=1),
    dict(type="pong", ts=7),
    dict(type="pong", ts=MAX, pool_hps=991, pending_grains=0, workers=1),
    dict(type="error", code="busy", message="Back off"),
    BASE_JOB,
    dict(BASE_JOB, network_target_bits=None, clean_jobs=True, share_target_hex=""),
]


def run(argv, lines):
    result = subprocess.check_output(argv, input="\n".join(lines) + "\n", text=True, timeout=45)
    return result.splitlines()


def main(c, r):
    messages = [json.dumps(m, ensure_ascii=bool(i % 2)) for i, m in enumerate(MESSAGES)]
    reject = [
        '{"type":"ping","ts":1}', '{"type":"error","code":"bad"}', '[]', '"job"',
        '{"type":"share_ack","req_id":2,"accepted":1}',
        '{"type":"pong","ts":18446744073709551616}',
        '{"type":"pong","ts":-1}', '{"type":"pong","ts":0.0}',
        '{"type":"pong","ts":null}', '{"type":"pong","ts":7,"ts":8}',
        '{"type":"pong","type":"welcome","ts":3}', '{"type":"po\\u0000ng","ts":0}',
        '{"type":"error","code":"\\ud800","message":"x"}',
        json.dumps(dict(MESSAGES[0], fee_bps=65536)),
        json.dumps(dict(MESSAGES[0], pool_name=None)),
        json.dumps(dict(BASE_JOB, network_target_bits=1 << 32)),
        json.dumps(dict(BASE_JOB, clean_jobs=None)),
    ]
    rng = random.Random(0xC99)
    for _ in range(170):
        example = dict(rng.choice(MESSAGES))
        keys = list(example)
        key = rng.choice(keys)
        if rng.randrange(2):
            del example[key]
        else:
            example[key] = rng.choice([None, True, -1, 1 << 64, "", "℈", {}, [], 0.5])
        messages.append(json.dumps(example, ensure_ascii=bool(rng.randrange(2))))
    cases = messages + reject
    left = [json.loads(line) for line in run([c], ["d" + line for line in cases])]
    right = [json.loads(line) for line in run([r, "server"], cases)]
    assert len(left) == len(right) == len(cases)
    for line, actual, expected in zip(cases, left, right):
        assert actual == expected, (line, actual, expected)
    assert all(value is None for value in right[-len(reject):])

    effective = f"{NET:064x}"
    admitted = [
        BASE_JOB, dict(BASE_JOB, share_target_hex="00" * 32, network_target_bits=BITS),
        dict(BASE_JOB, share_target_hex="\u2003" + effective.upper() + "\u00a0",
             header_hex="\u3000" + HEADER + "\n", seed_hash="  " + SEED + "\t"),
        dict(BASE_JOB, share_target_hex="\u202f\u0085"),
    ]
    denied = [
        dict(BASE_JOB, share_target_hex="ff" * 32), dict(BASE_JOB, job_id="\u2002\u0085 "),
        dict(BASE_JOB, network_target_bits=BITS ^ 1), dict(BASE_JOB, seed_hash="0g" * 32),
        dict(BASE_JOB, share_difficulty=0), dict(BASE_JOB, nonce_start=MAX, nonce_end=MAX-1),
        dict(BASE_JOB, header_hex=HEADER + "00"), dict(BASE_JOB, share_target_hex="\0"),
    ]
    assert run([c], ["j" + json.dumps(m) for m in admitted + denied]) == (
        [effective] * len(admitted) + ["null"] * len(denied))

    minimal = '{"type":"pong","ts":0,"extra":""}'
    bound = 256 * 1024
    exact = minimal[:-2] + "x" * (bound - len(minimal)) + minimal[-2:]
    larger = exact[:-2] + "x" + exact[-2:]
    limit_cases = [json.loads(line) for line in run([c], ["d" + exact, "d" + larger])]
    assert limit_cases == [dict(type="pong", ts=0), None]
    invalid_utf8 = b'd{"type":"error","code":"bad","message":"\xf0\x80\x80\x80"}\n'
    assert subprocess.check_output([c], input=invalid_utf8, timeout=10) == b"null\n"

    job = dict(BASE_JOB, job_id='A\0"🔧Z')
    emitted = run([c], ["H", "P", "S" + json.dumps(job)])
    accepted = [json.loads(line) for line in run([r, "client"], emitted)]
    assert accepted == [
        dict(type="hello", protocol="scruple-pool-v1", address="dxsl", worker='rig"\\\n🔧',
             agent="scruple/c", reported_hps=900),
        dict(type="ping", ts=MAX, reported_hps=0),
        dict(type="submit", req_id=5, job_id=job["job_id"], nonce=MAX, hash_hex="a5" * 32,
             reported_hps=900),
    ]
    print(f"Pool JSON: {len(cases)} server frames, {len(admitted)+len(denied)} work gates, 3 client frames passed.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: compare_json.py C_POOL_JSON_PROBE RUST_POOL_JSON_ORACLE")
    main(*map(lambda p: str(Path(p).resolve(strict=True)), sys.argv[1:]))
