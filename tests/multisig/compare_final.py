"""Bounded xslms1:v inspection and exact canonical wire interoperability."""
import base64
from pathlib import Path
import subprocess
import sys

c, rust = (str(Path(p).resolve()) for p in sys.argv[1:])


def call(probe, *args, data=None):
    return subprocess.check_output([probe, *args], input=data, timeout=45)


def bytes_of(uri):
    return base64.urlsafe_b64decode(uri[9:] + b"===")[:-8]


def feed(rows):
    return b"\n".join(rows) + b"\n"


canonical = call(rust).splitlines()
assert len(canonical) == 12
legacy, rotating = map(bytes_of, (canonical[0], canonical[2]))
assert legacy[0] == 1 and rotating[0] == 2
header = 13 + legacy[12]
rot_header = 19 + rotating[12]
assert rotating[rot_header] <= 3
# Preserve the framing tag while testing semantic rejection.
retag = [
    legacy[:5], legacy + b"\x00", b"\x03" + legacy[1:],
    legacy[:1] + b"\x03" + legacy[2:],
    legacy[:10] + b"\x00" + legacy[11:],
    legacy[:11] + b"\x10" + legacy[12:],
    legacy[:12] + b"\x21" + legacy[13:],
    legacy[:header] + b"\xff" + legacy[header+1:],
    rotating[:rot_header-2] + b"\x00\x00" + rotating[rot_header:],
    rotating[:rot_header-2] + b"\xff\xff" + rotating[rot_header:],
    rotating[:-1],
]
# A valid layout with an invalid public curve passes the wire parser only.
start = header + 2 + legacy[header+1]
retag.append(legacy[:start] + b"\xff"*83)
assert len(retag[-1]) == len(legacy)

# Semantic guards across sorted and rotated keys, not just framing.
def chunks(raw, pos, members, active):
    rows = []
    for _ in range(members):
        data = pos + 2 + raw[pos+1]
        after = data + active * 83
        reserve = int.from_bytes(raw[after:after+2], "little")
        end = after + 2 + reserve * 83
        rows.append((pos, data, after, end))
        pos = end
    assert pos == len(raw)
    return rows


parts = chunks(rotating, rot_header, rotating[11], 2)
(a_start, a_key, _, a_end), (b_start, b_key, _, b_end), *_ = parts
retag.append(rotating[:a_start] + rotating[b_start:b_end] + rotating[a_start:a_end] + rotating[b_end:])
retag.append(rotating[:b_key+83] + rotating[a_key+83:a_key+166] + rotating[b_key+166:])
signed = call(rust, "tag", data=feed([row.hex().encode() for row in retag])).splitlines()
rows = canonical + signed
for frame in canonical:
    rows.extend((b"XSLMS1:V:" + frame[9:], frame + b"=", b" " + frame, frame[:-2] + b"??"))
data = feed(rows)
assert call(c, data=data) == call(rust, "parse", data=data)
reference = call(rust, "inspect", data=data)
assert call(c, "inspect", data=data) == reference
assert all(line != b"invalid" for line in reference.splitlines()[:12])
assert reference.splitlines()[12:12 + len(signed)] == [b"invalid"] * len(signed)
# In a one-member vault, repeated public bytes across indices are allowed;
# test the storage limit without running 20,000 curve checks.
max_pool = b"\x02" + legacy[1:header] + bytes(4) + (20_000).to_bytes(2, "little") + \
           legacy[header:] + legacy[start:] * 19_999 + bytes(2)
assert len(max_pool) < 2_000_000
oversize = max_pool[:header + 4] + (20_001).to_bytes(2, "little") + max_pool[header + 6:]
limits = call(rust, "tag", data=feed([max_pool.hex().encode(), oversize.hex().encode()])).splitlines()
expected = feed([limits[0], b"invalid"])
assert call(rust, "parse", data=feed(limits)) == expected
assert call(c, data=feed(limits)) == expected
print(f"Rust v0.0.7 final-vault codec and curve review matched in {len(rows)} cases, plus two pool-size bounds.")
