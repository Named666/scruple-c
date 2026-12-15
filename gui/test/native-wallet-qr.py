"""Decode all native QR matrices independently using local libzbar."""
import ctypes as C
from ctypes.util import find_library
import subprocess
import sys

binary, rust = sys.argv[1:3]
library = find_library("zbar")
assert library, "Install libzbar for the QR test (not needed at runtime)"
z = C.CDLL(library)
ptr, uint, ulong = C.c_void_p, C.c_uint, C.c_ulong


def signature(name, args, result):
    fun = getattr(z, "zbar_" + name)
    fun.argtypes, fun.restype = args, result
    return fun


scanner_create = signature("image_scanner_create", [], ptr)
scanner_destroy = signature("image_scanner_destroy", [ptr], None)
image_create = signature("image_create", [], ptr)
image_destroy = signature("image_destroy", [ptr], None)
image_format = signature("image_set_format", [ptr, ulong], None)
image_size = signature("image_set_size", [ptr, uint, uint], None)
image_data = signature("image_set_data", [ptr, ptr, ulong, ptr], None)
scan = signature("scan_image", [ptr, ptr], C.c_int)
first = signature("image_first_symbol", [ptr], ptr)
data = signature("symbol_get_data", [ptr], C.c_char_p)


def decode(pgm):
    magic, size, maxval, pixels = pgm.split(b"\n", 3)
    width, height = map(int, size.split())
    assert magic == b"P5" and maxval == b"255" and len(pixels) == width * height
    storage = C.create_string_buffer(pixels)
    scanner, image = scanner_create(), image_create()
    assert scanner and image
    try:
        image_format(image, int.from_bytes(b"Y800", "little"))
        image_size(image, width, height)
        image_data(image, storage, len(pixels), None)
        assert scan(scanner, image) == 1
        return data(first(image)).decode("ascii")
    finally:
        image_destroy(image)
        scanner_destroy(scanner)


subprocess.check_call([binary, "--cosign-rules"])
if len(sys.argv) > 3:
    cosign = subprocess.check_output([sys.argv[3]], text=True).splitlines()
    fits = [payload for payload in cosign if len(payload) <= 2953]
    assert fits and len(fits) < len(cosign)
    for payload in fits:
        assert decode(subprocess.check_output([binary, "--cosign", payload])) == payload
    print(f"{len(fits)} native phone QR matrices decoded to exact Rust v0.0.7 cosign codes.")
count = 0
for line in subprocess.check_output([rust], text=True).splitlines():
    network, legacy, bech32m = line.split()
    for style, expected in [("legacy", legacy), ("bech32m", bech32m)]:
        pgm = subprocess.check_output([binary, network, style, legacy, expected])
        assert decode(pgm) == expected
        count += 1
assert count == 12
print("Twelve native QR codes decoded to exact Rust v0.0.7 address strings.")
