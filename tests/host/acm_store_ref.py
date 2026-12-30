#!/usr/bin/env python3
"""Independent version of the key store code, written from the specification."""

import hashlib
import hmac
import struct
import sys
import zlib

PAGE, REC, SPP = 2048, 44, 2048 // 44
MS = bytes(range(32))
SALT = bytes(range(0xA0, 0xA8))


def chain(n: int) -> list[bytes]:
    prk = hmac.new(SALT, MS, hashlib.sha256).digest()
    out = [prk]
    for _ in range(n):
        prk = hmac.new(prk, b"acm-ratchet" + b"\x01", hashlib.sha256).digest()
        out.append(prk)
    return out


def decode(img: bytes) -> tuple[int, bytes] | None:
    best = None
    for page in range(len(img) // PAGE):
        for i in range(SPP):
            r = img[page * PAGE + i * REC : page * PAGE + (i + 1) * REC]
            (hdr,) = struct.unpack_from("<H", r, 0)
            (ep,) = struct.unpack_from("<I", r, 2)
            (crc,) = struct.unpack_from("<I", r, 38)
            (com,) = struct.unpack_from("<H", r, 42)
            if hdr == 0xAC01 and com == 0x5AC3 and crc == zlib.crc32(r[:38]):
                if best is None or ep > best[0]:
                    best = (ep, r[6:38])
    return best


def selftest() -> int:
    ok = zlib.crc32(b"123456789") == 0xCBF43926
    # one hand-built record must decode, and a one-bit change must not
    prk = chain(3)[3]
    body = struct.pack("<HI", 0xAC01, 3) + prk
    rec = body + struct.pack("<I", zlib.crc32(body)) + struct.pack("<H", 0x5AC3)
    img = bytearray(b"\xff" * 2 * PAGE)
    img[PAGE + 5 * REC : PAGE + 6 * REC] = rec
    ok &= decode(bytes(img)) == (3, prk)
    img[PAGE + 5 * REC + 10] ^= 1
    ok &= decode(bytes(img)) is None
    print(f'ACM_STORE_REF selftest {"PASS" if ok else "FAIL"}')
    return 0 if ok else 1


def compare(listing: str) -> int:
    ch = chain(4096)
    n = bad = noref = 0
    for ln in open(listing):
        f = ln.split()
        path, rc = f[0], int(f[1].split("=")[1])
        img = open(path, "rb").read()
        ref = decode(img)
        n += 1
        if ref is None:
            noref += 1
            good = rc == 2
        else:
            ep, prk = ref
            good = (
                rc == 0
                and len(f) == 4
                and int(f[2].split("=")[1]) == ep
                and f[3].split("=")[1] == prk.hex()
                and prk == ch[ep]
            )
        if not good:
            bad += 1
            if bad <= 10:
                print(f'MISMATCH {path}: C "{ln.strip()}" ref {ref and (ref[0], ref[1].hex())}')
    print(
        f"ACM_STORE_REF images={n} (no record: {noref}) mismatches={bad} -> "
        f'{"PASS" if bad == 0 and n > 0 else "FAIL"}'
    )
    return 0 if bad == 0 and n > 0 else 1


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "selftest":
        sys.exit(selftest())
    if len(sys.argv) == 3 and sys.argv[1] == "compare":
        sys.exit(compare(sys.argv[2]))
    print(__doc__)
    sys.exit(2)
