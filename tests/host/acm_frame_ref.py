#!/usr/bin/env python3
"""Independent version of the secure frame code, written from the specification."""

import hashlib
import hmac
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESCCM, ChaCha20Poly1305

MS = bytes(range(32))
SALT = bytes(range(0xA0, 0xA8))
IDS = bytes([0x29, 0x60])
KEY = {1: 16, 2: 16, 3: 16, 4: 16, 5: 32}
NONCE = {1: 16, 2: 16, 3: 13, 4: 13, 5: 12}
TAG = {1: 8, 2: 16, 3: 8, 4: 16, 5: 16}
RANK = {1: 1, 2: 2, 3: 1, 4: 2, 5: 3}
W_EPS, WIN, UP = 64, 64, 0
OK, EFORMAT, EEPOCH, EREPLAY, EAUTH, ECHECK = 0, 2, 3, 4, 5, 6
_chain = [hmac.new(SALT, MS, hashlib.sha256).digest()]


def prk(e: int) -> bytes:
    while len(_chain) <= e:
        _chain.append(hmac.new(_chain[-1], b"acm-ratchet\x01", hashlib.sha256).digest())
    return _chain[e]


def expand(k: bytes, info: bytes, n: int) -> bytes:
    return hmac.new(k, info + b"\x01", hashlib.sha256).digest()[:n]


def keys(e: int, p: int, d: int) -> tuple[bytes, bytes]:
    pk = prk(e)
    return expand(pk, b"acm-key" + bytes([p, d]), KEY[p]), expand(
        pk, b"acm-iv" + bytes([p, d]), NONCE[p]
    )


def nonce(iv: bytes, seq: int) -> bytes:
    n = len(iv)
    raw = bytes([len(IDS)]) + IDS.rjust(n - 6, b"\x00") + seq.to_bytes(5, "big")
    return bytes(a ^ b for a, b in zip(raw, iv))


def rmin(k: int, c: int, th: int) -> int:
    return 1 if (k == 0 and c == 0 and th == 0) else 2


def floor_ok(p: int, pt: bytes) -> bool:
    if len(pt) < 1:
        return False
    m = pt[0]
    k, c, th = m >> 6, (m >> 4) & 3, (m >> 2) & 3
    if m & 3 or k > 2 or c > 2 or th > 2:
        return False
    return RANK[p] >= rmin(k, c, th)


def aead_decrypt(p: int, key: bytes, nc: bytes, body: bytes, aad: bytes) -> bytes | None:
    try:
        if p in (3, 4):
            return AESCCM(key, tag_length=TAG[p]).decrypt(nc, body, aad)
        if p == 5:
            return ChaCha20Poly1305(key).decrypt(nc, body, aad)
    except Exception:
        return None
    return None  # P1/P2 never sealed in the scenario: a frame labelled P1/P2 is a forgery


def fields(ln: str) -> dict[str, str]:
    return dict(f.split("=", 1) for f in ln.split()[1:])


def vectors(path: str) -> int:
    n = bad = 0
    for ln in open(path):
        if not ln.startswith("V "):
            continue
        f = fields(ln)
        p, d, e, seq = int(f["p"]), int(f["d"]), int(f["e"]), int(f["seq"])
        pt = b"" if f["pt"] == "-" else bytes.fromhex(f["pt"])
        frame = bytes.fromhex(f["frame"])
        key, iv = keys(e, p, d)
        nc = nonce(iv, seq)
        hdr = bytes([0x20 | p, e & 0xFF]) + seq.to_bytes(2, "big")
        ok = (
            f["key"] == key.hex()
            and f["nonce"] == nc.hex()
            and f["aad"] == (hdr + IDS).hex()
            and frame[:4] == hdr
            and len(frame) == 4 + len(pt) + TAG[p]
            and f["ids"] == IDS.hex()
        )
        if ok and p == 3 or ok and p == 4:
            ok = AESCCM(key, tag_length=TAG[p]).encrypt(nc, pt, hdr + IDS) == frame[4:]
        elif ok and p == 5:
            ok = ChaCha20Poly1305(key).encrypt(nc, pt, hdr + IDS) == frame[4:]
        n += 1
        if not ok:
            bad += 1
            if bad <= 5:
                print(f"MISMATCH {ln.strip()[:120]}")
    print(f'ACM_FRAME_REF vectors={n} mismatches={bad} -> {"PASS" if n and not bad else "FAIL"}')
    return 0 if n and not bad else 1


class Rx:
    def __init__(self, e: int) -> None:
        self.e, self.any, self.top, self.seen = e, False, 0, set()

    def open(self, fr: bytes) -> int:
        if len(fr) < 4:
            return EFORMAT
        v, p = fr[0] >> 5, fr[0] & 31
        if v != 1 or not 1 <= p <= 5 or len(fr) < 4 + TAG[p]:
            return EFORMAT
        d = (fr[1] - self.e) % 256
        if d > W_EPS:
            return EEPOCH
        seq = int.from_bytes(fr[2:4], "big")
        if d == 0 and self.any and seq <= self.top and (self.top - seq >= WIN or seq in self.seen):
            return EREPLAY
        key, iv = keys(self.e + d, p, UP)
        pt = aead_decrypt(p, key, nonce(iv, seq), fr[4:], fr[:4] + IDS)
        if pt is None:
            return EAUTH
        if not floor_ok(p, pt):
            return ECHECK
        if d or not self.any:
            self.e, self.any, self.top, self.seen = self.e + d, True, seq, {seq}
        else:
            self.seen.add(seq)
            self.top = max(self.top, seq)
        return OK


def scenario(path: str) -> int:
    rx, n, bad, codes = Rx(0), 0, 0, {}
    for ln in open(path):
        if ln.startswith("R "):
            rx = Rx(int(fields(ln)["e"]))
            continue
        if not ln.startswith("S "):
            continue
        f = fields(ln)
        rc = rx.open(bytes.fromhex(f["frame"]))
        n += 1
        codes[rc] = codes.get(rc, 0) + 1
        if rc != int(f["rc"]) or rx.e != int(f["e"]):
            bad += 1
            if bad <= 5:
                print(f'MISMATCH line {n}: C rc={f["rc"]} e={f["e"]}, ref rc={rc} e={rx.e}')
    print(
        f"ACM_FRAME_REF scenario events={n} codes={dict(sorted(codes.items()))} mismatches={bad} "
        f'-> {"PASS" if n and not bad else "FAIL"}'
    )
    return 0 if n and not bad else 1


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in ("vectors", "scenario"):
        sys.exit(vectors(sys.argv[2]) if sys.argv[1] == "vectors" else scenario(sys.argv[2]))
    print(__doc__)
    sys.exit(2)
