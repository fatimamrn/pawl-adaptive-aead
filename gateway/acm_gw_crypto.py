"""Keys and secure frames on the gateway side."""

import ctypes
import hashlib
import hmac
import os
from collections.abc import Callable

from cryptography.hazmat.primitives.ciphers.aead import AESCCM, ChaCha20Poly1305

KEY = {1: 16, 2: 16, 3: 16, 4: 16, 5: 32}
NONCE = {1: 16, 2: 16, 3: 13, 4: 13, 5: 12}
TAG = {1: 8, 2: 16, 3: 8, 4: 16, 5: 16}
RANK = {1: 1, 2: 2, 3: 1, 4: 2, 5: 3}
UP, DOWN = 0, 1
VERSION, HDR, WIN, W_EPS_MAX, SEQ_MAX = 1, 4, 64, 127, 0xFFFF
OK, EPARAM, EFORMAT, EEPOCH, EREPLAY, EAUTH, ECHECK, ESEQ, ECRYPTO = 0, 1, 2, 3, 4, 5, 6, 7, 8
NAMES = {
    OK: "OK",
    EPARAM: "EPARAM",
    EFORMAT: "EFORMAT",
    EEPOCH: "EEPOCH",
    EREPLAY: "EREPLAY",
    EAUTH: "EAUTH",
    ECHECK: "ECHECK",
    ESEQ: "ESEQ",
    ECRYPTO: "ECRYPTO",
}

_lib: ctypes.CDLL | None = None


def ascon_lib(path: str | None = None) -> ctypes.CDLL:
    global _lib
    if _lib is None:
        path = (
            path
            or os.environ.get("ACM_ASCON_LIB")
            or os.path.join(os.path.dirname(os.path.abspath(__file__)), "build", "libacm_ascon.so")
        )
        lib = ctypes.CDLL(path)
        sig: list[type[ctypes.c_char_p] | type[ctypes.c_size_t]] = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        lib.acm_ascon_encrypt.argtypes = sig
        lib.acm_ascon_decrypt.argtypes = sig
        lib.acm_ascon_encrypt.restype = lib.acm_ascon_decrypt.restype = ctypes.c_int
        _lib = lib
    return _lib


def ascon_encrypt(key: bytes, nonce: bytes, pt: bytes, ad: bytes, tag_len: int) -> bytes:
    c = ctypes.create_string_buffer(max(len(pt), 1))
    t = ctypes.create_string_buffer(16)
    if ascon_lib().acm_ascon_encrypt(c, t, tag_len, pt, len(pt), ad, len(ad), nonce, key) != 0:
        raise ValueError("ascon encrypt")
    return c.raw[: len(pt)] + t.raw[:tag_len]


def ascon_decrypt(key: bytes, nonce: bytes, body: bytes, ad: bytes, tag_len: int) -> bytes | None:
    n = len(body) - tag_len
    m = ctypes.create_string_buffer(max(n, 1))
    rc = ascon_lib().acm_ascon_decrypt(m, body[n:], tag_len, body[:n], n, ad, len(ad), nonce, key)
    return m.raw[:n] if rc == 0 else None


def extract(salt: bytes, ms: bytes) -> bytes:
    return hmac.new(salt, ms, hashlib.sha256).digest()


def expand(prk: bytes, info: bytes, n: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


def ratchet(prk: bytes) -> bytes:
    return expand(prk, b"acm-ratchet", 32)


def derive(prk: bytes, p: int, d: int) -> tuple[bytes, bytes]:
    return expand(prk, b"acm-key" + bytes([p, d]), KEY[p]), expand(
        prk, b"acm-iv" + bytes([p, d]), NONCE[p]
    )


def nonce(iv: bytes, id_s: bytes, seq: int) -> bytes:
    n = len(iv)
    raw = bytes([len(id_s)]) + id_s.rjust(n - 6, b"\x00") + seq.to_bytes(5, "big")
    return bytes(a ^ b for a, b in zip(raw, iv))


def aead_encrypt(p: int, key: bytes, nc: bytes, pt: bytes, ad: bytes) -> bytes:
    if p in (1, 2):
        return ascon_encrypt(key, nc, pt, ad, TAG[p])
    if p in (3, 4):
        return AESCCM(key, tag_length=TAG[p]).encrypt(nc, pt, ad)
    return ChaCha20Poly1305(key).encrypt(nc, pt, ad)


def aead_decrypt(p: int, key: bytes, nc: bytes, body: bytes, ad: bytes) -> bytes | None:
    if p in (1, 2):
        return ascon_decrypt(key, nc, body, ad, TAG[p])
    try:
        if p in (3, 4):
            return AESCCM(key, tag_length=TAG[p]).decrypt(nc, body, ad)
        return ChaCha20Poly1305(key).decrypt(nc, body, ad)
    except Exception:
        return None


def rmin(k: int, c: int, th: int) -> int:
    return 1 if (k == 0 and c == 0 and th == 0) else 2


def meta_fields(pt: bytes) -> tuple[int, int, int] | None:
    """(k, c, theta_used) of an uplink plaintext, or None if malformed (reserved bits, values > 2)."""
    if len(pt) < 1:
        return None
    m = pt[0]
    k, c, th = m >> 6, (m >> 4) & 3, (m >> 2) & 3
    if m & 3 or k > 2 or c > 2 or th > 2:
        return None
    return k, c, th


def floor_ok(p: int, pt: bytes) -> bool:
    f = meta_fields(pt)
    return f is not None and RANK[p] >= rmin(*f)


class Rx:
    """Receiver of one sender (id_s) and one direction; state changes only on success."""

    def __init__(self, prk: bytes, epoch: int, id_s: bytes, d: int, w_eps: int) -> None:
        assert 0 <= w_eps <= W_EPS_MAX
        self.prk, self.e, self.id_s, self.d, self.w_eps = prk, epoch, id_s, d, w_eps
        self.any, self.top, self.bitmap = False, 0, 0
        self.lo: int = -1  # restored lower limit of the window
        self.before_commit: Callable[[bytes, int, int], None] | None = (
            None  # hook(prk, epoch, seq)
        )

    def open(
        self, fr: bytes, check: Callable[[int, bytes], bool] | None = None
    ) -> tuple[int, int | None, int | None, int | None, bytes | None]:
        """returns (rc, profile, epoch, seq, plaintext)"""
        if len(fr) < HDR:
            return EFORMAT, None, None, None, None
        v, p = fr[0] >> 5, fr[0] & 31
        if v != VERSION or not 1 <= p <= 5 or len(fr) < HDR + TAG[p]:
            return EFORMAT, None, None, None, None
        dd = (fr[1] - self.e) % 256
        if dd > self.w_eps:
            return EEPOCH, p, None, None, None
        seq = int.from_bytes(fr[2:4], "big")
        if dd == 0 and self.any and seq <= self.top:
            off = self.top - seq
            if off >= WIN or (self.bitmap >> off) & 1:
                return EREPLAY, p, None, seq, None
        if dd == 0 and seq <= self.lo:
            return EREPLAY, p, None, seq, None
        prk = self.prk
        for _ in range(dd):
            prk = ratchet(prk)
        key, iv = derive(prk, p, self.d)
        pt = aead_decrypt(p, key, nonce(iv, self.id_s, seq), fr[HDR:], fr[:HDR] + self.id_s)
        if pt is None:
            return EAUTH, p, None, seq, None
        if check is not None and not check(p, pt):
            return ECHECK, p, None, seq, None
        if self.before_commit is not None:
            self.before_commit(prk, self.e + dd, seq)  # raises on a write error: nothing committed
        if dd:
            self.lo = -1
        if dd or not self.any:
            self.prk, self.e, self.any, self.top, self.bitmap = prk, self.e + dd, True, seq, 1
        elif seq > self.top:
            sh = seq - self.top
            self.bitmap = 1 if sh >= WIN else ((self.bitmap << sh) | 1) & ((1 << WIN) - 1)
            self.top = seq
        else:
            self.bitmap |= 1 << (self.top - seq)
        return OK, p, self.e, seq, pt


class Tx:
    """Sender of one direction; one sequence counter per epoch."""

    def __init__(self, id_s: bytes, d: int) -> None:
        self.id_s, self.d, self.e, self.seq = id_s, d, None, 0
        self.reserve: Callable[[int, int], None] | None = (
            None  # hook(epoch, seq) before seq is used
        )

    def seal(self, prk: bytes, epoch: int, p: int, pt: bytes) -> tuple[int, bytes | None]:
        if epoch != self.e:
            self.e, self.seq = epoch, 0
        if self.seq > SEQ_MAX:
            return ESEQ, None
        if self.reserve is not None:
            self.reserve(epoch, self.seq)  # raises on a write error: nothing sent
        key, iv = derive(prk, p, self.d)
        hdr = bytes([(VERSION << 5) | p, epoch & 0xFF]) + self.seq.to_bytes(2, "big")
        body = aead_encrypt(p, key, nonce(iv, self.id_s, self.seq), pt, hdr + self.id_s)
        self.seq += 1
        return OK, hdr + body
