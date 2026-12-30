#!/usr/bin/env python3
"""Independent version of the key schedule code, written from the specification."""

import hashlib
import hmac
import re
import sys

HLEN = 32
MS = bytes(range(32))
SALT = bytes(range(0xA0, 0xA8))
ID_S = bytes([0x29, 0x60])
SEQS = (0, 1, 0x1234, 0xFFFF)
EPOCHS = 41


def extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = bytes(HLEN)  # RFC 5869 2.2: HashLen zeros
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def expand(prk: bytes, info: bytes, length: int) -> bytes:
    assert length <= 255 * HLEN
    t, okm, n = b"", b"", 1
    while len(okm) < length:  # T(n) = HMAC(PRK, T(n-1) | info | n)
        t = hmac.new(prk, t + info + bytes([n]), hashlib.sha256).digest()
        okm += t
        n += 1
    return okm[:length]


def profiles(path: str) -> dict[int, tuple[int, int]]:
    txt = open(path).read()
    body = txt[txt.index("acm_profiles[5] = {") :]
    blocks = re.split(r"\{\s*/\*\s*P\d[^*]*\*/", body)[1:]
    out = {}
    for blk in blocks:
        nums = [int(x) for x in re.findall(r"-?\d+", re.sub(r"/\*.*?\*/", "", blk))]
        out[nums[0]] = (nums[2], nums[3])  # key_len, nonce_len
    assert sorted(out) == [1, 2, 3, 4, 5]
    return out


def nonce(iv: bytes, id_s: bytes, seq: int) -> bytes:
    n = len(iv)
    assert len(id_s) <= n - 6
    pad = bytes([len(id_s)]) + bytes(n - 6 - len(id_s)) + id_s + seq.to_bytes(5, "big")
    return bytes(a ^ b for a, b in zip(pad, iv))


def vectors(path: str) -> list[str]:
    prof = profiles(path)
    prk = extract(SALT, MS)
    lines = []
    for e in range(EPOCHS):
        lines.append(f"E {e} prk={prk.hex()}")
        for p in range(1, 6):
            kl, nl = prof[p]
            for d in (0, 1):
                key = expand(prk, b"acm-key" + bytes([p, d]), kl)
                iv = expand(prk, b"acm-iv" + bytes([p, d]), nl)
                lines.append(f"K {e} {p} {d} key={key.hex()} iv={iv.hex()}")
                for s in SEQS:
                    lines.append(f"N {e} {p} {d} {s} nonce={nonce(iv, ID_S, s).hex()}")
        prk = expand(prk, b"acm-ratchet", HLEN)
    return lines


def selftest() -> bool:
    ok = True
    cases = [  # RFC 5869 Appendix A, test cases 1-3 (as in Mbed TLS tests/suites/test_suite_hkdf.data)
        (
            bytes([0x0B] * 22),
            bytes(range(13)),
            bytes(range(0xF0, 0xFA)),
            42,
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        ),
        (
            bytes(range(0x00, 0x50)),
            bytes(range(0x60, 0xB0)),
            bytes(range(0xB0, 0x100)),
            82,
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41"
            "c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
        ),
        (
            bytes([0x0B] * 22),
            b"",
            b"",
            42,
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        ),
    ]
    for i, (ikm, salt, info, ln, prk_hex, okm_hex) in enumerate(cases, 1):
        prk = extract(salt, ikm)
        okm = expand(prk, info, ln)
        good = prk.hex() == prk_hex and okm.hex() == okm_hex
        ok &= good
        print(f'REF RFC5869 TC{i} {"PASS" if good else "FAIL"}')
    return ok


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[2] == "selftest":
        return 0 if selftest() else 1
    if len(argv) == 4 and argv[2] == "dump":
        open(argv[3], "w").write("\n".join(vectors(argv[1])) + "\n")
        return 0
    if len(argv) == 4 and argv[2] == "compare":
        ref = vectors(argv[1])
        got = open(argv[3]).read().splitlines()
        mism = sum(1 for a, b in zip(ref, got) if a != b) + abs(len(ref) - len(got))
        print(
            f"ACM_KDF_REF lines={len(ref)} got={len(got)} mismatches={mism} -> "
            f'{"PASS" if mism == 0 else "FAIL"}'
        )
        return 0 if mism == 0 else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
