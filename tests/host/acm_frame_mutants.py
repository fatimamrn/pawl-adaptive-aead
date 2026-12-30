#!/usr/bin/env python3
"""Inject defects in the secure frame code and check that the tests find them."""

import glob
import os
import subprocess
import sys

MOD = "firmware/modules/acm/"
MUTANTS = [
    ("F1 replay check removed", "if(d == 0u && r->any) {", "if(0) {"),
    (
        "F2 AAD without id_s",
        "memcpy(aad + ACM_FRAME_HDR, id_s, ACM_FRAME_ID_LEN);",
        "memset(aad + ACM_FRAME_HDR, 0, ACM_FRAME_ID_LEN);",
    ),
    ("F3 AAD without header", "memcpy(aad, hdr, ACM_FRAME_HDR);", "memset(aad, 0, ACM_FRAME_HDR);"),
    (
        "F4 seq high byte wrong",
        "out[2] = (uint8_t)(t->seq >> 8);",
        "out[2] = (uint8_t)(t->seq & 0xFFu);",
    ),
    ("F5 epoch window one too wide", "if(d > r->w_eps ||", "if(d > r->w_eps + 1u ||"),
    ("F6 caller check ignored", "if(check != NULL && check(p, pt, n, arg) != 0) {", "if(0) {"),
    ("F7 window shift off by one", "((r->bitmap << sh) | 1u)", "((r->bitmap << (sh - 1u)) | 1u)"),
    ("F8 window edge off by one", "if(off >= ACM_FRAME_WIN ||", "if(off > ACM_FRAME_WIN ||"),
    (
        "F9 epoch committed on a failed frame",
        "fail:                                         /* receiver state unchanged */\n",
        "fail:\n  if(d != 0u && rc == ACM_FRAME_EAUTH) {\n    r->ks = c;\n  }\n",
    ),
    ("F10 seq exhaustion not checked", "if(t->seq > ACM_FRAME_SEQ_MAX) {", "if(0) {"),
    (
        "F11 seq not restarted at a new epoch",
        "    t->seq = 0;\n    t->keyed = 1;",
        "    t->keyed = 1;",
    ),
    ("F12 version not checked", "(in[0] >> 5) != ACM_FRAME_VERSION || ", ""),
    ("F13 reserved meta bits ignored", "(m & 3u) != 0u || ", ""),
    (
        "F14 direction ignored by the receiver",
        "rc = slot_key(s, &c, p, r->dir);",
        "rc = slot_key(s, &c, p, 0u);",
    ),
    (
        "F15 receiver keys from the old epoch",
        "rc = slot_key(s, &c, p, r->dir);",
        "rc = slot_key(s, &r->ks, p, r->dir);",
    ),
    (
        "F16 sender keeps keys across epochs",
        "    acm_frame_tx_wipe(t);\n    t->epoch = ks->epoch;",
        "    t->epoch = ks->epoch;",
    ),
    (
        "F17 window not updated for older seq",
        "    r->bitmap |= (uint64_t)1u << (r->top - sq);",
        "    ;",
    ),
]


class Timeout:
    returncode = -9
    stdout = ""


def run(
    cmd: list[str], timeout: float | None = None, out: str | None = None
) -> subprocess.CompletedProcess[str] | Timeout:
    try:
        if out:
            with open(out, "w") as fh:
                return subprocess.run(
                    cmd, stdout=fh, stderr=subprocess.PIPE, text=True, timeout=timeout
                )
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return Timeout()


def main(objdir: str, outdir: str, cflags: list[str]) -> int:
    src = open(MOD + "acm_frame.c").read()
    mdir = os.path.join(outdir, "mut_frame")
    os.makedirs(mdir, exist_ok=True)
    objs = sorted(glob.glob(os.path.join(objdir, "*.o")))
    killed = 0
    for name, old, new in MUTANTS:
        if src.count(old) != 1:
            print(f"{name}: pattern not found exactly once -> ERROR")
            return 2
        mc = os.path.join(mdir, "acm_frame.c")
        open(mc, "w").write(src.replace(old, new))
        exe = os.path.join(mdir, "ft")
        b = run(
            ["gcc", "-std=c99", "-O2"]
            + cflags
            + [
                mc,
                MOD + "acm_kdf.c",
                MOD + "acm_profiles.c",
                MOD + "acm_policy.c",
                "tests/host/acm_frame_test.c",
            ]
            + objs
            + ["-o", exe]
        )
        if b.returncode != 0:
            print(f"{name}: build error -> ERROR\n{b.stderr[:400]}")
            return 2
        san = os.path.join(mdir, "ft_san")
        b = run(
            ["gcc", "-std=c99", "-g", "-O1", "-fsanitize=undefined", "-fno-sanitize-recover=all"]
            + cflags
            + [
                mc,
                MOD + "acm_kdf.c",
                MOD + "acm_profiles.c",
                MOD + "acm_policy.c",
                "tests/host/acm_frame_test.c",
            ]
            + objs
            + ["-o", san]
        )
        if b.returncode != 0:
            print(f"{name}: UBSan build error -> ERROR\n{b.stderr[:400]}")
            return 2
        why: list[str] = []
        if run([exe, "check"], timeout=120).returncode != 0:
            why.append("check")
        if run([san, "check"], timeout=300).returncode != 0:
            why.append("check-ubsan")
        v, s = os.path.join(mdir, "vec.txt"), os.path.join(mdir, "scn.txt")
        run([exe, "vectors"], timeout=120, out=v)
        if run([sys.executable, "tests/host/acm_frame_ref.py", "vectors", v]).returncode != 0:
            why.append("ref-vectors")
        run([exe, "scenario", "1"], timeout=120, out=s)
        if run([sys.executable, "tests/host/acm_frame_ref.py", "scenario", s]).returncode != 0:
            why.append("ref-scenario")
        ok = bool(why)
        killed += ok
        print(f'{name:42s} {"killed" if ok else "SURVIVED"}  ({",".join(why) or "-"})')
    print(
        f"ACM_FRAME_MUTANTS killed={killed}/{len(MUTANTS)} -> "
        f'{"PASS" if killed == len(MUTANTS) else "FAIL"}'
    )
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3:]))
