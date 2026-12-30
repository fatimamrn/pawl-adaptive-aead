#!/usr/bin/env python3
"""Inject defects in the key schedule code and check that the tests find them."""

import glob
import os
import subprocess
import sys

MOD = "firmware/modules/acm/"
MBED = "firmware/third_party/mbedtls"
MUTANTS = [
    ("K1 ratchet label", "'h', 'e', 't' };", "'h', 'e', 'x' };"),
    ("K2 direction ignored", "info[label_len + 1u] = d;", "info[label_len + 1u] = 0;"),
    ("K3 profile ignored", "info[label_len] = p;", "info[label_len] = 1;"),
    (
        "K4 seq byte order",
        "out[n - 2u] = (uint8_t)(seq >> 8);",
        "out[n - 2u] = (uint8_t)(seq & 0xFFu);",
    ),
    ("K5 S byte omitted", "out[0] = id_len;", "out[0] = 0;"),
    (
        "K6 id not right-aligned",
        "memcpy(&out[1u + idf - id_len], id_s, id_len);",
        "memcpy(&out[1u], id_s, id_len);",
    ),
    ("K7 epoch not incremented", "  k->epoch++;", "  ;"),
    (
        "K8 max_steps ignored",
        "if(target < k->epoch || target - k->epoch > max_steps) {",
        "if(target < k->epoch) {",
    ),
    ("K9 overflow check removed", "if(k->epoch == UINT32_MAX) {", "if(0) {"),
    (
        "K10 salt ignored",
        "mbedtls_hkdf_extract(md, salt, salt_len, ms, ms_len, k->prk)",
        "mbedtls_hkdf_extract(md, NULL, 0, ms, ms_len, k->prk)",
    ),
    ("K11 short master secret accepted", "ms_len < ACM_KDF_MS_MIN", "ms_len < 1u"),
    ("K12 IV length fixed to 12", "out->iv_len = pr->nonce_len;", "out->iv_len = 12u;"),
]


class Timeout:
    returncode = -9
    stdout = ""


def run(cmd: list[str], timeout: float | None = None) -> subprocess.CompletedProcess[str] | Timeout:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:  # e.g. a mutant that never reaches the target epoch
        return Timeout()


def main(objdir: str, outdir: str) -> int:
    src = open(MOD + "acm_kdf.c").read()
    mdir = os.path.join(outdir, "mut")
    os.makedirs(mdir, exist_ok=True)
    objs = sorted(glob.glob(os.path.join(objdir, "*.o")))
    killed = 0
    for name, old, new in MUTANTS:
        if src.count(old) != 1:
            print(f"{name}: pattern not found exactly once -> ERROR")
            return 2
        mc = os.path.join(mdir, "acm_kdf.c")
        open(mc, "w").write(src.replace(old, new))
        exe = os.path.join(mdir, "kt")
        b = run(
            [
                "gcc",
                "-std=c99",
                "-O2",
                "-I" + MBED + "/include",
                "-I" + MOD,
                '-DMBEDTLS_CONFIG_FILE="acm_mbedtls_config.h"',
                mc,
                MOD + "acm_profiles.c",
                "tests/host/acm_kdf_test.c",
            ]
            + objs
            + ["-o", exe]
        )
        if b.returncode != 0:
            print(f"{name}: build error -> ERROR\n{b.stderr[:300]}")
            return 2
        why: list[str] = []
        rc = run([exe, "check"], timeout=60).returncode
        if rc != 0:
            why.append("check" if rc != -9 else "check-timeout")
        dp = os.path.join(mdir, "dump.txt")
        r = run([exe, "dump"], timeout=60)
        open(dp, "w").write(r.stdout)
        if (
            r.returncode != 0
            or run(
                ["python3", "tests/host/acm_kdf_ref.py", MOD + "acm_profiles.c", "compare", dp]
            ).returncode
            != 0
        ):
            why.append("ref")
        ok = bool(why)
        killed += ok
        print(f'{name:34s} {"killed" if ok else "SURVIVED"}  ({",".join(why) or "-"})')
    print(
        f"ACM_KDF_MUTANTS killed={killed}/{len(MUTANTS)} -> "
        f'{"PASS" if killed == len(MUTANTS) else "FAIL"}'
    )
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.exit(main(sys.argv[1], sys.argv[2]))
