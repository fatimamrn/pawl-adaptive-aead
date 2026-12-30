#!/usr/bin/env python3
"""Inject defects in the key store code and check that the tests find them."""

import glob
import os
import subprocess
import sys

MOD = "firmware/modules/acm/"
MBED = "firmware/third_party/mbedtls"
MUTANTS = [
    (
        "S1 old record not zeroed",
        "return scrub(s, old) == ACM_STORE_OK ? ACM_STORE_OK : ACM_STORE_ESCRUB;",
        "(void)old;\n  return ACM_STORE_OK;",
    ),
    (
        "S2 reservation larger than stored",
        "s->reserved = k->epoch + K;",
        "s->reserved = k->epoch + K + 1u;",
    ),
    (
        "S3 smallest epoch taken as live",
        "get32(r + OFF_EPOCH) > best_epoch",
        "get32(r + OFF_EPOCH) < best_epoch",
    ),
    ("S4 commit not checked", "get16(r + OFF_COMMIT) == ACM_STORE_COMMIT", "1"),
    ("S5 CRC not checked", "get32(r + OFF_CRC) == acm_store_crc32(r, OFF_CRC)", "1"),
    (
        "S6 live page not scrubbed at boot",
        "if(i != best && !slot_free(i) && scrub(s, i) != ACM_STORE_OK) {",
        "if(0) {",
    ),
    (
        "S7 stale pages not erased at boot",
        "if(i != page && !page_blank(i) && erase(s, i) != ACM_STORE_OK) {",
        "if(0) {",
    ),
    (
        "S8 dirty slot reused after a failure",
        "s->next = next_after(s->next);           /* slot",
        ";           /* slot",
    ),
    (
        "S9 K ratchet steps not done",
        "acm_kdf_advance(&c, k->epoch + K, K)",
        "acm_kdf_advance(&c, k->epoch, K)",
    ),
    ("S10 erase not gated by allow_erase", "if(!allow_erase) {", "if(0) {"),
    (
        "S11 reserved epoch used without a new record",
        "if(k->epoch < s->reserved) {",
        "if(k->epoch <= s->reserved) {",
    ),
    (
        "S12 provisioning without erase",
        "if(!page_blank(i) && erase(s, i) != ACM_STORE_OK) {\n      return ACM_STORE_EFLASH;",
        "if(0) {\n      return ACM_STORE_EFLASH;",
    ),
    ("S13 wrong CRC polynomial", "0xEDB88320u", "0x04C11DB7u"),
    (
        "S14 failed slot keeps its PRK",
        "(void)scrub(s, s->next);                 /* no PRK",
        ";                 /* no PRK",
    ),
]


class Timeout:
    returncode = -9
    stdout = ""


def run(cmd: list[str], timeout: float | None = None) -> subprocess.CompletedProcess[str] | Timeout:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return Timeout()


def main(objdir: str, outdir: str) -> int:
    src = open(MOD + "acm_store.c").read()
    mdir = os.path.join(outdir, "mut_store")
    os.makedirs(mdir, exist_ok=True)
    objs = sorted(glob.glob(os.path.join(objdir, "*.o")))
    killed = 0
    for name, old, new in MUTANTS:
        if src.count(old) != 1:
            print(f"{name}: pattern not found exactly once -> ERROR")
            return 2
        mc = os.path.join(mdir, "acm_store.c")
        open(mc, "w").write(src.replace(old, new))
        exe = os.path.join(mdir, "st")
        b = run(
            [
                "gcc",
                "-std=c99",
                "-O2",
                "-I" + MBED + "/include",
                "-I" + MOD,
                "-Itests/host",
                '-DMBEDTLS_CONFIG_FILE="acm_mbedtls_config.h"',
                mc,
                MOD + "acm_kdf.c",
                MOD + "acm_profiles.c",
                "tests/host/acm_flash_sim.c",
                "tests/host/acm_store_test.c",
            ]
            + objs
            + ["-o", exe]
        )
        if b.returncode != 0:
            print(f"{name}: build error -> ERROR\n{b.stderr[:300]}")
            return 2
        r = run([exe, "check", "5"], timeout=300)
        ok = r.returncode != 0
        first = next((ln for ln in r.stdout.splitlines() if ln.startswith("FAIL")), "-")
        killed += ok
        print(f'{name:46s} {"killed" if ok else "SURVIVED"}  ({first[:70]})')
    print(
        f"ACM_STORE_MUTANTS killed={killed}/{len(MUTANTS)} -> "
        f'{"PASS" if killed == len(MUTANTS) else "FAIL"}'
    )
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
