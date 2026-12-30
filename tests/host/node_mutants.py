#!/usr/bin/env python3
"""Inject defects in the node core and check that the test finds them."""

import glob
import os
import shutil
import subprocess
import sys

M = "firmware/modules/acm"
MUTANTS = [
    (
        "N1 epoch used without flash commit",
        "if(acm_kdf_ratchet(&n->ks) != ACM_KDF_OK || store_ready(n) != 0) {",
        "if(acm_kdf_ratchet(&n->ks) != ACM_KDF_OK) {",
    ),
    (
        "N2 boot ignores missing provisioning",
        "  if(rc == ACM_STORE_ENOREC) {\n    n->halted = 1;\n    return ACM_NODE_ENOPROV;",
        "  if(rc == ACM_STORE_ENOREC) {\n    rc = ACM_STORE_OK;",
    ),
    (
        "N3 sweep ignores the floor (both guards)",
        "            if(rank_of(ps) >= rmin) {\n              break;",
        "            if(rank_of(ps) >= 1u) {\n              break;",
        "          if(rank_of(ps) >= rmin && nmax > 0u) {",
        "          if(nmax > 0u) {",
    ),
    (
        "N4 no ratchet at escalation (theta 2 and the other rises)",
        "  if((th == 2u && n->prev_th < 2u)",
        "  if((th == 3u && n->prev_th < 2u)",
        "     || (n->cfg.esc_ratchet && (c > n->prev_c || th > n->prev_th))) {",
        "     || 0) {",
    ),
    (
        "N5 no ALARM frame",
        "  if(c == 2u && n->prev_c < 2u && !n->halted) {",
        "  if(c == 3u && n->prev_c < 2u && !n->halted) {",
    ),
    (
        "N6 downlink failure not counted",
        "    n->st.rx_fail++;\n    acm_ctx_on_local_failure(&n->ctx, now_ms);\n  }\n  return rc;",
        "    n->st.rx_fail++;\n  }\n  return rc;",
    ),
    (
        "N7 sweep ignores L <= 127",
        "          while(nmax > 0u && !l_ok(ps, nmax, n->cfg.dec.s_k)) {",
        "          while(nmax > 0u && 0) {",
    ),
    (
        "N8 boot epoch used before commit",
        "  if(rc != ACM_STORE_OK || store_ready(n) != 0) {",
        "  if(rc != ACM_STORE_OK) {",
    ),
    (
        "N9 no periodic key ratchet (N_rk)",
        "    if(used >= n->cfg.n_rk[rk_row(c, th)]) {",
        "    if(used >= 65536u) {",
    ),
    (
        "N10 ratchet only at theta 2 (escalation of c and theta 1 ignored)",
        "     || (n->cfg.esc_ratchet && (c > n->prev_c || th > n->prev_th))) {",
        "     || 0) {",
    ),
]


def main(objdir: str, work: str) -> int:
    src = open(os.path.join(M, "acm_node.c")).read()
    MB, AC = "firmware/third_party/mbedtls", "firmware/third_party/ascon-c"
    A = AC + "/crypto_aead/asconaead128/opt32"
    killed = 0
    for mut in MUTANTS:
        name, pairs = mut[0], list(zip(mut[1::2], mut[2::2]))
        text = src
        for old, new in pairs:
            if text.count(old) != 1:
                print(f"{name}: pattern not found exactly once -> ERROR")
                return 2
            text = text.replace(old, new)
        d = os.path.join(objdir, "mut_node")
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(M, d)
        with open(os.path.join(d, "acm_node.c"), "w") as h:
            h.write(text)
        exe = os.path.join(objdir, "node_sim_mut")
        mods = (
            "acm_node.c",
            "acm_ctx.c",
            "acm_policy.c",
            "acm_decide.c",
            "acm_baseline.c",
            "acm_profiles.c",
            "acm_kdf.c",
            "acm_frame.c",
            "acm_store.c",
        )
        cmd = (
            [
                "gcc",
                "-std=c99",
                "-O2",
                "-Wall",
                "-Wextra",
                "-pedantic",
                "-Wconversion",
                "-Wsign-conversion",
                "-Wshadow",
                "-Wno-unused-function",
                "-I" + MB + "/include",
                "-I" + d,
                "-I" + A,
                "-I" + AC + "/tests",
                "-Ifirmware/apps/node",
                "-Itests/host",
                '-DMBEDTLS_CONFIG_FILE="acm_mbedtls_config.h"',
            ]
            + [os.path.join(d, x) for x in mods]
            + [
                "firmware/apps/node/node-e0-cfg.c",
                "tests/host/node_sim.c",
                "tests/host/acm_flash_sim.c",
            ]
            + sorted(glob.glob(os.path.join(objdir, "objs", "*.o")))
            + ["-o", exe]
        )
        b = subprocess.run(cmd, capture_output=True, text=True)
        if b.returncode != 0:
            print(f"{name}: build failed -> ERROR\n{b.stderr[-400:]}")
            return 2
        r = subprocess.run(
            [sys.executable, "tests/host/node_e2e.py", exe, os.path.join(work, "mut")],
            capture_output=True,
            text=True,
            timeout=900,
        )
        ok = r.returncode != 0
        killed += ok
        first = next(
            (ln for ln in r.stdout.splitlines() if ln.startswith("FAIL")),
            r.stderr.strip()[-90:] or "-",
        )
        print(f'{name:38s} {"killed" if ok else "SURVIVED"}  ({first[:90]})')
    print(
        f'NODE_MUTANTS killed={killed}/{len(MUTANTS)} -> {"PASS" if killed == len(MUTANTS) else "FAIL"}'
    )
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
