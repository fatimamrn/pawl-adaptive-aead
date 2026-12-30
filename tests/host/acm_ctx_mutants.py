#!/usr/bin/env python3
"""Inject defects in the context code and check that the tests find them."""

import os
import subprocess
import sys

SRC = "firmware/modules/acm/acm_ctx.c"
MUTANTS = [
    ("M1 descent without hold", "&& (uint32_t)(now_ms - h->t_change_ms) >= h->hold_ms) {", ") {"),
    (
        "M2 two-level descent",
        "h->level--;                             /* one level only */",
        "h->level = (h->level >= 2u) ? (uint8_t)(h->level - 2u) : 0u;",
    ),
    (
        "M3 RR 21 scored 1",
        "if(v <= 24u) { return 2; }",
        "if(v <= 21u) { return 1; }\n  if(v <= 24u) { return 2; }",
    ),
    (
        "M4 q descent on up threshold",
        "(x->etx128 <= x->cfg.q_down[lq - 1u])",
        "(x->etx128 <= x->cfg.q_up[lq - 1u])",
    ),
    (
        "M5 energy remainder dropped",
        "acc = (uint64_t)b->p_base_nw * dt + b->rem;",
        "acc = (uint64_t)b->p_base_nw * dt;",
    ),
    (
        "M6 heartbeat >= 2 T_hb",
        "> 2u * x->cfg.t_hb_ms) ? 1u : 0u;",
        ">= 2u * x->cfg.t_hb_ms) ? 1u : 0u;",
    ),
    (
        "M7 wrap-unsafe hold test",
        "&& (uint32_t)(now_ms - h->t_change_ms) >= h->hold_ms) {",
        "&& now_ms >= h->t_change_ms + h->hold_ms) {",
    ),
    ("M8 upper median", "return s[(n - 1u) / 2u];", "return s[n / 2u];"),
    ("M9 high risk at sum 6", "if(sum >= 7u) { return 2; }", "if(sum >= 6u) { return 2; }"),
    (
        "M10 window end inclusive",
        "(uint32_t)(now_ms - x->loc_ring[i]) < x->cfg.w_theta_ms",
        "(uint32_t)(now_ms - x->loc_ring[i]) <= x->cfg.w_theta_ms",
    ),
    (
        "M11 escalation delayed",
        "if(raw_level > h->level) {               /* escalation: immediate */",
        "if(raw_level > h->level && (uint32_t)(now_ms - h->t_change_ms) >= h->hold_ms) {",
    ),
    ("M12 budget unit error", "*p_budget_nw = (num * 1000) /", "*p_budget_nw = (num) /"),
]


def main(outdir: str) -> int:
    src = open(SRC).read()
    killed = 0
    for name, old, new in MUTANTS:
        if src.count(old) != 1:
            print(f"{name}: pattern not found exactly once -> ERROR")
            return 2
        mpath = os.path.join(outdir, "mutant.c")
        exe = os.path.join(outdir, "mutant")
        with open(mpath, "w") as f:
            f.write(src.replace(old, new))
        build = subprocess.run(
            [
                "gcc",
                "-std=c99",
                "-O2",
                "-Ifirmware/modules/acm",
                mpath,
                "tests/host/acm_ctx_test.c",
                "-o",
                exe,
            ],
            capture_output=True,
            text=True,
        )
        if build.returncode != 0:
            print(f"{name}: build error -> ERROR")
            return 2
        run = subprocess.run([exe, "check"], capture_output=True, text=True)
        last = run.stdout.strip().splitlines()[-1] if run.stdout.strip() else ""
        ok = run.returncode != 0
        killed += ok
        print(f'{name:32s} {"killed" if ok else "SURVIVED"}  ({last})')
    print(
        f"ACM_CTX_MUTANTS killed={killed}/{len(MUTANTS)} -> "
        f'{"PASS" if killed == len(MUTANTS) else "FAIL"}'
    )
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
