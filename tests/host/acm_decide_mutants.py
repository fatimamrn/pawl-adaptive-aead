#!/usr/bin/env python3
"""Inject defects in the decision code and check that the tests find them."""

import os
import subprocess
import sys

MOD = "firmware/modules/acm/"
MUTANTS = [
    ("D1 floor ignores theta", MOD + "acm_policy.c", "(c == 0u && theta == 0u)", "(c == 0u)"),
    (
        "D2 capacity strict",
        MOD + "acm_decide.c",
        "* 1000u <= (uint64_t)c->cap_mcps",
        "* 1000u < (uint64_t)c->cap_mcps",
    ),
    (
        "D3 rank not maximised",
        MOD + "acm_decide.c",
        "|| d->item[i].rank > d->item[best].rank",
        "|| 0",
    ),
    (
        "D4 forced switch disabled",
        MOD + "acm_decide.c",
        "|| !acm_decide_in_f(d, d->cur, r_min, q_rep)) {",
        ") {",
    ),
    (
        "D5 dwell time ignored",
        MOD + "acm_decide.c",
        "&& (uint32_t)(now_ms - d->t_last_ms) >= d->cfg.t_dw_ms",
        "",
    ),
    (
        "D6 confirmation time ignored",
        MOD + "acm_decide.c",
        "(uint32_t)(now_ms - d->t_cand_ms) >= d->cfg.t_h_ms",
        "1",
    ),
    (
        "D7 delta ignored",
        MOD + "acm_decide.c",
        "* (int64_t)(1000u - d->cfg.delta_permille)",
        "* (int64_t)1000u",
    ),
    ("D8 PHY bytes omitted", MOD + "acm_decide.c", "* (int64_t)(L + 6u)", "* (int64_t)L"),
    (
        "D9 latency floor not ceil",
        MOD + "acm_decide.c",
        "d->cfg.t_sf_us + 127u) / 128u",
        "d->cfg.t_sf_us) / 128u",
    ),
    (
        "D10 fail-safe relaxes floor",
        MOD + "acm_decide.c",
        "      for(i = 0; i < d->ncfg; i++) {\n        if(!in_g(d, i, r_min)) {",
        "      for(i = 0; i < d->ncfg; i++) {\n        if(!in_g(d, i, 1)) {",
    ),
    (
        "D11 affordability floor",
        MOD + "acm_decide.c",
        "return (lhs + den - 1) / den;",
        "return lhs / den;",
    ),
    (
        "D12 cheapest becomes dearest",
        MOD + "acm_decide.c",
        "if(cheap == ACM_DEC_NONE || jl(d, i, cheap)) {",
        "if(cheap == ACM_DEC_NONE || jl(d, cheap, i)) {",
    ),
    (
        "D13 no-parent energy at ETX 1",
        MOD + "acm_decide.h",
        "#define ACM_DEC_Q_ENERGY_INF 512u",
        "#define ACM_DEC_Q_ENERGY_INF 128u",
    ),
    (
        "D14 over-budget rule (ii) removed",
        MOD + "acm_decide.c",
        "  if(!aff_c && aff_a) {\n    return 1;",
        "  if(0) {\n    return 1;",
    ),
    (
        "D15 q cache never refreshed",
        MOD + "acm_decide.c",
        "if(d->c_valid && d->c_q == q_rep) {",
        "if(d->c_valid) {",
    ),
    (
        "D16 cached deadline test dropped",
        MOD + "acm_decide.c",
        "d->c_d_ok[i] = (uint8_t)d_ok(d, i, q_rep);",
        "d->c_d_ok[i] = 1;",
    ),
]


def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True)


def main(profiles_c: str, outdir: str) -> int:
    killed = 0
    inc = os.path.dirname(os.path.abspath(profiles_c))
    for name, path, old, new in MUTANTS:
        src = open(path).read()
        if src.count(old) != 1:
            print(f"{name}: pattern not found exactly once -> ERROR")
            return 2
        mdir = os.path.join(outdir, "mut")
        os.makedirs(mdir, exist_ok=True)
        files: dict[str, str] = {}
        for f in (
            "acm_policy.c",
            "acm_decide.c",
            "acm_decide.h",
            "acm_policy.h",
            "acm_ctx.c",
            "acm_ctx.h",
        ):
            txt = open(MOD + f).read()
            if MOD + f == path:
                txt = txt.replace(old, new)
            files[f] = os.path.join(mdir, f)
            with open(files[f], "w") as fo:
                fo.write(txt)
        exe = os.path.join(mdir, "dt")
        b = run(
            [
                "gcc",
                "-std=c99",
                "-O2",
                "-I" + mdir,
                "-I" + inc,
                files["acm_ctx.c"],
                files["acm_policy.c"],
                files["acm_decide.c"],
                profiles_c,
                "tests/host/acm_decide_test.c",
                "-o",
                exe,
            ]
        )
        if b.returncode != 0:
            print(f"{name}: build error -> ERROR\n{b.stderr[:300]}")
            return 2
        why: list[str] = []
        if run([exe, "check"]).returncode != 0:
            why.append("check")
        tab = os.path.join(mdir, "tab.txt")
        with open(tab, "w") as fo:
            fo.write(run([exe, "table"]).stdout)
        if run(["python3", "tests/host/acm_decide_ref.py", profiles_c, "table", tab]).returncode:
            why.append("table")
        for seed in ("1", "2", "3", "4"):
            dp = os.path.join(mdir, f"d{seed}.txt")
            with open(dp, "w") as fo:
                fo.write(run([exe, "dump", seed]).stdout)
            if run(["python3", "tests/host/acm_decide_ref.py", profiles_c, "dump", dp]).returncode:
                why.append("dump" + seed)
        ok = bool(why)
        killed += ok
        print(f'{name:34s} {"killed" if ok else "SURVIVED"}  ({",".join(why) or "-"})')
    print(
        f"ACM_DECIDE_MUTANTS killed={killed}/{len(MUTANTS)} -> "
        f'{"PASS" if killed == len(MUTANTS) else "FAIL"}'
    )
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.exit(main(sys.argv[1], sys.argv[2]))
