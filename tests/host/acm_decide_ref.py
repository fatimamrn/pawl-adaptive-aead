#!/usr/bin/env python3
"""Independent version of the decision code, written from the specification."""

import math
import re
import sys
from fractions import Fraction as Fr
from typing import Any

# test configuration (acm_decide_test.c wave_cfg): WAVE, BIDMC 125 Hz
F_HZ, S_K, H_APP, B_SET, DMAX_US = 125, 2, 6, (8, 16, 24, 32), 1000000
H_HDR = 41
E0_PJ = Fr(-689430000, 10)  # -68.943 uJ
EB_PJ = Fr(29918600, 10)  # 2.99186 uJ per byte
P_BASE_NW, P_FIX_NW = 86405800, 0
CAP_CPS = Fr(20000, 1000)  # 20 cells per second
T_SF_US, HOPS, F_CPU = 50000, 1, 72000000
T_H, T_DW, DELTA = 10000, 60000, Fr(50, 1000)
Q_INF, Q_ENERGY_INF = 0xFFFF, 512


def parse_profiles(path: str) -> list[dict[str, Any]]:
    txt = open(path).read()
    body = txt[txt.index("acm_profiles[5] = {") :]
    blocks = re.split(r"\{\s*/\*\s*P\d[^*]*\*/", body)[1:]
    profs = []
    for blk in blocks:
        nums = [int(x) for x in re.findall(r"-?\d+", re.sub(r"/\*.*?\*/", "", blk))]
        pid, rank, _key, _nonce, tag, overhead = nums[:6]
        e = nums[6:10]
        cyc_e = nums[11 : 11 + 81]
        assert len(cyc_e) == 81
        profs.append(dict(p=pid, rank=rank, tag=tag, overhead=overhead, e_e=e[0], cyc_e=cyc_e))
    assert [q["p"] for q in profs] == [1, 2, 3, 4, 5]
    return profs


def items(profs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for pr in profs:
        for b in B_SET:
            n = b * S_K + H_APP
            L = H_HDR + pr["overhead"] + n
            l_ok = L <= 127 and n <= 80
            ecpu = Fr(pr["cyc_e"][n] * pr["e_e"], 10) if l_ok else Fr(0)
            eframe = E0_PJ + EB_PJ * (L + 6)
            tcpu = math.ceil(Fr(pr["cyc_e"][n] * 10**6, F_CPU)) if l_ok else 0
            base = math.ceil(Fr((b - 1) * 10**6, F_HZ))
            cap_ok = Fr(F_HZ, b) <= CAP_CPS
            out.append(
                dict(
                    p=pr["p"],
                    b=b,
                    rank=pr["rank"],
                    n=n,
                    L=L,
                    l_ok=l_ok,
                    cap_ok=cap_ok,
                    ecpu=ecpu,
                    eframe=eframe,
                    tcpu=tcpu,
                    base=base,
                )
            )
    return out


def epkt(it: dict[str, Any], q: int) -> Fr:
    qe = Q_ENERGY_INF if q == Q_INF else q
    return it["ecpu"] + Fr(qe, 128) * it["eframe"]


def dlat(it: dict[str, Any], q: int) -> float:
    if q == Q_INF:
        return math.inf
    return it["base"] + it["tcpu"] + math.ceil(Fr(HOPS * q * T_SF_US, 128))


def J(it: dict[str, Any], q: int) -> Fr:
    return epkt(it, q) / (8 * it["b"] * S_K)


def in_g(it: dict[str, Any], rmin: int) -> bool:
    return it["rank"] >= rmin and it["l_ok"] and it["cap_ok"]


def in_f(it: dict[str, Any], rmin: int, q: int) -> bool:
    return in_g(it, rmin) and dlat(it, q) <= DMAX_US


def afford(it: dict[str, Any], q: int, ok: int, bud: int) -> bool:
    if not ok:
        return False
    pavg = P_BASE_NW + P_FIX_NW + Fr(F_HZ, it["b"]) * epkt(it, q) / 1000  # pJ * Hz = pW
    return pavg <= bud


class Decider:
    def __init__(self, its: list[dict[str, Any]]) -> None:
        self.its, self.cur, self.t_last, self.cand, self.t_cand = its, None, 0, None, 0

    def star(self, rmin: int, q: int, ok: int, bud: int) -> tuple[int | None, bool]:
        F = [i for i, it in enumerate(self.its) if in_f(it, rmin, q)]
        if not F:
            return None, True
        B = [i for i in F if afford(self.its[i], q, ok, bud)]
        if B:
            return min(B, key=lambda i: (-self.its[i]["rank"], J(self.its[i], q), i)), False
        return min(F, key=lambda i: (J(self.its[i], q), i)), True

    def improves(self, a: int, c: int, q: int, ok: int, bud: int) -> bool:
        if a == c:
            return False
        A, C = self.its[a], self.its[c]
        fa, fc = afford(A, q, ok, bud), afford(C, q, ok, bud)
        if A["rank"] > C["rank"] and fa:
            return True
        if not fc and fa:
            return True
        if (A["rank"] == C["rank"] or not fc) and J(A, q) <= (1 - DELTA) * J(C, q):
            return True
        return False

    def step(
        self, rmin: int, q: int, ok: int, bud: int, t: int
    ) -> tuple[int | None, int, int, int, int, int]:
        st, b_empty = self.star(rmin, q, ok, bud)
        sw, err = 0, 0
        if st is None:
            b_empty = True
            if self.cur is None or not in_g(self.its[self.cur], rmin):
                G = [i for i, it in enumerate(self.its) if in_g(it, rmin)]
                if not G:
                    err = 1
                else:
                    best = min(G, key=lambda i: (dlat(self.its[i], q), J(self.its[i], q), i))
                    sw = 1 if self.cur is None else 4
                    self.cur, self.t_last = best, t
            self.cand = None
            return self.cur, 255, sw, 1, 1, err
        if self.cur is None or not in_f(self.its[self.cur], rmin, q):
            sw = 1 if self.cur is None else 2
            self.cur, self.t_last, self.cand = st, t, None
            return self.cur, st, sw, 0, int(b_empty), 0
        if self.improves(st, self.cur, q, ok, bud):
            if self.cand != st:
                self.cand, self.t_cand = st, t
            if (t - self.t_cand) % 2**32 >= T_H and (t - self.t_last) % 2**32 >= T_DW:
                self.cur, self.t_last, self.cand, sw = st, t, None, 3
        else:
            self.cand = None
        return self.cur, st, sw, 0, int(b_empty), 0


def main(profiles_c: str, mode: str, path: str) -> int:
    its = items(parse_profiles(profiles_c))
    bad = 0
    if mode == "table":
        rows = [ln.split() for ln in open(path) if ln.startswith("CFG ")]
        for ln, it in zip(rows, its):
            kv = dict(x.split("=") for x in ln[2:])
            exp = dict(
                p=it["p"],
                b=it["b"],
                rank=it["rank"],
                n=it["n"],
                L=it["L"],
                l_ok=int(it["l_ok"]),
                cap_ok=int(it["cap_ok"]),
                ecpu=it["ecpu"] * 10,
                eframe=it["eframe"] * 10,
                e128_q1=epkt(it, 128) * 1280 if it["l_ok"] else 0,
                tcpu=it["tcpu"],
                base=it["base"],
                d_q1=dlat(it, 128) if it["l_ok"] else 0,
                d_q193=dlat(it, 193) if it["l_ok"] else 0,
            )
            for k, v in exp.items():
                if Fr(kv[k]) != Fr(v):
                    bad += 1
                    print(f"cfg {ln[1]} {k}: C {kv[k]} ref {v}")
        print(
            f"ACM_DECIDE_REF table rows={len(rows)} mismatches={bad} -> "
            f'{"PASS" if bad == 0 and len(rows) == 20 else "FAIL"}'
        )
        return 0 if bad == 0 and len(rows) == 20 else 1
    dec = Decider(its)
    n = 0
    for ln in open(path):
        if not ln.startswith("D "):
            continue
        f = ln.split()
        t, rmin, q, ok, bud = int(f[2]), int(f[3]), int(f[4]), int(f[5]), int(f[6])
        got = tuple(int(x) for x in f[8:14])
        ref = dec.step(rmin, q, ok, bud, t)
        ref = (255 if ref[0] is None else ref[0], 255 if ref[1] is None else ref[1]) + ref[2:]
        n += 1
        if got != ref:
            bad += 1
            if bad <= 5:
                print(f"step {f[1]}: C {got} ref {ref}")
    print(f'ACM_DECIDE_REF dump steps={n} mismatches={bad} -> {"PASS" if bad == 0 else "FAIL"}')
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3]))
