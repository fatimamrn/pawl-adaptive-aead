#!/usr/bin/env python3
"""Independent version of the context code, written from the specification."""

import sys
from typing import Any

# --- RCP 2017 Chart 1 bands as (low, high, score); None = open bound
RR = [(None, 8, 3), (9, 11, 1), (12, 20, 0), (21, 24, 2), (25, None, 3)]
SPO2 = [(None, 91, 3), (92, 93, 2), (94, 95, 1), (96, None, 0)]
PULSE = [(None, 40, 3), (41, 50, 1), (51, 90, 0), (91, 110, 1), (111, 130, 2), (131, None, 3)]


def band(table: list[tuple[int | None, int | None, int]], v: int) -> int:
    hits = [s for lo, hi, s in table if (lo is None or v >= lo) and (hi is None or v <= hi)]
    assert len(hits) == 1, (table, v)
    return hits[0]


def level(a: int, b: int, c: int) -> int:
    # RCP 2017 Chart 2: >=7 high; 5-6 medium; a single 3 low-medium; 0-4 low
    total = a + b + c
    if total >= 7:
        return 2
    if total >= 5 or 3 in (a, b, c):
        return 1
    return 0


def median_low(xs: list[int]) -> int:
    s = sorted(xs)
    return s[(len(s) - 1) // 2]


CFG: dict[str, Any] = dict(
    win=31,
    h_c=300000,
    q_up=(192, 320, 512),
    q_down=(160, 256, 448),
    h_q=60000,
    h_th=120000,
    t_hb=10000,
    w_th=60000,
    n1=1,
    n2=3,
    ring=8,
)
E_INIT, E_RES, P_BASE, T_MIS = 700000000000, 20000000000, 86405800, 7200000


class Hyst:
    """Rise immediately; fall one level after >= hold at the current level."""

    def __init__(self, n: int, lvl: int, hold: int, t: int) -> None:
        self.n, self.lvl, self.hold, self.tc = n, lvl, hold, t

    def step(self, raw: int, lower: bool, t: int) -> str | None:
        raw = min(raw, self.n - 1)
        if raw > self.lvl:
            self.lvl, self.tc = raw, t
            return "up"
        if lower and self.lvl > 0 and t - self.tc >= self.hold:  # unwrapped time
            self.lvl, self.tc = self.lvl - 1, t
            return "down"
        return None


def replay(events: list[tuple[int, ...]]) -> list[str]:
    t = 0  # unwrapped time from trace start
    win: dict[str, list[int]] = {"rr": [], "sp": [], "pu": []}
    c_raw, etx, gw, hb_t, fails, t2 = 1, 0xFFFF, 0, None, [], 0
    c = Hyst(3, 1, CFG["h_c"], 0)
    q = Hyst(4, 3, CFG["h_q"], 0)
    th = Hyst(3, 1, CFG["h_th"], 0)
    dyn = 0
    out: list[str] = []
    for i, (dt, kind, a, b, cc) in enumerate(events):
        t += dt
        if kind == 0:
            for k, v in (("rr", a), ("sp", b), ("pu", cc)):
                win[k] = (win[k] + [v])[-CFG["win"] :]
            c_raw = level(
                band(RR, median_low(win["rr"])),
                band(SPO2, median_low(win["sp"])),
                band(PULSE, median_low(win["pu"])),
            )
        elif kind == 1:
            etx = a
        elif kind == 2:
            gw = min(a, 2)
            if b:
                hb_t = t
        elif kind == 3:
            fails = (fails + [t])[-CFG["ring"] :]
        elif kind == 4:
            dyn += a
        else:
            c_raw = min(a, 2)
        flags = 0
        if c.step(c_raw, c_raw < c.lvl, t) == "up":
            flags |= 1
        q_raw = sum(1 for u in CFG["q_up"] if etx > u)
        q_lower = q.lvl > 0 and etx <= CFG["q_down"][q.lvl - 1]
        if q.step(q_raw, q_lower, t) == "up":
            flags |= 2
        hb = 1 if hb_t is None or t - hb_t > 2 * CFG["t_hb"] else 0
        n = sum(1 for f in fails if t - f < CFG["w_th"])
        loc = 2 if n >= CFG["n2"] else (1 if n >= CFG["n1"] else 0)
        th_raw = max(gw, loc, hb)
        if th.step(th_raw, th_raw < th.lvl, t) == "up":
            flags |= 4
            if th.lvl == 2:
                t2 = 1
        e_nj = E_INIT - (P_BASE * t) // 1000 - dyn
        if t >= T_MIS:
            st, bud = 2, 0
        elif e_nj - E_RES <= 0:
            st, bud = 1, 0
        else:
            st, bud = 0, (e_nj - E_RES) * 1000 // (T_MIS - t)
        rep = 0xFFFF if q.lvl >= 3 else CFG["q_up"][q.lvl]
        out.append(
            f"{i} {t} c={c_raw}/{c.lvl} q={q_raw}/{q.lvl} rep={rep} th={th_raw}/{th.lvl} "
            f"gw={gw} loc={loc} hb={hb} f={flags} t2={t2} e={e_nj} dyn={dyn} st={st} "
            f"bud={bud}"
        )
    return out


def main(path: str) -> int:
    S, L, M, E, T = [], [], [], [], []
    for line in open(path):
        tag, rest = line.split(" ", 1)
        {"S": S, "L": L, "M": M, "E": E}.get(tag, T).append(
            line.rstrip("\n") if tag not in "SLME" else rest.split()
        )
    bad = 0
    for v, rr, sp, pu in S:
        v = int(v)
        if (int(rr), int(sp), int(pu)) != (band(RR, v), band(SPO2, v), band(PULSE, v)):
            bad += 1
    for a, b, c, lv in L:
        if level(int(a), int(b), int(c)) != int(lv):
            bad += 1
    hist: list[int] = []
    for s, m in M:
        hist = (hist + [int(s)])[-31:]
        if median_low(hist) != int(m):
            bad += 1
    ref = replay([tuple(int(x) for x in e) for e in E])
    if len(ref) != len(T):
        print(f"trace length differs: C {len(T)} ref {len(ref)}")
        bad += 1
    for k, (cl, rl) in enumerate(zip(T, ref)):
        if cl != rl:
            bad += 1
            if bad <= 5:
                print(f"line {k}:\n  C  : {cl}\n  ref: {rl}")
    print(
        f"ACM_CTX_DIFF scores={len(S)} levels={len(L)} medians={len(M)} trace={len(T)} "
        f"mismatches={bad} -> {'PASS' if bad == 0 else 'FAIL'}"
    )
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
