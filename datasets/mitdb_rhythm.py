#!/usr/bin/env python3
"""Compute the clinical level of the MIT-BIH records from the rhythm annotations."""

import os
import sys
from typing import Any

sys.dont_write_bytecode = True
import wfdb  # noqa: E402

OFFICIAL = [
    "(AB",
    "(AFIB",
    "(AFL",
    "(B",
    "(BII",
    "(IVR",
    "(N",
    "(NOD",
    "(P",
    "(PREX",
    "(SBR",
    "(SVTA",
    "(T",
    "(VFL",
    "(VT",
]
C_OF = {r: 1 for r in OFFICIAL}
C_OF.update({"(N": 0, "(VT": 2, "(VFL": 2})
RHYTHM, FLWAV, VFON, VFOFF = 28, 31, 32, 33
SYM = {RHYTHM: "+", FLWAV: "!", VFON: "[", VFOFF: "]"}


def read_mit(path: str) -> list[list[Any]]:
    """list of [sample, code, aux_bytes_or_None, sub, chan, num] from an MIT annotation file"""
    d = open(path, "rb").read()
    i, t, chan, num, out = 0, 0, 0, 0, []
    while i + 1 < len(d):
        w = d[i] | (d[i + 1] << 8)
        i += 2
        a, n = w >> 10, w & 0x3FF
        if a == 0 and n == 0:
            break
        if a == 59:  # SKIP: PDP-11 long, high word first
            hi = d[i] | (d[i + 1] << 8)
            lo = d[i + 2] | (d[i + 3] << 8)
            v = (hi << 16) | lo
            t += v - (1 << 32) if v & 0x80000000 else v
            i += 4
        elif a == 63:  # AUX of the annotation just read
            out[-1][2] = d[i : i + n]
            i += n + (n & 1)
        elif a == 61:
            out[-1][3] = n
        elif a == 62:
            chan = n
            if out:
                out[-1][4] = n
        elif a == 60:
            num = n
            if out:
                out[-1][5] = n
        else:
            t += n
            out.append([t, a, None, 0, chan, num])
    return out


def classify(x: tuple[int, str, str | None], y: tuple[int, str | None, str | None]) -> str:
    if x[0] != y[0] or (y[1] is not None and x[1] != y[1]) or (x[1] in "+[]!" and y[1] is None):
        return "mismatch"
    wa, ya = x[2] or None, y[2] or None
    if wa == ya:
        return "ok"
    if wa is not None and (wa.rstrip("\x00") or None) == ya:
        return "nul"
    return "mismatch"


SELFTEST = [
    (((5, "+", "(N\x00"), (5, "+", "(N")), "nul"),
    (((5, "+", "(N"), (5, "+", "(N")), "ok"),
    (((5, "+", "(N"), (6, "+", "(N")), "mismatch"),
    (((5, "+", "(N\x00"), (5, "+", "(VT")), "mismatch"),
    (((5, "+", "(N\x00"), (5, "+", "(")), "mismatch"),
    (((5, "[", ""), (5, None, None)), "mismatch"),
    (((5, "N", ""), (5, None, None)), "ok"),
    (((5, "+", "(N"), (5, "[", None)), "mismatch"),
    (((5, "~", "U\x00"), (5, None, "U")), "nul"),
]


def aux_str(b: bytes | None) -> str | None:
    return None if b is None else b.rstrip(b"\x00").decode("ascii")


def record_c(
    rec: str, fs: int, nsamp: int, anns: list[tuple[int, int, str | None]]
) -> tuple[list[int], dict[str, Any]]:
    """per-second c_raw (list) and descriptive counts; anns = [(sample, code, aux)]"""
    nsec = -(-nsamp // fs)
    cmax: list[int | None] = [None] * nsec
    unknown, rhythm, vf, vf_ep, before = [], None, False, 0, None
    events = sorted(
        ((s, k, a) for s, k, a in anns if k in (RHYTHM, VFON, VFOFF)), key=lambda e: e[0]
    )

    def state_c() -> int:
        base = 1 if rhythm is None else C_OF.get(rhythm, 1)
        return 2 if vf else base

    def mark(s0: int, s1: int, c: int) -> None:  # samples [s0, s1) at level c
        if s1 <= s0:
            return
        for k in range(max(0, s0 // fs), min(nsec, (s1 - 1) // fs + 1)):
            cmax[k] = c if cmax[k] is None else max(cmax[k], c)

    cur = 0
    for s, k, a in events:
        s = min(max(s, 0), nsamp)
        mark(cur, s, state_c())  # [cur, s) under the state before the change
        cur = s
        if k == RHYTHM:
            if a not in C_OF:
                unknown.append(a)
            if rhythm is None:
                before = s
            rhythm = a
        elif k == VFON:
            if not vf:
                vf_ep += 1
            vf = True
        else:
            vf = False
    mark(cur, nsamp, state_c())
    c = [1 if x is None else x for x in cmax]
    return c, {
        "unknown": unknown,
        "vf_ep": vf_ep,
        "before_first_rhythm": before if before is not None else nsamp,
    }


def main(ddir: str, out_csv: str) -> int:
    bad = [(c, e, classify(*c)) for c, e in SELFTEST if classify(*c) != e]
    print(
        f'SELFTEST classify cases={len(SELFTEST)} failures={len(bad)} -> {"PASS" if not bad else "FAIL"}'
    )
    if bad:
        print(bad)
        return 1
    recs = [r.strip() for r in open(os.path.join(ddir, "RECORDS")) if r.strip()]
    mism, unk, fs_set, ns_set, rows, nul = 0, 0, set(), set(), [], {}
    tot = [0, 0, 0]
    alarms = recs_c2 = vf_total = 0
    rhythm_counts: dict[str | None, int] = {}
    for r in recs:
        p = os.path.join(ddir, r)
        h = wfdb.rdheader(p)
        hl = open(p + ".hea").readline().split()  # independent: first header line
        fs, nsamp = int(h.fs), int(h.sig_len)
        if int(float(hl[2].split("/")[0])) != fs or int(hl[3]) != nsamp:
            mism += 1
            print(f"MISMATCH header {r}: wfdb {fs}/{nsamp} line {hl}")
        fs_set.add(fs)
        ns_set.add(nsamp)
        a = wfdb.rdann(p, "atr")
        own = read_mit(p + ".atr")
        A = [(int(s), sym, (x or None)) for s, sym, x in zip(a.sample, a.symbol, a.aux_note)]
        B = [(s, SYM.get(k), aux_str(x)) for s, k, x, _, _, _ in own]
        if len(A) != len(B):
            mism += 1
            print(f"MISMATCH {r}: wfdb {len(A)} annotations, own reader {len(B)}")
        else:
            for x, y in zip(A, B):
                v = classify(x, y)
                if v == "nul":
                    nul[x[1]] = (
                        nul.get(x[1], 0) + 1
                    )  # wfdb keeps the NUL terminator stored in the file
                elif v != "ok":
                    mism += 1
                    if mism <= 10:
                        print(f"MISMATCH {r}: wfdb {x} own {y}")
        anns = [(s, k, aux_str(x)) for s, k, x, _, _, _ in own]
        for s, k, x in anns:
            if k == RHYTHM:
                rhythm_counts[x] = rhythm_counts.get(x, 0) + 1
        c, info = record_c(r, fs, nsamp, anns)
        unk += len(info["unknown"])
        for u in info["unknown"]:
            print(f"UNKNOWN rhythm string in {r}: {u!r}")
        vf_total += info["vf_ep"]
        n_al = sum(1 for k in range(len(c)) if c[k] == 2 and (k == 0 or c[k - 1] != 2))
        alarms += n_al
        recs_c2 += 1 if 2 in c else 0
        for v in range(3):
            tot[v] += c.count(v)
        print(
            f"REC {r} fs={fs} nsamp={nsamp} sec={len(c)} c0={c.count(0)} c1={c.count(1)} c2={c.count(2)} "
            f'alarm_onsets={n_al} vf_episodes={info["vf_ep"]} first_rhythm_sample={info["before_first_rhythm"]}'
        )
        rows += [f"{r},{k},{v}" for k, v in enumerate(c)]
    with open(out_csv, "w") as f:
        f.write("rec,k,c_raw\n" + "\n".join(rows) + "\n")
    n = sum(tot)
    print(
        f"AUX_NUL_TERMINATED total={sum(nul.values())} by_symbol="
        + " ".join(f"{k}:{v}" for k, v in sorted(nul.items()))
    )
    print("RHYTHM_STRINGS " + " ".join(f"{k}:{v}" for k, v in sorted(rhythm_counts.items())))
    print(
        f"SUMMARY records={len(recs)} fs={sorted(fs_set)} nsamp={sorted(ns_set)} seconds={n} "
        f"c0={tot[0]} c1={tot[1]} c2={tot[2]} ({100 * tot[0] / n:.1f} / {100 * tot[1] / n:.1f} / "
        f"{100 * tot[2] / n:.1f} %) alarm_onsets={alarms} records_with_c2={recs_c2} vf_episodes={vf_total}"
    )
    ok = mism == 0 and unk == 0
    print(
        f'MITDB_RHYTHM reader_mismatches={mism} unknown_rhythms={unk} -> {"PASS" if ok else "FAIL"}'
    )
    return 0 if ok else 1


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
