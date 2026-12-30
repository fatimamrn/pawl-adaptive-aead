#!/usr/bin/env python3
"""Build one table of vital signs per second from the BIDMC numerics."""

import csv
import math
import os
import sys

COLS = ["HR", "PULSE", "RESP", "SpO2"]


def read_record(path: str) -> tuple[list[int], dict[str, list[int | None]]]:
    with open(path, newline="") as f:
        rows = list(csv.reader(f))
    assert [h.strip() for h in rows[0]] == ["Time [s]"] + COLS, path
    t_orig, vals = [], {c: [] for c in COLS}
    for r in rows[1:]:
        t_orig.append(int(float(r[0])))
        for c, cell in zip(COLS, r[1:]):
            s = cell.strip()
            v = None if s == "" or s.lower() == "nan" or math.isnan(float(s)) else float(s)
            if v is not None:
                assert v.is_integer(), (path, c, s)
                v = int(v)
            vals[c].append(v)
    return t_orig, vals


def locf(seq: list[int | None]) -> tuple[list[int | None], int]:
    out, last, n = [], None, 0
    for v in seq:
        if v is None:
            if last is not None:
                n += 1
            out.append(last)
        else:
            last = v
            out.append(v)
    return out, n


def first_all_valid(*cols: list[int | None]) -> int | None:
    for k in range(len(cols[0])):
        if all(c[k] is not None for c in cols):
            return k
    return None


def main(datadir: str, outfile: str) -> int:
    summary: list[tuple[int, int, list[int], int | None, int | None, dict[str, int], int]] = []
    with open(outfile, "w", newline="") as fo:
        w = csv.writer(fo, lineterminator="\n")
        w.writerow(
            [
                "rec",
                "k",
                "t_orig",
                "rr",
                "spo2",
                "hr",
                "pulse",
                "push_hr",
                "push_ppg",
                "missing_rr",
                "missing_spo2",
                "missing_hr",
                "missing_pulse",
            ]
        )
        for i in range(1, 54):
            t_orig, v = read_record(
                os.path.join(datadir, "bidmc_csv", f"bidmc_{i:02d}_Numerics.csv")
            )
            n = len(t_orig)
            filled: dict[str, list[int | None]] = {}
            carried: dict[str, int] = {}
            for c in COLS:
                filled[c], carried[c] = locf(v[c])
            k0_hr = first_all_valid(filled["RESP"], filled["SpO2"], filled["HR"])
            k0_ppg = first_all_valid(filled["RESP"], filled["SpO2"], filled["PULSE"])
            offsets = sorted({t_orig[k] - k for k in range(n)})
            for k in range(n):

                def cell(c: str) -> int | str:
                    return "" if filled[c][k] is None else filled[c][k]

                w.writerow(
                    [
                        i,
                        k,
                        t_orig[k],
                        cell("RESP"),
                        cell("SpO2"),
                        cell("HR"),
                        cell("PULSE"),
                        int(k0_hr is not None and k >= k0_hr),
                        int(k0_ppg is not None and k >= k0_ppg),
                        int(v["RESP"][k] is None),
                        int(v["SpO2"][k] is None),
                        int(v["HR"][k] is None),
                        int(v["PULSE"][k] is None),
                    ]
                )
            summary.append(
                (i, n, offsets, k0_hr, k0_ppg, carried, sum(1 for x in v["RESP"] if x == 0))
            )
    print("rec rows time_offset k0_hr k0_ppg locf_hr locf_pulse locf_rr locf_spo2 rr_zero")
    tot_rows = 0
    for i, n, off, k0h, k0p, car, rz in summary:
        tot_rows += n
        print(
            f'{i:02d} {n} {off} {k0h} {k0p} {car["HR"]} {car["PULSE"]} {car["RESP"]} '
            f'{car["SpO2"]} {rz}'
        )
    off_rec = [i for i, _, off, *_ in summary if off != [0]]
    print(
        f"BIDMC_PREPARE records={len(summary)} rows={tot_rows} "
        f"records_time_offset={off_rec} "
        f"records_without_k0_hr={[s[0] for s in summary if s[3] is None]} "
        f"records_without_k0_ppg={[s[0] for s in summary if s[4] is None]} "
        f"rr_zero_samples={sum(s[6] for s in summary)}"
    )
    print("LOCF_TOTALS " + " ".join(f"{c}={sum(s[5][c] for s in summary)}" for c in COLS))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
