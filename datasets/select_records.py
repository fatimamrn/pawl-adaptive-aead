#!/usr/bin/env python3
"""Select the records used on the testbed."""

import csv
import hashlib
import json
import random
import sys
from collections import defaultdict

SEED = 20261016
BIDMC_LEFT_OUT = (13, 23)
DRAW = (("S0", 3), ("S1", 3), ("S2", 2))
MIT_DRAW, MIT_BEFORE, MIT_AFTER = 4, 60, 240


def md5(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.md5(f.read()).hexdigest()


def per_second(path: str, rec_col: str, k_col: str, c_col: str) -> dict[int, list[int]]:
    # one list of levels per record, checked to be in second order with no gap
    out: dict[int, list[int]] = defaultdict(list)
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            rec, k = int(row[rec_col]), int(row[k_col])
            if k != len(out[rec]):
                raise SystemExit(f"{path}: record {rec}, second {k} out of order")
            out[rec].append(int(row[c_col]))
    return dict(out)


def stratum(levels: list[int]) -> tuple[str, int]:
    ones = sum(1 for c in levels if c == 1)
    if any(c not in (0, 1) for c in levels):
        raise SystemExit("a BIDMC level other than 0 or 1: the strata do not cover it")
    if ones == 0:
        return "S0", ones
    return ("S1" if 2 * ones < len(levels) else "S2"), ones


def first_onset(levels: list[int]) -> int | None:
    # first second t0 at c = 2 after a lower second, with room for the whole segment
    for t0 in range(1, len(levels)):
        if levels[t0] == 2 and levels[t0 - 1] < 2:
            if t0 >= MIT_BEFORE and t0 + MIT_AFTER <= len(levels):
                return t0
    return None


def main(news2_csv: str, mitdb_csv: str, out_json: str) -> int:
    rng = random.Random(SEED)
    bid = per_second(news2_csv, "rec", "k", "c_raw_hr")
    strata: dict[str, list[int]] = {"S0": [], "S1": [], "S2": []}
    share: dict[int, int] = {}
    for rec in sorted(bid):
        name, ones = stratum(bid[rec])
        share[rec] = ones
        if rec not in BIDMC_LEFT_OUT:
            strata[name].append(rec)
    print(f"INPUT news2={md5(news2_csv)} mitdb={md5(mitdb_csv)} seed={SEED}")
    print(f"BIDMC records={len(bid)} left_out={list(BIDMC_LEFT_OUT)}")
    chosen: dict[str, list[int]] = {}
    for name, k in DRAW:
        chosen[name] = sorted(rng.sample(strata[name], k))
        print(f"{name} n={len(strata[name])} list={strata[name]} -> {chosen[name]}")
    for name, _ in DRAW:
        for rec in chosen[name]:
            n = len(bid[rec])
            print(f"BIDMC bidmc_{rec:02d} {name} c1_seconds={share[rec]}/{n}")

    mit = per_second(mitdb_csv, "rec", "k", "c_raw")
    eligible = {rec: t0 for rec in sorted(mit) if (t0 := first_onset(mit[rec])) is not None}
    m_chosen = sorted(rng.sample(sorted(eligible), MIT_DRAW))
    print(f"MITDB records={len(mit)} eligible={len(eligible)} list={sorted(eligible)}")
    segs = []
    for rec in m_chosen:
        t0 = eligible[rec]
        lv = mit[rec][t0 - MIT_BEFORE : t0 + MIT_AFTER]
        segs.append(
            {"record": rec, "onset_s": t0, "start_s": t0 - MIT_BEFORE, "end_s": t0 + MIT_AFTER}
        )
        print(
            f"MITDB {rec} onset={t0} segment=[{t0 - MIT_BEFORE},{t0 + MIT_AFTER}) "
            f"c0={lv.count(0)} c1={lv.count(1)} c2={lv.count(2)}"
        )

    out = {
        "step": "5.1",
        "rule": __doc__,
        "seed": SEED,
        "inputs": {"news2_bidmc_c": md5(news2_csv), "mitdb_c": md5(mitdb_csv)},
        "bidmc": {"left_out": list(BIDMC_LEFT_OUT), "strata": strata, "selected": chosen},
        "mitdb": {"eligible": {str(r): t for r, t in eligible.items()}, "selected": segs},
    }
    with open(out_json, "w", newline="\n") as f:
        json.dump(out, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"OUT {out_json} md5={md5(out_json)}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
