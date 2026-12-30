#!/usr/bin/env python3
"""Attack every captured uplink frame with the gateway code (scenarios A1 and A2)."""

import argparse
import json
import os
import sys
from collections import Counter
from multiprocessing import Pool

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "gateway"))
import acm_gw_crypto as C  # noqa: E402
from acm_gateway import parse_uplink  # noqa: E402

W = 64  # epochs accepted in advance


def attack(job):
    # one epoch of one node: list of genuine frames with their chaining key
    prk, epoch, id_s, frames = job
    n = Counter()

    def rx(e=epoch):
        return C.Rx(prk, e, id_s, C.UP, W)

    for fr in frames:
        r = rx()
        n["genuine", C.NAMES[r.open(fr, C.floor_ok)[0]]] += 1
        n["same frame again", C.NAMES[r.open(fr, C.floor_ok)[0]]] += 1
        n["old epoch", C.NAMES[rx((epoch + W + 1) & 0xFF).open(fr, C.floor_ok)[0]]] += 1
        head = C.VERSION << 5
        swap = bytes([head | (fr[0] & 31) % 5 + 1]) + fr[1:]
        n["other profile", C.NAMES[rx().open(swap, C.floor_ok)[0]]] += 1
        bad = bytes([head | 6]) + fr[1:]
        n["unknown profile", C.NAMES[rx().open(bad, C.floor_ok)[0]]] += 1
        flip = bytearray(fr)
        flip[C.HDR] ^= 1
        n["one bit changed", C.NAMES[rx().open(bytes(flip), C.floor_ok)[0]]] += 1
    return id_s.hex(), n


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("cfg")
    ap.add_argument("log")
    a = ap.parse_args()
    keys = {}
    for v in json.load(open(a.cfg)).values():
        keys[bytes.fromhex(v["id_s"])] = C.extract(bytes.fromhex(v["salt"]), bytes.fromhex(v["ms"]))
    series = {}
    with open(a.log, errors="replace") as f:
        for line in f:
            i = line.find("GW U ")
            r = parse_uplink(line[i:].strip()) if i >= 0 else None
            if r is not None and r[0] in keys:
                series.setdefault(r[0], []).append(r[2])
    jobs = []
    for id_s, frames in series.items():
        prk, epoch, part = keys[id_s], 0, []
        for fr in frames:
            step = (fr[1] - epoch) & 0xFF
            if step:
                jobs += [(prk, epoch & 0xFF, id_s, part[i : i + 500]) for i in range(0, len(part), 500)]
                part = []
                for _ in range(step):
                    prk = C.ratchet(prk)
                epoch += step
            part.append(fr)
        jobs += [(prk, epoch & 0xFF, id_s, part[i : i + 500]) for i in range(0, len(part), 500)]
    total = {}
    with Pool(max(1, (os.cpu_count() or 2) - 2)) as p:
        for name, n in p.imap_unordered(attack, jobs):
            total.setdefault(name, Counter()).update(n)
    accepted = 0
    print("node,form,result,frames")
    for name in sorted(total):
        for (form, res), k in sorted(total[name].items()):
            print(f"{name},{form},{res},{k}")
            accepted += k if form != "genuine" and res == "OK" else 0
    print(f"accepted attack frames: {accepted}", file=sys.stderr)
    return accepted != 0


if __name__ == "__main__":
    sys.exit(main())
