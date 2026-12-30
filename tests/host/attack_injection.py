#!/usr/bin/env python3
"""Forged frames against the deployed node code and the gateway code, on the host."""

import csv
import os
import random
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "gateway"))
import acm_gateway as G  # noqa: E402

BOOT, WARMUP, WINDOW = 41570, 360000, 479990  # ms, as in the testbed run
MS, SALT, IDS = bytes(range(32)), bytes(range(0xA0, 0xA8)), bytes([0xB5, 0x68])
CASES = [("none", 0.0), ("A3", 0.5), ("A5", 0.1), ("A5", 0.5), ("A5", 2.0), ("A6", 10.0)]


def forged_down(rng, epoch, seq):
    # valid header and length, random body and tag
    return bytes([0x25, epoch & 255]) + seq.to_bytes(2, "big") + rng.randbytes(20)


def forged_up(rng, epoch, seq):
    # claims the weakest profile P1
    return bytes([0x21, epoch & 255]) + seq.to_bytes(2, "big") + rng.randbytes(70)


def run(exe, attack, rate, seed):
    rng = random.Random(seed)
    p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def ask(cmd):
        p.stdin.write(cmd + "\n")
        p.stdin.flush()
        return p.stdout.readline().split()

    gw = G.NodeGw("node", IDS, MS, SALT)
    r = ask(f"B {BOOT}")
    assert r[1] == "0", r
    due = int(r[3]) + 10  # the node wakes one clock tick after a frame is due
    start, end = BOOT + WARMUP + 10, BOOT + WARMUP + 10 + WINDOW
    next_gw, mission, first = BOOT + 6500, False, None
    sent = accepted = rejected_genuine = 0
    ranks, next_atk = [], start + (rng.randrange(int(1000 / rate)) if rate else 10**9)
    t = BOOT
    while True:
        t = max(t, min(due, next_gw, next_atk, end if mission else start))
        t = -(-t // 10) * 10  # 10 ms clock of the node
        if t >= end:
            break
        if not mission and t >= start:
            assert ask(f"M {t} {end - t}")[1] == "0"
            mission, first = True, ask("S")
        if t >= due:
            p.stdin.write(f"T {t}\n")
            p.stdin.flush()
            while (ln := p.stdout.readline().split())[0] != "K":
                rec = gw.uplink(t / 1000, bytes.fromhex(ln[7]), t // 10 + 1)
                rejected_genuine += rec["rc"] != "OK"
                if mission and ln[1] == "0":
                    ranks.append(int(ln[2]))
            due = int(ln[1]) + 10
        if t >= next_atk:
            sent += 1
            if attack == "A5":
                rc = gw.uplink(t / 1000, forged_up(rng, gw.rx.e, 60000 + sent % 5000), t // 10)["rc"]
                accepted += rc == "OK"
            else:
                rc = ask(f"D {t} 1 {forged_down(rng, gw.rx.e, 60000 + sent % 5000).hex()}")[1]
                accepted += rc == "0"
            next_atk += round(1000 / rate)
        if t >= next_gw:
            for _, _, fr in gw.tick(t / 1000):
                rejected_genuine += ask(f"D {t} 0 {fr.hex()}")[1] != "0"
            next_gw += 1000
    a = {k: int(v) for k, v in (x.split("=") for x in first[1:])}
    b = {k: int(v) for k, v in (x.split("=") for x in ask("S")[1:])}
    p.stdin.close()
    p.wait()
    d = {k: b[k] - a[k] for k in b}
    return {
        "attack": attack, "rate_fps": rate, "seed": seed, "forged": sent, "accepted": accepted,
        "genuine_rejected": rejected_genuine, "wave": d["wave"], "below_floor": b["viol"],
        "switches": d["sw"], "ratchets": d["epochs"], "theta_end": b["th"],
        "profiles": "/".join(f"P{q}" for q in sorted(set(ranks))),
        "e_dyn_mJ": d["e_dyn"] / 1e6, "e_rx_forged_mJ": b["e_rx_attack"] / 1e6,
    }


def main(exe, out):
    rows = [run(exe, a, r, s) for a, r in CASES for s in ((1,) if a == "none" else (1, 2, 3))]
    ref = rows[0]["e_dyn_mJ"]
    for x in rows:
        x["overhead_mJ"] = round(x["e_dyn_mJ"] - ref, 4)
        x["overhead_without_rx_mJ"] = round(x["e_dyn_mJ"] - ref - x["e_rx_forged_mJ"], 4)
        print(x)
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, rows[0])
        w.writeheader()
        w.writerows(rows)
    return any(x["accepted"] or x["below_floor"] for x in rows)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
