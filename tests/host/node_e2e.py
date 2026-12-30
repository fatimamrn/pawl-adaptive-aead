#!/usr/bin/env python3
"""Test of a full run between the node and the gateway, with a reboot."""

import os
import subprocess
import sys
from typing import Any

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "gateway"))
import acm_gateway as G  # noqa: E402

MS = bytes(range(32))
SALT = bytes(range(0xA0, 0xA8))
IDS = bytes([0x29, 0x60])
RANK = {1: 1, 2: 2, 3: 1, 4: 2, 5: 3}
K_STORE = 8
N_RK = (65536, 4096, 256)
C_WIN = [
    (0, 319, 1),
    (321, 399, 0),
    (401, 499, 1),
    (501, 799, 2),
    (801, 899, 1),
    (901, 1199, 1),
    (1201, 1250, 0),
]
T_WIN = [
    (0, 139, 1),
    (141, 699, 0),
    (702, 820, 2),
    (822, 899, 1),
    (901, 1019, 1),
    (1021, 1229, 0),
    (1231, 1250, 1),
]
fails: list[str] = []


def check(cond: object, msg: str) -> None:
    if not cond:
        fails.append(msg)
        print("FAIL", msg)


class Node:
    def __init__(self, exe: str, flash: str) -> None:
        self.p = subprocess.Popen(
            [exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1
        )
        self.cmd(f"F {flash}", 0)

    def cmd(self, line: str, nreply: int = 1) -> list[str]:
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        return [self.p.stdout.readline().strip() for _ in range(nreply)]

    def tick(self, t: int, etx: int = 140) -> tuple[list[dict[str, Any]], int]:
        asn = t // 10
        self.p.stdin.write(f"T {t} {asn >> 32} {asn & 0xFFFFFFFF} {etx}\n")
        self.p.stdin.flush()
        frames: list[dict[str, Any]] = []
        while True:
            ln = self.p.stdout.readline().split()
            if ln[0] == "K":
                return frames, int(ln[1])
            f = [int(x) for x in ln[1:12]]
            frames.append(
                {
                    "kind": f[0],
                    "p": f[1],
                    "b": f[2],
                    "n": f[3],
                    "c": f[4],
                    "th": f[5],
                    "sweep": f[6],
                    "sw": f[7],
                    "e": f[8],
                    "seq": f[9],
                    "len": f[10],
                    "frame": bytes.fromhex(ln[12]),
                    "t": t,
                    "asn": asn,
                }
            )

    def stats(self) -> dict[str, str]:
        return dict(x.split("=") for x in self.cmd("S")[0].split()[1:])

    def quit(self) -> None:
        self.p.stdin.write("Q\n")
        self.p.stdin.flush()
        self.p.wait(timeout=30)


def rk_row(c: int, th: int) -> int:
    return 2 if th >= 2 else (1 if c >= 1 or th == 1 else 0)


def c_raw_at(t: int) -> int:
    return 2 if 500000 <= t < 520000 else (1 if 400000 <= t < 500000 else 0)


def main(exe: str, work: str) -> int:
    os.makedirs(work, exist_ok=True)
    flash = os.path.join(work, "node_flash.bin")
    if os.path.exists(flash):
        os.remove(flash)
    gw = G.NodeGw("m3-sim", IDS, MS, SALT, epoch0=0)
    node = Node(exe, flash)
    r = node.cmd(f"B 0 {IDS.hex()}")[0].split()
    fr0, _ = node.tick(1000)
    check(r[1] == "1" and not fr0, f"E1 boot without provisioning {r} frames {len(fr0)}")
    check(node.cmd("P")[0] == "P 0", "E1 provisioning")
    r = node.cmd(f"B 0 {IDS.hex()}")[0].split()
    check(r[1] == "0" and r[2] == "0", f"E1 boot after provisioning {r}")
    sent, recs, used, down_rc = [], [], set(), []
    dup = 0
    max_e_before, boot2, boot_early = -1, None, None
    t, due, c_cur, forged, boot_no = 0, 0, None, False, 0
    stats = []
    last_frame = last_down = forged_down = None
    while t <= 1250000:
        if t in (20000, 900000):  # reboots
            if t == 900000:
                max_e_before = max(f["e"] for f in sent)
            stats.append(node.stats())
            node.quit()
            node = Node(exe, flash)
            r = node.cmd(f"B {t} {IDS.hex()}")[0].split()
            check(r[1] == "0", f"reboot boot rc {r}")
            if t == 20000:
                boot_early = int(r[2])
            else:
                boot2 = int(r[2])
            c_cur, due = None, t
            boot_no += 1
        c = c_raw_at(t)
        if c != c_cur:
            node.cmd(f"C {c}", 0)
            c_cur = c
        if t >= due or t % 1000 == 0:
            frames, due = node.tick(t)
            for f in frames:
                key = (f["e"], f["seq"])
                dup += key in used
                used.add(key)
                rec = gw.uplink(t / 1000, f["frame"], asn_rx=f["asn"] + 3)
                f["rc"] = rec["rc"]
                f["flag"] = rec.get("flag")
                f["boot"] = boot_no
                sent.append(f)
                last_frame = f["frame"]
        if t == 700500 and not forged:  # forgeries at the gateway
            recs.append(gw.uplink(t / 1000, last_frame, asn_rx=t // 10))  # replay
            for i in (1, 2):  # forgeries
                bad = bytearray(last_frame)
                sq = ((bad[2] << 8) | bad[3]) + 1000 * i
                bad[2], bad[3] = (sq >> 8) & 0xFF, sq & 0xFF
                recs.append(gw.uplink(t / 1000, bytes(bad), asn_rx=t // 10))
            forged = True
        if t % 1000 == 0:
            for kind, lv, fr in gw.tick(t / 1000):
                down_rc.append((t, kind, lv, node.cmd(f"D {t} {fr.hex()}")[0].split()))
                last_down = fr
        if t == 1230000:  # forged downlink at the node
            bad = bytearray(last_down)
            sq = ((bad[2] << 8) | bad[3]) + 7
            bad[2], bad[3] = (sq >> 8) & 0xFF, sq & 0xFF
            forged_down = node.cmd(f"D {t} {bytes(bad).hex()}")[0].split()
        t += 10
    stats.append(node.stats())
    node.quit()
    rcs: dict[str, int] = {}
    for f in sent:
        rcs[f["rc"]] = rcs.get(f["rc"], 0) + 1
    print(f'E2E frames={len(sent)} gateway_rc={rcs} forged_rc={[x["rc"] for x in recs]}')
    for i, s_ in enumerate(stats):
        print(f"E2E node_stats_{i}={s_}")
    print(
        f"E2E boot_epoch_early={boot_early} boot_epoch_after_reboot={boot2} max_epoch_before={max_e_before} "
        f'epochs_used={len(set(f["e"] for f in sent))} max_epoch={max(f["e"] for f in sent)}'
    )
    check(rcs == {"OK": len(sent)}, f"E2 gateway acceptance {rcs}")
    check([x["rc"] for x in recs] == ["EREPLAY", "EAUTH", "EAUTH"], f"E2 injected frames {recs}")
    check(dup == 0, f"E3 (epoch, seq) reuse {dup}")
    check(
        boot2 is not None and max_e_before < boot2 <= max_e_before + K_STORE + 1,
        f"E4 boot epoch {boot2} vs max before {max_e_before}",
    )
    check(boot_early == K_STORE, f"E4b boot epoch after the early reboot {boot_early}")
    for s in stats:
        check(s["viol"] == "0" and s["seal_err"] == "0" and s["halted"] == "0", f"E5 node {s}")
    check(gw.counts.get(6, 0) == 0, f"E5 gateway ECHECK {gw.counts}")
    check(not any(f["flag"] for f in sent), "E5 THETA_LAG flagged")
    sw_p = sorted(set(f["p"] for f in sent if f["sweep"]))
    check(sw_p == [1, 2, 3, 4, 5], f"E6 sweep profiles {sw_p}")
    for lo, hi, v in C_WIN:
        bad = [f for f in sent if lo * 1000 <= f["t"] <= hi * 1000 and f["c"] != v]
        check(not bad, f"E7 c window [{lo},{hi}] expected {v}: {len(bad)} frames differ")
    for lo, hi, v in T_WIN:
        bad = [f for f in sent if lo * 1000 <= f["t"] <= hi * 1000 and f["th"] != v]
        check(not bad, f"E7 theta window [{lo},{hi}] expected {v}: {len(bad)} frames differ")
    low = [f for f in sent if (f["c"] or f["th"]) and RANK[f["p"]] < 2]
    check(not low, f"E8 rank < 2 with c or theta >= 1: {len(low)}")
    alarms = [f for f in sent if f["kind"] == 2]
    check(len(alarms) == 1, f"E8 ALARM frames {len(alarms)}")
    rx_fail = sum(int(s_["rx_fail"]) for s_ in stats)
    rx_alert = sum(int(s_["rx_alert"]) for s_ in stats)
    rx_hb = sum(int(s_["rx_hb"]) for s_ in stats)
    check(
        rx_fail == 1
        and forged_down is not None
        and forged_down[1] == "5"
        and rx_alert >= 1
        and rx_hb >= 100,
        f"E9 downlink fail {rx_fail} forged {forged_down} alert {rx_alert} hb {rx_hb}",
    )
    pre = [f["e"] for f in sent if f["t"] < 701000]
    post = [f["e"] for f in sent if f["th"] == 2]
    check(
        pre and post and min(post) > max(pre),
        f"E11 epoch ratchet at theta 2: before {max(pre)} after {min(post) if post else None}",
    )
    rises = rise_bad = 0
    for a, b in zip(sent, sent[1:], strict=False):
        if a["boot"] == b["boot"] and (b["c"] > a["c"] or b["th"] > a["th"]):
            rises += 1
            rise_bad += b["e"] <= a["e"]
    check(
        rises >= 3 and rise_bad == 0,
        f"E12 escalation ratchet: rises {rises}, same epoch {rise_bad}",
    )
    over = [f for f in sent if f["seq"] >= N_RK[rk_row(f["c"], f["th"])]]
    full = [
        sum(1 for f in sent if rk_row(f["c"], f["th"]) == r and f["seq"] == N_RK[r] - 1)
        for r in range(3)
    ]
    check(
        not over and full[2] >= 1,
        f"E13 periodic ratchet: seq over N_rk {len(over)}, full epochs {full}",
    )
    print(f"E2E escalation_rises={rises} full_epochs_by_row={full}")
    check(gw.d_net_ms() == 30, f"E10 D_net {gw.d_net_ms()}")
    prof: dict[int, int] = {}
    for f in sent:
        prof[f["p"]] = prof.get(f["p"], 0) + 1
    print(
        f"E2E profiles={dict(sorted(prof.items()))} downlinks={len(down_rc)} "
        f'stale={sum(int(s_["rx_stale"]) for s_ in stats)} alerts_sent={sum(1 for d in down_rc if d[1] == "ALERT")}'
    )
    print(f'NODE_E2E {"PASS" if not fails else "FAIL"} (failures={len(fails)})')
    return 1 if fails else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
