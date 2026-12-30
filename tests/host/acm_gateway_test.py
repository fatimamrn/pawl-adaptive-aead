#!/usr/bin/env python3
"""Tests of the gateway."""

import os
import subprocess
import sys
from typing import Any, NoReturn

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "gateway"))
import acm_gateway as G  # noqa: E402
import acm_gw_crypto as C  # noqa: E402

MS = bytes(range(32))
SALT = bytes(range(0xA0, 0xA8))
IDS = bytes([0x29, 0x60])
fails: list[str] = []


def check(cond: object, msg: str) -> None:
    if not cond:
        fails.append(msg)
        if len(fails) <= 20:
            print("FAIL", msg)


def prk_at(e: int) -> bytes:
    p = C.extract(SALT, MS)
    for _ in range(e):
        p = C.ratchet(p)
    return p


def g1(kat: str) -> None:
    n = 0
    rec: dict[str, str] = {}
    for ln in list(open(kat)) + [""]:
        ln = ln.strip()
        if "=" in ln:
            k, v = ln.split("=", 1)
            rec[k.strip()] = v.strip()
        elif not ln and "CT" in rec:
            key, nc = bytes.fromhex(rec["Key"]), bytes.fromhex(rec["Nonce"])
            pt, ad, ct = (
                bytes.fromhex(rec["PT"]),
                bytes.fromhex(rec["AD"]),
                bytes.fromhex(rec["CT"]),
            )
            check(C.ascon_encrypt(key, nc, pt, ad, 16) == ct, f'G1 KAT {rec["Count"]} encrypt')
            check(C.ascon_decrypt(key, nc, ct, ad, 16) == pt, f'G1 KAT {rec["Count"]} decrypt')
            bad = ct[:-1] + bytes([ct[-1] ^ 1])
            check(
                C.ascon_decrypt(key, nc, bad, ad, 16) is None,
                f'G1 KAT {rec["Count"]} forged accepted',
            )
            c8 = C.ascon_encrypt(key, nc, pt, ad, 8)
            check(c8 == ct[: len(pt) + 8], f'G1 KAT {rec["Count"]} 64-bit tag = leftmost 8 bytes')
            check(
                C.ascon_decrypt(key, nc, c8[:-1] + bytes([c8[-1] ^ 0x80]), ad, 8) is None,
                f'G1 KAT {rec["Count"]} forged 64-bit tag accepted',
            )
            n += 1
            rec = {}
    print(f"G1 ascon KAT vectors={n}")
    check(n == 1089, f"G1 KAT count {n} != 1089")


def g2(vec: str) -> None:
    n = 0
    for ln in open(vec):
        if not ln.startswith("V "):
            continue
        f = dict(x.split("=", 1) for x in ln.split()[1:])
        p, d, e, seq = int(f["p"]), int(f["d"]), int(f["e"]), int(f["seq"])
        key, iv = C.derive(prk_at(e), p, d)
        check(
            key.hex() == f["key"] and C.nonce(iv, IDS, seq).hex() == f["nonce"],
            f"G2 keys {ln[:40]}",
        )
        rx = C.Rx(prk_at(e), e, IDS, d, 0)
        rx.any, rx.top, rx.bitmap = False, 0, 0
        rc, pp, ee, ss, pt = rx.open(bytes.fromhex(f["frame"]))
        exp = b"" if f["pt"] == "-" else bytes.fromhex(f["pt"])
        check(rc == C.OK and pp == p and ss == seq and pt == exp, f"G2 open {ln[:60]} rc={rc}")
        n += 1
    print(f"G2 node frames opened={n}")
    check(n == 180, f"G2 count {n}")


def g3(files: list[str]) -> None:
    for path in files:
        rx, n = C.Rx(prk_at(0), 0, IDS, C.UP, 64), 0
        for ln in open(path):
            f = dict(x.split("=", 1) for x in ln.split()[1:])
            if ln.startswith("R "):
                e = int(f["e"])
                rx = C.Rx(prk_at(e), e, IDS, C.UP, 64)
                continue
            rc = rx.open(bytes.fromhex(f["frame"]), check=C.floor_ok)[0]
            check(
                rc == int(f["rc"]) and rx.e == int(f["e"]),
                f"G3 {os.path.basename(path)} line {n}: " f'C {f["rc"]}/{f["e"]} gw {rc}/{rx.e}',
            )
            n += 1
        print(f"G3 {os.path.basename(path)} events={n}")


def g4(exe: str) -> None:
    lines, expect = [], []
    for e in (0, 1, 2, 255, 256, 300):
        tx = C.Tx(IDS, C.DOWN)
        for kind, lv, dn in ((G.HB, 0, 120), (G.ALERT, 2, 0xFFFF), (G.HB, 1, 4500)):
            pt = bytes([kind, lv]) + dn.to_bytes(2, "big")
            rc, fr = tx.seal(prk_at(e), e, 5, pt)
            lines.append(f"e={e} frame={fr.hex()}")
            expect.append(f"rc=0 pt={pt.hex()}")
    tx = C.Tx(IDS, C.DOWN)  # gateway one epoch late -> node rejects
    rc, fr = tx.seal(prk_at(9), 9, 5, b"\x01\x00\x00\x10")
    lines.append(f"e=10 frame={fr.hex()}")
    expect.append("rc=3 pt=-")
    tx = C.Tx(IDS, C.UP)  # uplink keys used downlink -> rejected
    rc, fr = tx.seal(prk_at(10), 10, 5, b"\x01\x00\x00\x10")
    lines.append(f"e=10 frame={fr.hex()}")
    expect.append("rc=5 pt=-")
    out = subprocess.run(
        [exe], input="\n".join(lines) + "\n", capture_output=True, text=True
    ).stdout.split("\n")
    got = [x for x in out if x]
    check(got == expect, f"G4 node receiver results {got} != {expect}")
    print(
        f'G4 downlink frames opened by the node receiver={sum(1 for x in got if x.startswith("rc=0"))}/18, '
        f"rejections as expected={got[-2:] == expect[-2:]}"
    )


def g5() -> None:
    m = G.ThreatMonitor(60.0, 1, 3)
    check(m.level(0.0) == 0, "G5 empty")
    m.event(1.0)
    check(m.level(1.0) == 1, "G5 one event -> 1")
    m.event(2.0)
    check(m.level(2.0) == 1, "G5 two events -> 1")
    m.event(3.0)
    check(m.level(3.0) == 2, "G5 three events -> 2")
    check(
        m.level(61.0) == 1 and m.level(62.0) == 1 and m.level(63.0) == 0,
        "G5 ageing at exactly W_theta",
    )
    print("G5 threat monitor checked")


def seal_up(tx: C.Tx, e: int, p: int, c: int, th: int, asn: int, extra: bytes = b"") -> bytes:
    pt = bytes([(0 << 6) | (c << 4) | (th << 2)]) + asn.to_bytes(5, "big") + extra
    return tx.seal(prk_at(e), e, p, pt)[1]


def g6(exe: str) -> None:
    gw = G.NodeGw("m3-102", IDS, MS, SALT)
    tx = C.Tx(IDS, C.UP)
    down = gw.tick(0.0)
    check([k for k, _, _ in down] == ["HB"] and down[0][1] == 0, f"G6 first tick {down}")
    fr = seal_up(tx, 0, 1, 0, 0, 1000)
    r = gw.uplink(1.0, fr, asn_rx=1003)
    check(r["rc"] == "OK" and r["lat_ms"] == 30, f"G6 accept {r}")
    r = gw.uplink(1.1, fr, asn_rx=1004)
    check(r["rc"] == "EREPLAY", f"G6 replay {r}")
    forged = fr[:-1] + bytes([fr[-1] ^ 1])
    check(gw.uplink(1.2, forged)["rc"] in ("EAUTH", "EREPLAY"), "G6 forged")
    low = seal_up(tx, 0, 1, 1, 0, 1001)  # c = 1 needs rank 2, P1 is rank 1
    check(gw.uplink(1.3, low, asn_rx=1005)["rc"] == "ECHECK", "G6 floor violation rejected")
    out = gw.tick(2.0)
    check([(k, lv) for k, lv, _ in out] == [("ALERT", 2)], f"G6 ALERT at level 2 {out}")
    out = gw.tick(3.0)
    check(out == [], f"G6 no repeated ALERT {out}")
    out = gw.tick(10.0)
    check([(k, lv) for k, lv, _ in out] == [("HB", 2)], f"G6 HB at 10 s carries level 2 {out}")
    ok = seal_up(tx, 0, 2, 1, 1, 1100)  # theta_used 1 < level 2 announced at 2.0
    r = gw.uplink(30.0, ok, asn_rx=1102)
    check(r["rc"] == "OK" and r.get("flag") == "THETA_LAG", f"G6 theta lag flag {r}")
    ok2 = seal_up(tx, 0, 2, 1, 2, 1101)
    r = gw.uplink(30.5, ok2, asn_rx=1103)
    check(r["rc"] == "OK" and "flag" not in r, f"G6 no flag when theta_used >= announced {r}")
    out = gw.tick(62.0)  # events at 1.1, 1.2, 1.3 aged out
    check(
        [(k, lv) for k, lv, _ in out] == [("ALERT", 0), ("HB", 0)],
        f"G6 ALERT back to 0 (+ HB due) {out}",
    )
    tx2 = C.Tx(IDS, C.UP)  # node moves 5 epochs ahead
    fr5 = seal_up(tx2, 5, 5, 2, 2, 1200)
    r = gw.uplink(70.0, fr5, asn_rx=1201)
    check(r["rc"] == "OK" and gw.rx.e == 5, f"G6 epoch follow {r}")
    out = gw.tick(72.0)
    check(out and out[-1][0] == "HB" and out[-1][2][1] == 5, f"G6 downlink at the new epoch {out}")
    check(gw.d_net_ms() == 30, f"G6 D_net p95 {gw.d_net_ms()}")
    hb = out[-1][2]  # the node itself must accept it
    got = subprocess.run(
        [exe], input=f"e=5 frame={hb.hex()}\n", capture_output=True, text=True
    ).stdout.strip()
    check(got.startswith("rc=0 pt=01"), f"G6 gateway HEARTBEAT opened by the node receiver: {got}")
    print("G6 gateway end to end checked")


def g7() -> None:
    gw = G.NodeGw("m3-103", IDS, MS, SALT)
    tx = C.Tx(IDS, C.UP)
    check([(k, lv) for k, lv, _ in gw.tick(0.0)] == [("HB", 0)], "G7 first HB")
    bad = seal_up(tx, 0, 1, 0, 0, 10)
    bad = bad[:-1] + bytes([bad[-1] ^ 1])
    check(gw.uplink(1.0, bad)["rc"] == "EAUTH", "G7 first rejection")
    out = gw.tick(1.0)
    check([(k, lv) for k, lv, _ in out] == [("ALERT", 1)], f"G7 ALERT 1 at t=1 {out}")
    gw.uplink(2.0, bad)
    gw.uplink(2.0, bad)  # 3 rejections -> level 2 at t=2
    check(gw.mon.level(2.0) == 2, "G7 level 2 reached")
    for t in (2.0, 4.0, 5.9):
        out = gw.tick(t)
        check(out == [], f"G7 ALERT held back at t={t} (alert_min 5 s) {out}")
    out = gw.tick(6.0)
    check(
        [(k, lv) for k, lv, _ in out] == [("ALERT", 2)], f"G7 ALERT 2 at t=6 = 1 + alert_min {out}"
    )
    check(gw.tick(7.0) == [], "G7 nothing more before the HB")
    print("G7 ALERT rate limit checked")


def g8(exe: str, tmp: str) -> None:
    import json

    cfg = os.path.join(tmp, "gw_cfg.json")
    log = os.path.join(tmp, "gw_log.jsonl")
    for x in (log, log + ".state"):  # fresh state for this test
        if os.path.exists(x):
            os.remove(x)
    json.dump({"m3-102": {"id_s": IDS.hex(), "ms": MS.hex(), "salt": SALT.hex()}}, open(cfg, "w"))
    tx = C.Tx(IDS, C.UP)
    f1, f2 = seal_up(tx, 0, 1, 0, 0, 500), seal_up(tx, 0, 2, 1, 0, 501)
    stream = (
        f"1759500000.000001;m3-1;GW U {IDS.hex()} {502:010x} {f1.hex()}\n"
        f"1759500000.000002;m3-1;GW U {IDS.hex()} {504:010x} {f2.hex()}\n"
        f"1759500000.000003;m3-7;GW U {IDS.hex()} {505:010x} {f1.hex()}\n"
        f"1759500000.000004;m3-1;GW U 29 zz\n"
        f"1759500000.000005;m3-1;GW U {IDS.hex()} {506:010x} {f1.hex()}\n"
    )
    gw = os.path.join(os.path.dirname(os.path.abspath(G.__file__)), "acm_gateway.py")
    r = subprocess.run(
        [sys.executable, gw, cfg, "m3-1", log],
        input=stream,
        capture_output=True,
        text=True,
        timeout=60,
    )
    recs = [json.loads(x) for x in open(log)]
    up = [(x["rc"], x.get("lat_ms"), x["ts_agg"]) for x in recs if "rc" in x]
    check(
        r.returncode == 0
        and up
        == [
            ("OK", 20, "1759500000.000001"),
            ("OK", 30, "1759500000.000002"),
            ("EREPLAY", None, "1759500000.000005"),
        ],
        f"G8 uplink records {up} {r.stderr[-200:]}",
    )
    cmds = [x for x in r.stdout.split("\n") if x]
    check(
        len(cmds) == 1 and cmds[0].startswith(f"m3-1;GW D {IDS.hex()} "),
        f"G8 downlink commands {cmds}",
    )
    got = subprocess.run(
        [exe],
        input="".join(f"e=0 frame={x.split()[-1]}\n" for x in cmds),
        capture_output=True,
        text=True,
    ).stdout.split()
    # the burst (3 uplinks of m3-102, the replay included) is processed before the first tick
    check(got == ["rc=0", "pt=0101001e"], f"G8 downlink HB at the node {got}")
    print(f"G8 command line: uplink records={len(up)}, downlink commands={len(cmds)}")


def hdr(fr: bytes) -> tuple[int, int]:
    return fr[1], int.from_bytes(fr[2:4], "big")


def g9(exe: str, tmp: str) -> None:
    import json
    from acm_gw_state import StateStore

    sp = os.path.join(tmp, "g9.state")

    def fresh() -> None:
        for x in (sp, sp + ".tmp"):
            if os.path.exists(x):
                os.remove(x)

    # (a) in-memory gateway: the defect
    tx = C.Tx(IDS, C.UP)
    frs = [seal_up(tx, 0, 1, 0, 0, i) for i in range(5)]
    g1, g2 = G.NodeGw("a", IDS, MS, SALT), None
    check([g1.uplink(1.0, f)["rc"] for f in frs] == ["OK"] * 5, "G9a run 1")
    d1 = g1.tick(0.0)[0][2]
    g2 = G.NodeGw("a", IDS, MS, SALT)
    replay_ok = sum(g2.uplink(2.0, f)["rc"] == "OK" for f in frs)
    d2 = g2.tick(0.0)[0][2]
    check(
        replay_ok == 5 and hdr(d1) == hdr(d2),
        f"G9a defect not reproduced {replay_ok} {hdr(d1)} {hdr(d2)}",
    )
    print(
        f"G9a without state: replays accepted after restart={replay_ok}/5, "
        f"downlink (epoch, seq) reused={hdr(d1) == hdr(d2)}"
    )
    # (b) restarts every 50 frames (k_up = 32 < 50)
    fresh()
    tx = C.Tx(IDS, C.UP)
    frs = [seal_up(tx, 0, 1, 0, 0, i) for i in range(200)]
    gw = G.NodeGw("b", IDS, MS, SALT, store=StateStore(sp))
    acc, lost, lost_seg, worst = [], 0, 0, 0
    for i, f in enumerate(frs):
        if i and i % 50 == 0:  # restart
            worst = max(worst, lost_seg)
            lost_seg = 0
            gw = G.NodeGw("b", IDS, MS, SALT, store=StateStore(sp))
            again = [gw.uplink(1.5, frs[j])["rc"] for j in acc]
            check(all(x == "EREPLAY" for x in again), f"G9b replay accepted after restart at {i}")
        if gw.uplink(1.0, f)["rc"] == "OK":
            acc.append(i)
        else:
            lost += 1
            lost_seg += 1
    worst = max(worst, lost_seg)
    check(
        len(acc) + lost == 200 and worst <= 32 and len(acc) >= 200 - 3 * 32,
        f"G9b counts {len(acc)} {lost} {worst}",
    )
    check(MS.hex() not in open(sp).read(), "G9b master secret in the state file")
    print(
        f"G9b with state: frames 200, restarts 3, accepted {len(acc)}, rejected after a restart {lost} "
        f"(max {worst} per restart, bound k_up 32), replays of accepted frames accepted 0"
    )
    # (c0) k_up = 0 (bound = seq exactly)
    fresh()
    tx = C.Tx(IDS, C.UP)
    for i in range(5):
        f = seal_up(tx, 0, 1, 0, 0, i)
        check(
            G.NodeGw("c0", IDS, MS, SALT, store=StateStore(sp), k_up=0).uplink(1.0, f)["rc"]
            == "OK",
            f"G9c0 frame {i} accepted",
        )
        check(
            G.NodeGw("c0", IDS, MS, SALT, store=StateStore(sp), k_up=0).uplink(1.0, f)["rc"]
            == "EREPLAY",
            f"G9c0 frame {i} replayed after a restart accepted",
        )
    print("G9c0 k_up 0: restart after each of 5 frames, every replay rejected, no frame lost")
    # (c) crash after the write, before the commit
    fresh()
    tx = C.Tx(IDS, C.UP)
    f0, f1 = seal_up(tx, 0, 1, 0, 0, 1), seal_up(tx, 0, 1, 0, 0, 2)
    gw = G.NodeGw("c", IDS, MS, SALT, store=StateStore(sp), k_up=0)
    check(gw.uplink(1.0, f0)["rc"] == "OK", "G9c first frame")
    real = gw.rx.before_commit

    def crash(prk: bytes, e: int, seq: int) -> NoReturn:
        real(prk, e, seq)
        raise RuntimeError("crash after write")

    gw.rx.before_commit = crash
    try:
        gw.uplink(1.0, f1)
        check(False, "G9c crash not raised")
    except RuntimeError:
        pass
    gw = G.NodeGw("c", IDS, MS, SALT, store=StateStore(sp), k_up=0)
    check(
        gw.uplink(2.0, f1)["rc"] == "EREPLAY" and gw.uplink(2.0, f0)["rc"] == "EREPLAY",
        "G9c frame written but not committed must not be accepted after the restart",
    )
    print("G9c crash between write and commit: frame never accepted twice")
    # (d) write failure
    fresh()
    tx = C.Tx(IDS, C.UP)
    f0, f1 = seal_up(tx, 0, 1, 0, 0, 1), seal_up(tx, 0, 1, 0, 0, 2)
    st = StateStore(sp)
    gw = G.NodeGw("d", IDS, MS, SALT, store=st, k_up=0)
    check(gw.uplink(1.0, f0)["rc"] == "OK", "G9d first frame")
    before = (gw.rx.e, gw.rx.top, gw.rx.bitmap, gw.rx.any)
    real_save = st.save

    def broken(name: str, entry: dict[str, Any]) -> NoReturn:
        raise OSError("disk full")

    st.save = broken
    for what, fn in (("uplink", lambda: gw.uplink(1.0, f1)), ("downlink", lambda: gw.tick(0.0))):
        try:
            fn()
            check(False, f"G9d {what}: write failure not raised")
        except OSError:
            pass
    check(
        (gw.rx.e, gw.rx.top, gw.rx.bitmap, gw.rx.any) == before
        and gw.t_last_hb is None
        and not gw.sent,
        "G9d state changed or downlink sent after a write failure",
    )
    st.save = real_save
    check(gw.uplink(1.0, f1)["rc"] == "OK", "G9d accepted once the disk works again")
    print("G9d write failure: nothing accepted, nothing sent, error raised")
    # (e) downlink across restarts, epoch follow persisted
    fresh()
    used, lines = [], []
    gw = G.NodeGw("e", IDS, MS, SALT, store=StateStore(sp))
    t = 0.0
    tx = C.Tx(IDS, C.UP)
    for r_ in range(6):
        for _ in range(5):
            for k, lv, fr in gw.tick(t):
                used.append(hdr(fr))
                lines.append(f"e={gw.rx.e} frame={fr.hex()}")
            t += 10.0
        if r_ == 2:  # node moves to epoch 3
            check(
                gw.uplink(t, seal_up(tx, 3, 5, 0, 0, 7))["rc"] == "OK" and gw.rx.e == 3,
                "G9e epoch follow",
            )
        gw = G.NodeGw("e", IDS, MS, SALT, store=StateStore(sp))
        check(gw.rx.e == (3 if r_ >= 2 else 0), f"G9e epoch restored {gw.rx.e}")
    check(
        len(used) == len(set(used)) == 30,
        f"G9e downlink (epoch, seq) reused: {len(used)} {len(set(used))}",
    )
    out = subprocess.run(
        [exe], input="\n".join(lines[-5:]) + "\n", capture_output=True, text=True
    ).stdout.split("\n")
    check([x[:4] for x in out if x] == ["rc=0"] * 5, f"G9e node receiver after restarts {out}")
    print(
        f"G9e downlink over 6 restarts: frames {len(used)}, distinct (epoch, seq) {len(set(used))}, "
        f"last 5 opened by the node receiver"
    )
    # (f) command line twice
    cfg = os.path.join(tmp, "g9_cfg.json")
    log = os.path.join(tmp, "g9_log.jsonl")
    for x in (log, log + ".state"):
        if os.path.exists(x):
            os.remove(x)
    json.dump({"m3-102": {"id_s": IDS.hex(), "ms": MS.hex(), "salt": SALT.hex()}}, open(cfg, "w"))
    tx = C.Tx(IDS, C.UP)
    f1, f2 = seal_up(tx, 0, 1, 0, 0, 500), seal_up(tx, 0, 2, 0, 0, 501)
    stream = (
        f"1.0;m3-1;GW U {IDS.hex()} {502:010x} {f1.hex()}\n"
        f"1.1;m3-1;GW U {IDS.hex()} {503:010x} {f2.hex()}\n"
    )
    gwp = os.path.join(os.path.dirname(os.path.abspath(G.__file__)), "acm_gateway.py")
    runs = []
    for _ in range(2):
        r = subprocess.run(
            [sys.executable, gwp, cfg, "m3-1", log],
            input=stream,
            capture_output=True,
            text=True,
            timeout=60,
        )
        runs.append((r.returncode, [x.split()[-1] for x in r.stdout.split("\n") if x]))
    recs = [json.loads(x) for x in open(log) if '"rc"' in x]
    rcs = [x["rc"] for x in recs]
    d = [hdr(bytes.fromhex(f)) for _, fs in runs for f in fs]
    check(
        runs[0][0] == 0 and runs[1][0] == 0 and rcs == ["OK", "OK", "EREPLAY", "EREPLAY"],
        f"G9f uplink records {rcs} {runs}",
    )
    check(len(d) == 2 and d[0] != d[1], f"G9f downlink (epoch, seq) {d}")
    check(MS.hex() not in open(log + ".state").read(), "G9f master secret in the state file")
    print(f"G9f command line twice: uplink {rcs}, downlink (epoch, seq) {d}")


def main(argv: list[str]) -> int:
    if "--interop" not in argv or len(argv) < 5:
        print(__doc__)
        return 2
    i = argv.index("--interop")
    exe = argv[i + 1]
    kat, vec, scn = argv[1], argv[2], argv[3:i]
    g1(kat)
    g2(vec)
    g3(scn)
    g4(exe)
    g5()
    g6(exe)
    g7()
    g8(exe, os.path.dirname(os.path.abspath(exe)))
    g9(exe, os.path.dirname(os.path.abspath(exe)))
    print(f'ACM_GATEWAY_TEST {"PASS" if not fails else "FAIL"} (failures={len(fails)})')
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
