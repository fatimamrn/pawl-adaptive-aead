#!/usr/bin/env python3
"""Gateway: checks the frames, watches the failures, sends heartbeats and alerts."""

import json
import os
import select
import sys
import time
from collections import deque
from typing import Any, TextIO

import acm_gw_crypto as C
from acm_gw_state import StateStore

HB, ALERT = 1, 2
SLOT_MS = 10


class ThreatMonitor:
    def __init__(self, window_s: float = 60.0, n1: int = 1, n2: int = 3) -> None:
        self.window, self.n1, self.n2, self.ev = window_s, n1, n2, deque()

    def event(self, t: float) -> None:
        self.ev.append(t)

    def level(self, t: float) -> int:
        while self.ev and self.ev[0] <= t - self.window:
            self.ev.popleft()
        n = len(self.ev)
        return 2 if n >= self.n2 else (1 if n >= self.n1 else 0)


class NodeGw:
    def __init__(
        self,
        name: str,
        id_s: bytes,
        ms: bytes,
        salt: bytes,
        epoch0: int = 0,
        w_eps: int = 64,
        t_hb: float = 10.0,
        alert_min: float = 5.0,
        grace: float = 20.0,
        window_s: float = 60.0,
        n1: int = 1,
        n2: int = 3,
        store: StateStore | None = None,
        k_up: int = 32,
        k_down: int = 8,
    ) -> None:
        saved = store.node(name) if store is not None else None
        if saved is not None:  # restart: master secret not used
            if saved["id_s"] != id_s.hex():
                raise ValueError(f"{name}: id_s differs from the saved state")
            prk, epoch0 = bytes.fromhex(saved["up"]["prk"]), saved["up"]["e"]
        else:
            prk = C.extract(salt, ms)
            for _ in range(epoch0):
                prk = C.ratchet(prk)
        self.name, self.id_s = name, id_s
        self.rx = C.Rx(prk, epoch0, id_s, C.UP, w_eps)
        self.tx = C.Tx(id_s, C.DOWN)
        self.store, self.k_up, self.k_down = store, k_up, k_down
        if store is not None:
            if saved is None:
                saved = {
                    "id_s": id_s.hex(),
                    "up": {"e": epoch0, "prk": prk.hex(), "b": -1},
                    "down": {"e": None, "r": 0},
                }
                store.save(name, saved)
            self.saved = saved
            self.rx.lo = saved["up"]["b"]
            if saved["down"]["e"] == epoch0:
                self.tx.e, self.tx.seq = epoch0, saved["down"]["r"]
            self.rx.before_commit = self._persist_up
            self.tx.reserve = self._persist_down
        self.mon = ThreatMonitor(window_s, n1, n2)
        self.t_hb, self.alert_min, self.grace = t_hb, alert_min, grace
        self.t_last_hb = self.t_last_alert = None
        self.sent: list[tuple[float, int]] = []  # (time, level) of every level announcement
        self.lat: deque[int] = deque(maxlen=100)
        self.counts: dict[int, int] = {}

    def _persist_up(self, prk: bytes, e: int, seq: int) -> None:
        up = self.saved["up"]
        if e != up["e"] or seq > up["b"]:
            new = dict(self.saved, up={"e": e, "prk": prk.hex(), "b": seq + self.k_up})
            self.store.save(self.name, new)
            self.saved = new

    def _persist_down(self, e: int, seq: int) -> None:
        down = self.saved["down"]
        if e != down["e"] or seq >= down["r"]:
            new = dict(self.saved, down={"e": e, "r": seq + self.k_down})
            self.store.save(self.name, new)
            self.saved = new

    def announced_before(self, t: float) -> int | None:
        """level announced at the latest time <= t (None if none)"""
        lv = None
        for ts, level in self.sent:
            if ts <= t:
                lv = level
        return lv

    def d_net_ms(self) -> int:
        if not self.lat:
            return 0xFFFF
        s = sorted(self.lat)
        return min(0xFFFE, s[max(1, -(-95 * len(s) // 100)) - 1] * SLOT_MS)

    def uplink(self, t: float, frame: bytes, asn_rx: int | None = None) -> dict[str, Any]:
        rc, p, e, seq, pt = self.rx.open(frame, check=C.floor_ok)
        rec = {
            "t": t,
            "node": self.name,
            "rc": C.NAMES[rc],
            "p": p,
            "e": self.rx.e,
            "seq": seq,
            "len": len(frame),
        }
        self.counts[rc] = self.counts.get(rc, 0) + 1
        if rc != C.OK:
            self.mon.event(t)
            return rec
        k, c, th = C.meta_fields(pt)
        rec.update({"k": k, "c": c, "th": th, "n": len(pt)})
        rec["pt"] = pt.hex()  # decrypted payload, for the
        if len(pt) >= 6 and asn_rx is not None:
            asn_tx = int.from_bytes(pt[1:6], "big")
            if asn_rx >= asn_tx:
                self.lat.append(asn_rx - asn_tx)
                rec["lat_ms"] = (asn_rx - asn_tx) * SLOT_MS
        req = self.announced_before(t - self.grace)
        if req is not None and th < req:
            rec["flag"] = "THETA_LAG"
        return rec

    def _send(self, t: float, kind: int, level: int) -> bytes | None:
        pt = bytes([kind, level]) + self.d_net_ms().to_bytes(2, "big")
        rc, fr = self.tx.seal(self.rx.prk, self.rx.e, 5, pt)
        if rc != C.OK:
            return None
        self.sent.append((t, level))
        return fr

    def tick(self, t: float) -> list[tuple[str, int, bytes]]:
        """downlink frames due at time t"""
        out = []
        lv = self.mon.level(t)
        last = self.sent[-1][1] if self.sent else None
        if (
            last is not None
            and lv != last
            and (self.t_last_alert is None or t - self.t_last_alert >= self.alert_min)
        ):
            fr = self._send(t, ALERT, lv)
            if fr:
                self.t_last_alert = t
                out.append(("ALERT", lv, fr))
        if self.t_last_hb is None or t - self.t_last_hb >= self.t_hb:
            fr = self._send(t, HB, lv)
            if fr:
                self.t_last_hb = t
                out.append(("HB", lv, fr))
        return out


def parse_uplink(msg: str) -> tuple[bytes, int, bytes] | None:
    """'GW U <id 4 hex> <asn 10 hex> <frame hex>' -> (id_s, asn, frame) or None"""
    f = msg.split()
    if len(f) != 5 or f[0] != "GW" or f[1] != "U" or len(f[2]) != 4 or len(f[3]) != 10:
        return None
    try:
        return bytes.fromhex(f[2]), int(f[3], 16), bytes.fromhex(f[4])
    except ValueError:
        return None


def main(
    cfg_path: str,
    root: str,
    log_path: str,
    state_path: str | None = None,
    inp: int | None = None,
    out: TextIO | None = None,
) -> None:
    cfg = json.load(open(cfg_path))
    store = StateStore(state_path or log_path + ".state")
    nodes = {
        bytes.fromhex(v["id_s"]): NodeGw(
            k,
            bytes.fromhex(v["id_s"]),
            bytes.fromhex(v["ms"]),
            bytes.fromhex(v["salt"]),
            store=store,
        )
        for k, v in cfg.items()
    }
    fd = sys.stdin.fileno() if inp is None else inp
    out = out or sys.stdout
    log = open(log_path, "a")
    buf = b""

    def emit(t: float) -> None:
        for ng in nodes.values():
            for kind, lv, fr in ng.tick(t):
                out.write(f"{root};GW D {ng.id_s.hex()} {fr.hex()}\n")
                out.flush()
                log.write(
                    json.dumps({"t": t, "node": ng.name, "down": kind, "level": lv, "e": ng.rx.e})
                    + "\n"
                )

    eof = False
    while not eof:
        r, _, _ = select.select([fd], [], [], 1.0)
        now = time.time()
        if r:
            chunk = os.read(fd, 65536)
            eof = not chunk
            buf += chunk
            *lines, buf = buf.split(b"\n")
            for raw in lines:
                parts = raw.decode("ascii", "replace").rstrip("\r").split(";", 2)
                if len(parts) == 3 and parts[1] == root:
                    up = parse_uplink(parts[2].strip())
                    if up is not None and up[0] in nodes:
                        rec = nodes[up[0]].uplink(now, up[2], up[1])
                        rec["ts_agg"] = parts[0]
                        log.write(json.dumps(rec) + "\n")
        emit(now)
        log.flush()
    log.close()


if __name__ == "__main__":
    if len(sys.argv) not in (4, 5):
        print(__doc__)
        sys.exit(2)
    main(*sys.argv[1:])
