#!/usr/bin/env python3
"""Inject defects in the gateway code and check that the tests find them."""

import os
import shutil
import subprocess
import sys

W19_OLD = (
    "        if self.before_commit is not None:\n"
    "            self.before_commit(prk, self.e + dd, seq)  # raises on a write error: nothing committed\n"
    "        if dd:\n"
)
W19_NEW = "        if dd:\n"

MUTANTS = [
    (
        "W1 floor check ignored",
        "acm_gw_crypto.py",
        "if check is not None and not check(p, pt):",
        "if False:",
    ),
    (
        "W2 replay check removed",
        "acm_gw_crypto.py",
        "if dd == 0 and self.any and seq <= self.top:",
        "if False:",
    ),
    (
        "W3 epoch window one too wide",
        "acm_gw_crypto.py",
        "if dd > self.w_eps:",
        "if dd > self.w_eps + 1:",
    ),
    (
        "W4 sender id padded on the wrong side",
        "acm_gw_crypto.py",
        'id_s.rjust(n - 6, b"\\x00")',
        'id_s.ljust(n - 6, b"\\x00")',
    ),
    (
        "W5 AAD without id_s",
        "acm_gw_crypto.py",
        "fr[HDR:], fr[:HDR] + self.id_s)",
        "fr[HDR:], fr[:HDR])",
    ),
    (
        "W6 level 2 threshold off by one",
        "acm_gateway.py",
        "2 if n >= self.n2 else",
        "2 if n > self.n2 else",
    ),
    (
        "W7 ALERT rate limit ignored",
        "acm_gateway.py",
        "(self.t_last_alert is None or t - self.t_last_alert >= self.alert_min)",
        "True",
    ),
    (
        "W8 downlink sealed in the uplink direction",
        "acm_gateway.py",
        "self.tx = C.Tx(id_s, C.DOWN)",
        "self.tx = C.Tx(id_s, C.UP)",
    ),
    (
        "W9 floor table: rank 1 always enough",
        "acm_gw_crypto.py",
        "return 1 if (k == 0 and c == 0 and th == 0) else 2",
        "return 1",
    ),
    (
        "W10 theta lag comparison inverted",
        "acm_gateway.py",
        "if req is not None and th < req:",
        "if req is not None and th > req:",
    ),
    (
        "W11 window ageing boundary",
        "acm_gateway.py",
        "while self.ev and self.ev[0] <= t - self.window:",
        "while self.ev and self.ev[0] < t - self.window:",
    ),
    (
        "W12 p95 rank off by one",
        "acm_gateway.py",
        "s[max(1, -(-95 * len(s) // 100)) - 1]",
        "s[max(1, -(-95 * len(s) // 100)) - 2]",
    ),
    (
        "W13 persistence hook never called",
        "acm_gw_crypto.py",
        "self.before_commit(prk, self.e + dd, seq)",
        "None",
    ),
    (
        "W14 restored window limit ignored",
        "acm_gw_crypto.py",
        "if dd == 0 and seq <= self.lo:",
        "if False:",
    ),
    (
        "W15 window limit not restored",
        "acm_gateway.py",
        'self.rx.lo = saved["up"]["b"]',
        "self.rx.lo = -1",
    ),
    (
        "W16 uplink bound off by one",
        "acm_gateway.py",
        'if e != up["e"] or seq > up["b"]:',
        'if e != up["e"] or seq > up["b"] + 1:',
    ),
    (
        "W17 downlink reservation not renewed",
        "acm_gateway.py",
        'if e != down["e"] or seq >= down["r"]:',
        'if e != down["e"]:',
    ),
    (
        "W18 downlink reservation not restored",
        "acm_gateway.py",
        'self.tx.e, self.tx.seq = epoch0, saved["down"]["r"]',
        "pass",
    ),
    ("W19 state written after the commit", "acm_gw_crypto.py", W19_OLD, W19_NEW),
]


def main(outdir: str, test_args: list[str]) -> int:
    src = {
        f: open(os.path.join("gateway", f)).read()
        for f in ("acm_gw_crypto.py", "acm_gateway.py", "acm_gw_state.py")
    }
    killed = 0
    for name, f, old, new in MUTANTS:
        if src[f].count(old) != 1:
            print(f"{name}: pattern not found exactly once -> ERROR")
            return 2
        d = os.path.join(outdir, "mut_gw")
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(os.path.join(d, "gateway"))
        os.makedirs(os.path.join(d, "tests", "host"))
        for g, text in src.items():
            text = text.replace(old, new) if g == f else text
            if name.startswith("W19") and g == f:
                ret = "        return OK, p, self.e, seq, pt\n"
                assert text.count(ret) == 1
                text = text.replace(
                    ret,
                    "        if self.before_commit is not None:\n"
                    "            self.before_commit(prk, self.e, seq)\n" + ret,
                )
            open(os.path.join(d, "gateway", g), "w").write(text)
        shutil.copy("tests/host/acm_gateway_test.py", os.path.join(d, "tests", "host"))
        env = dict(os.environ, ACM_ASCON_LIB=os.path.abspath("gateway/build/libacm_ascon.so"))
        args = [os.path.abspath(a) if os.path.exists(a) else a for a in test_args]
        r = subprocess.run(
            [sys.executable, os.path.join(d, "tests", "host", "acm_gateway_test.py")] + args,
            capture_output=True,
            text=True,
            env=env,
            timeout=600,
        )
        ok = r.returncode != 0
        killed += ok
        first = next(
            (ln for ln in r.stdout.splitlines() if ln.startswith("FAIL")),
            r.stderr.strip()[-80:] or "-",
        )
        print(f'{name:44s} {"killed" if ok else "SURVIVED"}  ({first[:80]})')
    print(
        f'ACM_GATEWAY_MUTANTS killed={killed}/{len(MUTANTS)} -> {"PASS" if killed == len(MUTANTS) else "FAIL"}'
    )
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    if len(sys.argv) < 4 or sys.argv[2] != "--":
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[3:]))
