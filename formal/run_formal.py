#!/usr/bin/env python3
"""Run the ProVerif models and compare the verdicts with queries.tsv."""

import collections
import csv
import hashlib
import os
import re
import resource
import subprocess
import sys
import time
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
MODELS = ["acm_frames.pv", "acm_replay.pv", "acm_fs.pv"]
VERDICT = re.compile(r"^RESULT (.*) (is true|is false|cannot be proved)\.$")
WORD = {"is true": "true", "is false": "false", "cannot be proved": "cannot"}
TRACE_ACCEPT = re.compile(r"^The event Accept\(([^,]+),([^,]+),(\d+),(\d+)\) is executed")


def md5(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.md5(f.read()).hexdigest()


def run(cmd: list[str]) -> tuple[int, str]:
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return r.returncode, r.stdout


def load_expected() -> collections.OrderedDict[str, list[dict[str, Any]]]:
    exp: collections.OrderedDict[str, list[dict[str, Any]]] = collections.OrderedDict()
    with open(os.path.join(HERE, "queries.tsv")) as f:
        for line in f:
            if line.startswith("#") or not line.strip():
                continue
            model, k, qid, role, prop, verdict = line.rstrip("\n").split("\t")
            exp.setdefault(model, []).append(
                {"k": int(k), "id": qid, "role": role, "property": prop, "expected": verdict}
            )
    return exp


def replay_in_trace(text: str) -> bool:
    """True if a reconstructed trace executes Accept twice with the same (node, key, seq)"""
    seen = collections.defaultdict(set)
    for line in text.splitlines():
        m = TRACE_ACCEPT.match(line)
        if m:
            seen[(m.group(1), m.group(2), m.group(4))].add(m.group(3))
    return any(len(v) >= 2 for v in seen.values())


def tex(s: str) -> str:
    for a, b in (("_", "\\_"), ("{", "\\{"), ("}", "\\}"), ("&", "\\&")):
        s = s.replace(a, b)
    return s


def main() -> int:
    pv = os.environ.get("PROVERIF", "proverif")
    rc, banner = run([pv, "-help"])
    banner = banner.splitlines()[0] if banner else ""
    if not banner.startswith("Proverif 2.05."):
        print(f"FORMAL FAIL: ProVerif 2.05 not found at {pv} (banner {banner!r})")
        return 1
    rc, ocaml = run(["ocamlopt", "-version"])
    ocaml = ocaml.strip() if rc == 0 else "unknown"
    ctl = os.path.join(HERE, "controls")
    rc, out = run([sys.executable, os.path.join(HERE, "make_controls.py"), ctl])
    if rc != 0:
        print(out + "FORMAL FAIL: make_controls.py")
        return 1
    expected = load_expected()
    logs = os.path.join(HERE, "logs")
    os.makedirs(logs, exist_ok=True)
    rows, ok_all = [], True
    print(f"{banner}  ocaml {ocaml}")
    for model, queries in expected.items():
        path = os.path.join(HERE, model) if model in MODELS else os.path.join(ctl, model)
        r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
        t0 = time.perf_counter()
        rc, out = run([pv, path])
        wall = time.perf_counter() - t0
        r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
        cpu = (r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime)
        with open(os.path.join(logs, model[:-3] + ".log"), "w") as f:
            f.write(
                f"# {banner}\n# ocaml {ocaml}\n# model {model} md5 {md5(path)}\n"
                f"# exit {rc}  user+sys {cpu:.3f} s  wall {wall:.3f} s\n"
            )
            f.write(out)
        got = [VERDICT.match(l) for l in out.splitlines()]
        got = [(m.group(1), WORD[m.group(2)]) for m in got if m]
        problems = []
        if rc != 0:
            problems.append(f"exit {rc}")
        if len(got) != len(queries):
            problems.append(f"{len(got)} RESULT lines, {len(queries)} expected")
        n_false = sum(1 for _, v in got if v == "false")
        n_trace = out.count("A trace has been found.")
        if n_false != n_trace:
            problems.append(f"{n_false} false verdicts but {n_trace} traces")
        if model.startswith("NC4") and not replay_in_trace(out):
            problems.append("no trace accepting the same seq twice")
        for i, q in enumerate(queries):
            v = got[i][1] if i < len(got) else "missing"
            st = "OK" if v == q["expected"] else "DIFF"
            if st == "DIFF":
                problems.append(f"{q['id']} {v} (expected {q['expected']})")
            rows.append(
                [
                    model,
                    q["k"],
                    q["id"],
                    q["role"],
                    q["property"],
                    q["expected"],
                    v,
                    st,
                    f"{cpu:.3f}",
                    md5(path),
                ]
            )
        ok = not problems
        ok_all &= ok
        print(
            f"{'OK  ' if ok else 'FAIL'} {model:34s} {len(got)} results  {cpu:.3f} s"
            + ("" if ok else "  " + "; ".join(problems))
        )
    with open(os.path.join(HERE, "tab5.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(
            [
                "model",
                "k",
                "id",
                "role",
                "property",
                "expected",
                "verdict",
                "status",
                "model_user_sys_s",
                "model_md5",
            ]
        )
        w.writerows(rows)
    with open(os.path.join(HERE, "tab5.tex"), "w") as f:
        f.write("% generated by formal/run_formal.py; time = user+sys of the whole model run\n")
        f.write(
            "\\begin{tabular}{llllr}\n\\hline\nModel & Query & Property & Verdict & Time (s)\\\\\n\\hline\n"
        )
        for r in rows:
            if r[3] in ("main", "target"):
                f.write(f"{tex(r[0])} & {tex(r[2])} & {tex(r[4])} & {r[6]} & {r[8]}\\\\\n")
        f.write("\\hline\n\\end{tabular}\n")
    n_ok = sum(1 for r in rows if r[7] == "OK")
    print(f"{'FORMAL PASS' if ok_all else 'FORMAL FAIL'} {n_ok}/{len(rows)} verdicts as expected")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
