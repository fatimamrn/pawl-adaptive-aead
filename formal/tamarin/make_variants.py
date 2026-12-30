#!/usr/bin/env python3
"""Write the variants of the Tamarin model."""

import os
import sys
from collections.abc import Iterator

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = "acm_restart.spthy"

BOUNDS = """// search bound (restrictions only remove traces: a trace found here is a trace of the
// unrestricted theory)
restriction single_node:
  "All n1 k1 n2 k2 #a #b. Init(n1, k1) @ #a & Init(n2, k2) @ #b ==> #a = #b"

restriction single_reboot:
  "All n1 n2 #a #b. Reboot(n1) @ #a & Reboot(n2) @ #b ==> #a = #b"

restriction bounded_accept:
  "All n1 k1 s1 m1 n2 k2 s2 m2 n3 k3 s3 m3 #a #b #c.
     Accept(n1, k1, s1, m1) @ #a & Accept(n2, k2, s2, m2) @ #b & Accept(n3, k3, s3, m3) @ #c
     ==> #a = #b | #b = #c | #a = #c"

restriction bounded_persist:
  "All n1 n2 n3 #a #b #c. Persist(n1) @ #a & Persist(n2) @ #b & Persist(n3) @ #c
     ==> #a = #b | #b = #c | #a = #c"

"""

EXEC = """lemma executable:
  exists-trace
  "Ex nid k m1 m2 #i #r #j.
     Accept(nid, k, %1 %+ %1, m1) @ #i & Reboot(nid) @ #r
     & Accept(nid, k, %1 %+ %1 %+ %1 %+ %1, m2) @ #j & #i < #r & #r < #j"

end
"""

ANTI_REPLAY = """// Q3 anti-replay across restarts: the same frame is never accepted twice
lemma no_replay:
  "All nid k s m #i #j. Accept(nid, k, s, m) @ #i & Accept(nid, k, s, m) @ #j ==> #i = #j"

// stronger form: a sequence number is accepted at most once, whatever the payloads
lemma seq_unique:
  "All nid k s m m2 #i #j. Accept(nid, k, s, m) @ #i & Accept(nid, k, s, m2) @ #j ==> #i = #j"

end
"""


def cut(text: str, start: str, end: str) -> str:
    """remove text[start marker : end marker) (both markers must occur exactly once)"""
    for m in (start, end):
        if text.count(m) != 1:
            raise ValueError(f"marker not found exactly once: {m[:50]!r}")
    s, e = text.index(start), text.index(end)
    return text[:s] + text[e:]


def lemmas_from(text: str, marker: str = "// helper lemmas") -> str:
    if text.count(marker) != 1:
        raise ValueError("helper-lemma marker")
    return text[: text.index(marker)]


def replace_once(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise ValueError(f"pattern not found exactly once: {old[:50]!r}")
    return text.replace(old, new)


def variants(t: str) -> Iterator[tuple[str, str, str]]:
    rules = cut(t, "// the gateway may raise the disk bound", "// commit: fresh")
    rules = lemmas_from(rules)
    yield "T1X_executable", "exists-trace sanity on a restricted copy", rules + BOUNDS + EXEC
    tc1 = replace_once(
        rules, "    [ Ram(nid, %b), Disk(nid, %b) ]", "    [ Ram(nid, %1), Disk(nid, %b) ]"
    )
    yield "TC1_ram_only", "F1: restart from the initial state -> replay", tc1 + BOUNDS + ANTI_REPLAY
    tc2 = replace_once(rules, "_restrict(%s << %b %+ %1), ", "")
    yield "TC2_write_after_commit", "W19: commit before the disk write -> replay", tc2 + BOUNDS + ANTI_REPLAY


def main(outdir: str) -> int:
    os.makedirs(outdir, exist_ok=True)
    t = open(os.path.join(HERE, BASE)).read()
    for name, purpose, text in variants(t):
        text = text.replace("theory acm_restart\n", f"theory {name}\n", 1)
        head = f"/* {name}: generated from {BASE} by make_variants.py. {purpose}. */\n"
        open(os.path.join(outdir, name + ".spthy"), "w").write(head + text)
        print(f"{name} <- {BASE}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
