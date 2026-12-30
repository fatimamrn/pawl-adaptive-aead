#!/usr/bin/env python3
"""Write the broken variants of the ProVerif models."""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

CONTROLS = [
    (
        "NC1_profile_unbound",
        "acm_frames.pv",
        "Q3-up false: header downgrade succeeds when the profile is in neither the key derivation nor the AAD",
        [
            (
                "  out(c, (hdr, aead_enc(kdf_key(pr, p, UP), mknonce(kdf_iv(pr, p, UP), id, s), (hdr, id),",
                "  out(c, (hdr, aead_enc(kdf_key(pr, P1, UP), mknonce(kdf_iv(pr, P1, UP), id, s), ((e, s), id),",
            ),
            (
                "    aead_dec(kdf_key(pr, p, UP), mknonce(kdf_iv(pr, p, UP), id, s), ((p, e, s), id), ct) in",
                "    aead_dec(kdf_key(pr, P1, UP), mknonce(kdf_iv(pr, P1, UP), id, s), ((e, s), id), ct) in",
            ),
        ],
    ),
    (
        "NC2_no_floor_check",
        "acm_frames.pv",
        "Q4 false: frame below the floor accepted",
        [("  if r >= rm then\n", "")],
    ),
    (
        "NC3_direction_unbound",
        "acm_frames.pv",
        "reflection of an uplink frame",
        [
            (
                "  out(c, (hdr, aead_enc(kdf_key(pr, P5, DOWN), mknonce(kdf_iv(pr, P5, DOWN), id, s), (hdr, id),",
                "  out(c, (hdr, aead_enc(kdf_key(pr, P5, UP), mknonce(kdf_iv(pr, P5, UP), id, s), (hdr, id),",
            ),
            (
                "    aead_dec(kdf_key(pr, p, DOWN), mknonce(kdf_iv(pr, p, DOWN), id, s), ((p, e, s), id), ct) in",
                "    aead_dec(kdf_key(pr, p, UP), mknonce(kdf_iv(pr, p, UP), id, s), ((p, e, s), id), ct) in",
            ),
        ],
    ),
    (
        "NC7_downlink_unauthenticated",
        "acm_frames.pv",
        "Q3-down false: forged ALERT/HEARTBEAT accepted (attack A3)",
        [
            (
                "    aead_dec(kdf_key(pr, p, DOWN), mknonce(kdf_iv(pr, p, DOWN), id, s), ((p, e, s), id), ct) in",
                "    ct in",
            )
        ],
    ),
    (
        "NC4_no_freshness_check",
        "acm_replay.pv",
        "the receiver compares the sequence number with its initial value 0 instead of its stored last value "
        "(no freshness state): the lemma is false with a trace in which one frame is accepted twice; the "
        "GSVerif counter event on the stored value is removed with the check (its axiom holds only for a "
        "strictly increasing value); [maxSubset] lets ProVerif report the unprovable lemma instead of stopping "
        "(manual 2.05, section 6.2)",
        [
            ("    if last < s then", "    if 0 < s then"),
            ("      event Counter(d, id1, st1, last);\n", ""),
            (
                "(i = i' && s = s') || (i < i' && s < s') || (i > i' && s > s').",
                "(i = i' && s = s') || (i < i' && s < s') || (i > i' && s > s') [maxSubset].",
            ),
        ],
    ),
    (
        "NC5_old_prk_leaked",
        "acm_fs.pv",
        "Q5 false: PRK_0 reveals the epoch-0 samples",
        [("phase 1; out(c, prk1)", "phase 1; out(c, prk0)")],
    ),
    (
        "NC6_no_post_compromise",
        "acm_fs.pv",
        "limitation: PRK_1 reveals the epoch-2 samples (no post-compromise security)",
        [
            (
                "free samples1: bitstring [private].",
                "free samples1: bitstring [private].\nfree samples2: bitstring [private].",
            ),
            ("query attacker(samples0).", "query attacker(samples2)."),
            (
                "Frames(prk1, 1, samples1) |",
                "Frames(prk1, 1, samples1) | Frames(ratchet(prk1), 2, samples2) |",
            ),
        ],
    ),
]


def main(outdir: str) -> int:
    os.makedirs(outdir, exist_ok=True)
    for name, base, purpose, reps in CONTROLS:
        text = open(os.path.join(HERE, base)).read()
        for old, new in reps:
            if text.count(old) != 1:
                print(f"{name}: pattern not found exactly once: {old[:60]!r}")
                return 1
            text = text.replace(old, new)
        head = f"(* {name}: negative control generated from {base} by make_controls.py.\n   Expected: {purpose}. *)\n"
        open(os.path.join(outdir, name + ".pv"), "w").write(head + text)
        print(f"{name} <- {base} ({len(reps)} replacement(s))")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
