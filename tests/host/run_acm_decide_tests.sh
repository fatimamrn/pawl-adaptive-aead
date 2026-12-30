#!/usr/bin/env bash
# Build and run the tests, from the root of the repository
set -u
export LC_ALL=C  # same file order (globs) and number format on every machine
OUT=results/decision
mkdir -p "$OUT"
M=firmware/modules/acm
SRCS="$M/acm_ctx.c $M/acm_policy.c $M/acm_decide.c $M/acm_profiles.c tests/host/acm_decide_test.c"
STRICT="-std=c99 -Wall -Wextra -Werror -pedantic -Wconversion -Wshadow"
echo "gcc: $(gcc --version | head -1)"
echo "python: $(python3 --version)"
gcc $STRICT -O2 -I$M $SRCS -o "$OUT/acm_decide_test";               echo "B1 strict build rc=$?"
gcc -std=c99 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I$M $SRCS -o "$OUT/acm_decide_test_san";                         echo "B2 sanitizer build rc=$?"
"$OUT/acm_decide_test" check;                                         echo "T1 check rc=$?"
"$OUT/acm_decide_test_san" check | tail -1;                           echo "T2 check (ASan+UBSan) rc=${PIPESTATUS[0]}"
"$OUT/acm_decide_test" table > "$OUT/table.txt"
python3 tests/host/acm_decide_ref.py $M/acm_profiles.c table "$OUT/table.txt"
grep -E '^CFG (0|11) ' "$OUT/table.txt" | cut -d' ' -f1-12
echo "admissible=$(grep -c 'l_ok=1' "$OUT/table.txt")"
for s in 1 2 3 4; do
  "$OUT/acm_decide_test" dump "$s" > "$OUT/dump_$s.txt"
  "$OUT/acm_decide_test_san" dump "$s" | cmp -s - "$OUT/dump_$s.txt"; echo "T3 seed $s san==plain rc=$?"
  python3 tests/host/acm_decide_ref.py $M/acm_profiles.c dump "$OUT/dump_$s.txt"
done
md5sum "$OUT/table.txt" "$OUT"/dump_*.txt
python3 tests/host/acm_decide_mutants.py $M/acm_profiles.c "$OUT" | tail -15
