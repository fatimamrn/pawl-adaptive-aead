#!/usr/bin/env bash
# Build and run the tests, from the root of the repository
set -u
export LC_ALL=C  # same file order (globs) and number format on every machine
OUT=results/context
mkdir -p "$OUT"
INC=-Ifirmware/modules/acm
SRCS="firmware/modules/acm/acm_ctx.c tests/host/acm_ctx_test.c"
STRICT="-std=c99 -Wall -Wextra -Werror -pedantic -Wconversion -Wshadow"
echo "gcc: $(gcc --version | head -1)"
echo "python: $(python3 --version)"

gcc $STRICT -O2 $INC $SRCS -o "$OUT/acm_ctx_test";            echo "B1 strict build rc=$?"
gcc -std=c99 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all \
    $INC $SRCS -o "$OUT/acm_ctx_test_san";                     echo "B2 sanitizer build rc=$?"

"$OUT/acm_ctx_test" check;                                     echo "T1 check rc=$?"
"$OUT/acm_ctx_test_san" check;                                 echo "T2 check (ASan+UBSan) rc=$?"

for s in 1 2 3 4; do
  "$OUT/acm_ctx_test" dump "$s" > "$OUT/dump_$s.txt"
  "$OUT/acm_ctx_test_san" dump "$s" | cmp -s - "$OUT/dump_$s.txt"; echo "T3 seed $s san==plain rc=$?"
  python3 tests/host/acm_ctx_ref.py "$OUT/dump_$s.txt" | tail -1
done
md5sum "$OUT"/dump_*.txt

python3 tests/host/acm_ctx_mutants.py "$OUT" | tail -13
