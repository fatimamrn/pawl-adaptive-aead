#!/usr/bin/env bash
# Build and run the tests, from the root of the repository
set -u
export LC_ALL=C  # same file order (globs) and number format on every machine
OUT=results/store
M=firmware/modules/acm
MB=firmware/third_party/mbedtls
CFG=(-I"$MB/include" -I"$M" -Itests/host '-DMBEDTLS_CONFIG_FILE="acm_mbedtls_config.h"')
mkdir -p "$OUT/mbedtls" "$OUT/mbedtls_san" "$OUT/img"
echo "gcc: $(gcc --version | head -1)"
echo "python: $(python3 --version)"
echo "mbedtls: $(git -C $MB describe --tags 2>/dev/null) $(git -C $MB rev-parse --short HEAD)"
rc=0
for f in hkdf md sha256 platform_util constant_time; do
  gcc -std=c99 -O2 "${CFG[@]}" -c $MB/library/$f.c -o "$OUT/mbedtls/$f.o" || rc=1
  gcc -std=c99 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all "${CFG[@]}" -c $MB/library/$f.c -o "$OUT/mbedtls_san/$f.o" || rc=1
done
echo "B0 mbedtls objects rc=$rc"
SRC=($M/acm_store.c $M/acm_kdf.c $M/acm_profiles.c tests/host/acm_flash_sim.c tests/host/acm_store_test.c)
STRICT="-std=c99 -Wall -Wextra -Werror -pedantic -Wconversion -Wshadow"
gcc $STRICT -O2 "${CFG[@]}" "${SRC[@]}" "$OUT"/mbedtls/*.o -o "$OUT/acm_store_test"; echo "B1 strict build rc=$?"
gcc $STRICT -O2 -DACM_FLASH_PAGES=3 -DACM_STORE_PAGES=3 "${CFG[@]}" "${SRC[@]}" "$OUT"/mbedtls/*.o -o "$OUT/acm_store_test3"; echo "B2 strict build, 3 pages rc=$?"
gcc -std=c99 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all "${CFG[@]}" "${SRC[@]}" "$OUT"/mbedtls_san/*.o -o "$OUT/acm_store_test_san"; echo "B3 sanitizer build rc=$?"
"$OUT/acm_store_test" check;                 echo "T1 check (2 pages, every tear point) rc=$?"
"$OUT/acm_store_test3" check 3 | tail -1;    echo "T2 check (3 pages, 1 tear point in 3) rc=${PIPESTATUS[0]}"
"$OUT/acm_store_test_san" check 11 | tail -1; echo "T3 check (ASan+UBSan, 1 tear point in 11) rc=${PIPESTATUS[0]}"
python3 tests/host/acm_store_ref.py selftest; echo "T4 reference selftest rc=$?"
rm -f "$OUT"/img/*.bin
"$OUT/acm_store_test" dump "$OUT/img" > "$OUT/store_dump.txt"
python3 tests/host/acm_store_ref.py compare "$OUT/store_dump.txt"; echo "T5 C vs reference rc=$?"
python3 tests/host/acm_store_mutants.py "$OUT/mbedtls" "$OUT"
