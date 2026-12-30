#!/usr/bin/env bash
# Build and run the tests, from the root of the repository
set -u
export LC_ALL=C  # same file order (globs) and number format on every machine
OUT=results/keys
M=firmware/modules/acm
MB=firmware/third_party/mbedtls
CFG=(-I"$MB/include" -I"$M" '-DMBEDTLS_CONFIG_FILE="acm_mbedtls_config.h"')
mkdir -p "$OUT/mbedtls" "$OUT/mbedtls_san"
echo "gcc: $(gcc --version | head -1)"
echo "python: $(python3 --version)"
echo "mbedtls: $(git -C $MB describe --tags 2>/dev/null) $(git -C $MB rev-parse --short HEAD)"
rc=0
for f in hkdf md sha256 platform_util constant_time; do
  gcc -std=c99 -O2 "${CFG[@]}" -c $MB/library/$f.c -o "$OUT/mbedtls/$f.o" || rc=1
  gcc -std=c99 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all "${CFG[@]}" -c $MB/library/$f.c -o "$OUT/mbedtls_san/$f.o" || rc=1
done
echo "B0 mbedtls objects rc=$rc"
STRICT="-std=c99 -Wall -Wextra -Werror -pedantic -Wconversion -Wshadow"
gcc $STRICT -O2 "${CFG[@]}" $M/acm_kdf.c $M/acm_profiles.c tests/host/acm_kdf_test.c "$OUT"/mbedtls/*.o -o "$OUT/acm_kdf_test"; echo "B1 strict build rc=$?"
gcc -std=c99 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all "${CFG[@]}" $M/acm_kdf.c $M/acm_profiles.c tests/host/acm_kdf_test.c "$OUT"/mbedtls_san/*.o -o "$OUT/acm_kdf_test_san"; echo "B2 sanitizer build rc=$?"
"$OUT/acm_kdf_test" check;                                  echo "T1 check rc=$?"
"$OUT/acm_kdf_test_san" check | tail -1;                    echo "T2 check (ASan+UBSan) rc=${PIPESTATUS[0]}"
python3 tests/host/acm_kdf_ref.py $M/acm_profiles.c selftest; echo "T3 reference RFC 5869 rc=$?"
"$OUT/acm_kdf_test" dump > "$OUT/kdf_dump.txt"
"$OUT/acm_kdf_test_san" dump | cmp -s - "$OUT/kdf_dump.txt"; echo "T4 san==plain rc=$?"
python3 tests/host/acm_kdf_ref.py $M/acm_profiles.c compare "$OUT/kdf_dump.txt"; echo "T5 C vs reference rc=$?"
md5sum "$OUT/kdf_dump.txt"
A=firmware/apps/kdf-bench
gcc $STRICT -O2 -DKBC_HOST "${CFG[@]}" -I$A $A/kdf-bench-core.c $A/kdf-bench-host.c $M/acm_kdf.c $M/acm_profiles.c "$OUT"/mbedtls/*.o -o "$OUT/kdf_bench_host"; echo "B3 kdf-bench host predictor build rc=$?"
"$OUT/kdf_bench_host" > "$OUT/kdf_bench_host.txt"; echo "T6 host predictor rc=$?"
cat "$OUT/kdf_bench_host.txt"
echo "sha256(kdf_dump.txt)=$(sha256sum < "$OUT/kdf_dump.txt" | cut -c1-64)"
python3 tests/host/acm_kdf_mutants.py "$OUT/mbedtls" "$OUT"
