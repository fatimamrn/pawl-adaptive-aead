#!/usr/bin/env bash
# Build and run the tests, from the root of the repository
set -u
export LC_ALL=C  # same file order (globs) and number format on every machine
OUT=results/frame
M=firmware/modules/acm
MB=firmware/third_party/mbedtls
AC=firmware/third_party/ascon-c
A=$AC/crypto_aead/asconaead128/opt32
PY=${PY:-.venv/bin/python}
CFG=(-I"$MB/include" -I"$M" -I"$A" -I"$AC/tests" '-DMBEDTLS_CONFIG_FILE="acm_mbedtls_config.h"')
SAN=(-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all)
mkdir -p "$OUT/objs" "$OUT/objs_san"
echo "gcc: $(gcc --version | head -1)"
echo "python: $($PY --version) cryptography $($PY -c 'import cryptography; print(cryptography.__version__)')"
echo "mbedtls: $(git -C $MB describe --tags 2>/dev/null) ascon-c: $(git -C $AC rev-parse --short HEAD)"
rc=0
for f in hkdf md sha256 platform_util constant_time aes ccm block_cipher chacha20 poly1305 chachapoly; do
  gcc -std=c99 -O2 "${CFG[@]}" -c $MB/library/$f.c -o "$OUT/objs/$f.o" || rc=1
  gcc -std=c99 "${SAN[@]}" "${CFG[@]}" -c $MB/library/$f.c -o "$OUT/objs_san/$f.o" || rc=1
done
for f in $A/permutations.c $M/acm_ascon.c $M/acm_aead.c; do
  b=$(basename $f .c)
  gcc -std=c99 -O2 "${CFG[@]}" -c $f -o "$OUT/objs/$b.o" || rc=1
  gcc -std=c99 "${SAN[@]}" "${CFG[@]}" -c $f -o "$OUT/objs_san/$b.o" || rc=1
done
echo "B0 library objects rc=$rc"
SRC=($M/acm_frame.c $M/acm_kdf.c $M/acm_profiles.c $M/acm_policy.c tests/host/acm_frame_test.c)
STRICT="-std=c99 -Wall -Wextra -Werror -pedantic -Wconversion -Wsign-conversion -Wshadow"
gcc $STRICT -O2 "${CFG[@]}" "${SRC[@]}" "$OUT"/objs/*.o -o "$OUT/acm_frame_test"; echo "B1 strict build rc=$?"
gcc -std=c99 "${SAN[@]}" "${CFG[@]}" "${SRC[@]}" "$OUT"/objs_san/*.o -o "$OUT/acm_frame_test_san"; echo "B2 sanitizer build rc=$?"
"$OUT/acm_frame_test" check;                     echo "T1 check rc=$?"
"$OUT/acm_frame_test_san" check | tail -1;       echo "T2 check (ASan+UBSan) rc=${PIPESTATUS[0]}"
"$OUT/acm_frame_test" vectors > "$OUT/frame_vectors.txt"
$PY tests/host/acm_frame_ref.py vectors "$OUT/frame_vectors.txt"; echo "T3 vectors vs reference rc=$?"
for s in 1 2 3 4; do
  "$OUT/acm_frame_test" scenario $s > "$OUT/frame_scn_$s.txt"
  $PY tests/host/acm_frame_ref.py scenario "$OUT/frame_scn_$s.txt"; echo "T4 scenario $s vs reference rc=$?"
done
"$OUT/acm_frame_test_san" vectors | cmp -s - "$OUT/frame_vectors.txt" && "$OUT/acm_frame_test_san" scenario 1 | cmp -s - "$OUT/frame_scn_1.txt"; echo "T5 san == plain rc=$?"
md5sum "$OUT/frame_vectors.txt" "$OUT"/frame_scn_*.txt
$PY tests/host/acm_frame_mutants.py "$OUT/objs" "$OUT" "${CFG[@]}"
