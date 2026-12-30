#!/usr/bin/env bash
# Build and run the tests, from the root of the repository
set -u
export LC_ALL=C  # same file order (globs) and number format on every machine
OUT=results/gateway
M=firmware/modules/acm
MB=firmware/third_party/mbedtls
AC=firmware/third_party/ascon-c
A=$AC/crypto_aead/asconaead128/opt32
KAT=$AC/crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt
PY=${PY:-.venv/bin/python}
CFG=(-I"$MB/include" -I"$M" -I"$A" -I"$AC/tests" '-DMBEDTLS_CONFIG_FILE="acm_mbedtls_config.h"')
STRICT="-std=c99 -Wall -Wextra -Werror -pedantic -Wconversion -Wsign-conversion -Wshadow"
mkdir -p "$OUT/objs"
echo "gcc: $(gcc --version | head -1)"
echo "python: $($PY --version) cryptography $($PY -c 'import cryptography; print(cryptography.__version__)')"
echo "mbedtls: $(git -C $MB describe --tags 2>/dev/null) ascon-c: $(git -C $AC rev-parse --short HEAD)"
bash gateway/build_ascon_lib.sh; echo "B0 ascon shared library rc=$?"
rc=0
for f in hkdf md sha256 platform_util constant_time aes ccm block_cipher chacha20 poly1305 chachapoly; do
  gcc -std=c99 -O2 "${CFG[@]}" -c $MB/library/$f.c -o "$OUT/objs/$f.o" || rc=1
done
for f in $A/permutations.c $M/acm_ascon.c $M/acm_aead.c; do
  gcc -std=c99 -O2 "${CFG[@]}" -c $f -o "$OUT/objs/$(basename $f .c).o" || rc=1
done
echo "B1 library objects rc=$rc"
NODE=($M/acm_frame.c $M/acm_kdf.c $M/acm_profiles.c $M/acm_policy.c)
gcc $STRICT -O2 "${CFG[@]}" "${NODE[@]}" tests/host/acm_frame_test.c "$OUT"/objs/*.o -o "$OUT/acm_frame_test"
echo "B2 acm_frame_test (3.3c) rc=$?"
gcc $STRICT -O2 "${CFG[@]}" "${NODE[@]}" tests/host/acm_gw_interop.c "$OUT"/objs/*.o -o "$OUT/acm_gw_interop"
echo "B3 node interop tool (strict) rc=$?"
"$OUT/acm_frame_test" vectors > "$OUT/frame_vectors.txt"
for s in 1 2 3 4; do "$OUT/acm_frame_test" scenario $s > "$OUT/frame_scn_$s.txt"; done
md5sum "$OUT/frame_vectors.txt" "$OUT"/frame_scn_*.txt
ARGS=("$KAT" "$OUT/frame_vectors.txt" "$OUT/frame_scn_1.txt" "$OUT/frame_scn_2.txt" "$OUT/frame_scn_3.txt"
      "$OUT/frame_scn_4.txt" --interop "$OUT/acm_gw_interop")
$PY tests/host/acm_gateway_test.py "${ARGS[@]}"; echo "T1 gateway tests rc=$?"
$PY tests/host/acm_gateway_mutants.py "$OUT" -- "${ARGS[@]}"; echo "T2 gateway mutants rc=$?"
