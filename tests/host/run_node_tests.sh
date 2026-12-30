#!/usr/bin/env bash
# Build and run the tests, from the root of the repository
set -u
export LC_ALL=C  # same file order (globs) and number format on every machine
OUT=results/node
M=firmware/modules/acm
MB=firmware/third_party/mbedtls
AC=firmware/third_party/ascon-c
A=$AC/crypto_aead/asconaead128/opt32
PY=${PY:-.venv/bin/python}
CFG=(-I"$MB/include" -I"$M" -I"$A" -I"$AC/tests" -Ifirmware/apps/node -Itests/host
     '-DMBEDTLS_CONFIG_FILE="acm_mbedtls_config.h"')
STRICT="-std=c99 -Wall -Wextra -Werror -pedantic -Wconversion -Wsign-conversion -Wshadow"
SAN=(-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all)
MODS=($M/acm_node.c $M/acm_ctx.c $M/acm_policy.c $M/acm_decide.c $M/acm_baseline.c $M/acm_profiles.c $M/acm_kdf.c
      $M/acm_frame.c $M/acm_store.c firmware/apps/node/node-e0-cfg.c tests/host/node_sim.c
      tests/host/acm_flash_sim.c)
LIBS=(hkdf md sha256 platform_util constant_time aes ccm block_cipher chacha20 poly1305 chachapoly)
mkdir -p "$OUT/objs"
echo "gcc: $(gcc --version | head -1)"
echo "python: $($PY --version) cryptography $($PY -c 'import cryptography; print(cryptography.__version__)')"
bash gateway/build_ascon_lib.sh; echo "B0 gateway ascon library rc=$?"
rc=0
for f in "${LIBS[@]}"; do gcc -std=c99 -O2 "${CFG[@]}" -c $MB/library/$f.c -o "$OUT/objs/$f.o" || rc=1; done
for f in $A/permutations.c $M/acm_ascon.c $M/acm_aead.c; do
  gcc -std=c99 -O2 "${CFG[@]}" -c $f -o "$OUT/objs/$(basename $f .c).o" || rc=1
done
echo "B1 library objects rc=$rc"
gcc $STRICT -O2 "${CFG[@]}" "${MODS[@]}" "$OUT"/objs/*.o -o "$OUT/node_sim"; echo "B2 node_sim strict rc=$?"
gcc -std=c99 "${SAN[@]}" "${CFG[@]}" "${MODS[@]}" $M/acm_aead.c $M/acm_ascon.c $A/permutations.c \
    $(for f in "${LIBS[@]}"; do echo $MB/library/$f.c; done) -o "$OUT/node_sim_san"; echo "B3 node_sim ASan+UBSan rc=$?"
$PY tests/host/node_e2e.py "$OUT/node_sim" "$OUT/work" | grep -v node_stats; echo "T1 end-to-end rc=${PIPESTATUS[0]}"
$PY tests/host/node_e2e.py "$OUT/node_sim_san" "$OUT/work_san" | grep -E '^(FAIL|NODE_E2E)'; echo "T2 end-to-end (ASan+UBSan) rc=${PIPESTATUS[0]}"
$PY tests/host/node_mutants.py "$OUT" "$OUT/work_mut"; echo "T3 node mutants rc=$?"
HYP=("${MODS[@]/tests\/host\/node_sim.c/tests/host/node_hyp_test.c}")
gcc $STRICT -O2 "${CFG[@]}" "${HYP[@]}" "$OUT"/objs/*.o -o "$OUT/node_hyp"; echo "B4 node_hyp strict rc=$?"
"$OUT/node_hyp"; echo "T4 boot hypothesis checks rc=$?"
gcc -std=c99 "${SAN[@]}" "${CFG[@]}" "${HYP[@]}" $M/acm_aead.c $M/acm_ascon.c $A/permutations.c \
    $(for f in "${LIBS[@]}"; do echo $MB/library/$f.c; done) -o "$OUT/node_hyp_san"; echo "B5 node_hyp ASan+UBSan rc=$?"
"$OUT/node_hyp_san" | grep -E '^NODE_HYP (PASS|FAIL)'; echo "T5 boot hypothesis checks (ASan+UBSan) rc=${PIPESTATUS[0]}"
