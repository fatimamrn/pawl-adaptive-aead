#!/usr/bin/env bash
# Build and run the injection attacks. Optional argument: the C table of a BIDMC record
set -eu
OUT=results/attack
PY=${PY:-.venv/bin/python}
M=firmware/modules/acm
MB=firmware/third_party/mbedtls
AC=firmware/third_party/ascon-c
A=$AC/crypto_aead/asconaead128/opt32
mkdir -p "$OUT"
REC=${1:-$OUT/rec.c}
[ $# -ge 1 ] || "$PY" datasets/gen_record_tables.py synth-bidmc "$REC"
bash gateway/build_ascon_lib.sh
LIBS=()
for f in hkdf md sha256 platform_util constant_time aes ccm block_cipher chacha20 poly1305 chachapoly; do
  LIBS+=("$MB/library/$f.c")
done
gcc -std=c99 -Wall -Wextra -O2 -DACM_REC_KIND=1 '-DMBEDTLS_CONFIG_FILE="acm_mbedtls_config.h"' \
  -I"$MB/include" -I"$M" -I"$A" -I"$AC/tests" -Ifirmware/apps/node -Ifirmware/apps/node6 -Itests/host \
  tests/host/attack_sim.c "$REC" tests/host/acm_flash_sim.c \
  "$M"/acm_{replay,node,ctx,policy,decide,baseline,kdf,frame,store,aead,ascon}.c \
  firmware/apps/node/node-e0-cfg.c firmware/apps/node6/{node6-cfg,acm_profiles_e6}.c \
  "$A/permutations.c" "${LIBS[@]}" -o "$OUT/attack_sim"
"$PY" tests/host/attack_injection.py "$OUT/attack_sim" "$OUT/attack_injection.csv"
