#!/usr/bin/env bash
# Build and run the check of the propositions
set -u
export LC_ALL=C  # same file order (globs) and number format on every machine
OUT=results/propositions
M=firmware/modules/acm
MB=firmware/third_party/mbedtls
AC=firmware/third_party/ascon-c
A=$AC/crypto_aead/asconaead128/opt32
CFG=(-I"$M" -I"$MB/include" -I"$A" -I"$AC/tests" -Ifirmware/apps/node '-DMBEDTLS_CONFIG_FILE="acm_mbedtls_config.h"')
SRC=(formal/proofs/prop_check.c $M/acm_decide.c $M/acm_policy.c $M/acm_profiles.c $M/acm_ctx.c
     firmware/apps/node/node-e0-cfg.c)
mkdir -p "$OUT"
echo "gcc: $(gcc --version | head -1)"
gcc -std=c99 -Wall -Wextra -Werror -pedantic -Wconversion -Wshadow -O2 "${CFG[@]}" "${SRC[@]}" \
    -o "$OUT/prop_check"; echo "B1 strict build rc=$?"
gcc -std=c99 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all "${CFG[@]}" "${SRC[@]}" \
    -o "$OUT/prop_check_san"; echo "B2 sanitizer build rc=$?"
"$OUT/prop_check" > "$OUT/prop_check.txt"; echo "T1 run rc=$?"
"$OUT/prop_check_san" > "$OUT/prop_check_san.txt" 2> "$OUT/prop_check_san.err"; echo "T2 run (ASan+UBSan) rc=$?"
cmp -s "$OUT/prop_check.txt" "$OUT/prop_check_san.txt"; echo "T3 same output rc=$? san_stderr_bytes=$(wc -c < "$OUT/prop_check_san.err")"
cat "$OUT/prop_check.txt"
md5sum "$OUT/prop_check.txt"
