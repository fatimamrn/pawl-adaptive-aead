#!/usr/bin/env bash
# Build the Ascon library used by the gateway
set -eu
AC=firmware/third_party/ascon-c
A=$AC/crypto_aead/asconaead128/opt32
mkdir -p gateway/build
gcc -std=c99 -O2 -fPIC -shared -I"$A" -I"$AC/tests" -Ifirmware/modules/acm \
    firmware/modules/acm/acm_ascon.c "$A/permutations.c" -o gateway/build/libacm_ascon.so
echo "ascon-c $(git -C $AC rev-parse --short HEAD 2>/dev/null) -> gateway/build/libacm_ascon.so"
