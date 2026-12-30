#!/usr/bin/env bash
# Get the two crypto libraries, at the versions used in the article
set -eu
cd "$(dirname "$0")/firmware"
mkdir -p third_party
git clone https://github.com/ascon/ascon-c.git third_party/ascon-c
git -C third_party/ascon-c checkout 446347f21b209f3921c65ece70027c366cbe1693
git clone --branch mbedtls-3.6.7 --depth 1 https://github.com/Mbed-TLS/mbedtls.git third_party/mbedtls
