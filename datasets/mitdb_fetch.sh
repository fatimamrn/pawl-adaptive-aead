#!/usr/bin/env bash
# Download the MIT-BIH annotations from PhysioNet
set -u
BASE=https://physionet.org/files/mitdb/1.0.0
DST=${1:-$HOME/phd/data/mitdb-1.0.0}
mkdir -p "$DST" || exit 1
cd "$DST" || exit 1
wget -q -N "$BASE/SHA256SUMS.txt"; echo "wget_sums_rc=$?"
wget -q -N "$BASE/RECORDS"; echo "wget_records_rc=$?"
echo "records=$(wc -l < RECORDS)"
fail=0
: > selected.sha256
while read -r r; do
  for x in atr hea dat; do
    wget -q -N "$BASE/$r.$x" || { echo "download failed: $r.$x"; fail=$((fail + 1)); }
    awk -v f="$r.$x" '$2 == f' SHA256SUMS.txt >> selected.sha256
  done
done < RECORDS
echo "download_failures=$fail"
echo "selected_lines=$(wc -l < selected.sha256) atr=$(grep -c '\.atr$' selected.sha256) hea=$(grep -c '\.hea$' selected.sha256) dat=$(grep -c '\.dat$' selected.sha256)"
echo "verified_ok=$(sha256sum -c selected.sha256 2>/dev/null | grep -c ': OK$')"
sha256sum -c --quiet selected.sha256; echo "verify_rc=$?"
sha256sum SHA256SUMS.txt RECORDS selected.sha256
