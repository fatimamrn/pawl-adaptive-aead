#!/usr/bin/env bash
# Download the BIDMC numerics from PhysioNet
set -u
BASE=https://physionet.org/files/bidmc/1.0.0
DST=${1:-$HOME/phd/data/bidmc-1.0.0}
mkdir -p "$DST/bidmc_csv" || exit 1
cd "$DST" || exit 1
wget -q -N "$BASE/SHA256SUMS.txt"; echo "wget_sums_rc=$?"
fail=0
for i in $(seq -w 1 53); do
  for f in Numerics.csv Fix.txt; do
    wget -q -N -P bidmc_csv "$BASE/bidmc_csv/bidmc_${i}_$f" || { echo "download failed: bidmc_${i}_$f"; fail=$((fail + 1)); }
  done
done
echo "download_failures=$fail"
grep -E ' \*?bidmc_csv/bidmc_[0-9]{2}_(Numerics\.csv|Fix\.txt)$' SHA256SUMS.txt > selected.sha256
echo "selected_lines=$(wc -l < selected.sha256) numerics=$(grep -c '_Numerics\.csv$' selected.sha256) fix=$(grep -c '_Fix\.txt$' selected.sha256)"
echo "verified_ok=$(sha256sum -c selected.sha256 2>/dev/null | grep -c ': OK$')"
sha256sum -c --quiet selected.sha256; echo "verify_rc=$?"
echo "files_on_disk=$(ls bidmc_csv | wc -l)"
sha256sum SHA256SUMS.txt selected.sha256
