#!/bin/sh
# MetaCubeX/meta-rules-dat release snapshot, 2026-12-18
# https://github.com/MetaCubeX/meta-rules-dat/tree/725a031cddf169efd8b336cf7e2ade7d58f375d1
# Keep both gzip files and digests together. Builds never track a moving branch.
set -eu
dest=${1:?supply an output directory}
src=$(dirname "$0")/geodata
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for file in geoip.dat geosite.dat; do
    gzip -dc "$src/$file.gz" > "$tmp/$file"
done
(cd "$tmp" && sha256sum -c -) < "$src/SHA256SUMS"
cp "$tmp/geoip.dat" "$tmp/geosite.dat" "$dest/"
