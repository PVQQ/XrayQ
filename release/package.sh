#!/usr/bin/env bash
# Build the same ZIP and checksum locally and in GitHub Actions.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOOS="${GOOS:-linux}" GOARCH="${GOARCH:-amd64}" CGO_ENABLED=0
version="${1:-v$(awk -F '"' '/^[[:space:]]*version[[:space:]]*=/ {print $2}' cmd/version.go)}"
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+-multi\.[0-9]+$ ]] || { echo "Invalid release tag" >&2; exit 1; }
platform=$(jq -er --arg key "$GOOS-$GOARCH${GOARM:-}" '.[$key].friendlyName' .github/build/friendly-filenames.json)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
flags="-s -w -buildid= -X $(go list -m -f '{{.Path}}')/cmd.version=${version#v}"
exe=xrayq
if [[ $GOOS == windows ]]; then exe=xrayq.exe; fi
go build -buildvcs=false -mod=readonly -trimpath -ldflags "$flags" -o "$work/$exe" .
if [[ $GOARCH == mips || $GOARCH == mipsle ]]; then
    GOMIPS=softfloat go build -buildvcs=false -mod=readonly -trimpath -ldflags "$flags" -o "$work/xrayq_softfloat" .
fi
if [[ $GOOS == "$(go env GOHOSTOS)" && $GOARCH == "$(go env GOHOSTARCH)" ]]; then
    "$work/$exe" version | grep -F "XrayQ ${version#v} "
fi
cp LICENSE README.md release/config/{dns.json,route.json,custom_inbound.json,custom_outbound.json,rulelist} "$work/"
sh release/geodata.sh "$work"
cp release/config/config.yml.example "$work/config.yml"
cp release/config/multi-sni.yml.example "$work/"
mkdir -p dist
out="$PWD/dist"
file="XrayQ-$platform.zip"
(cd "$work" && zip -q -X "$out/$file.new.zip" ./*)
mv "$out/$file.new.zip" "$out/$file"
(cd dist && sha256sum "$file" > "$file.sha256")
