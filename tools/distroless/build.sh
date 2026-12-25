#!/usr/bin/env bash
# Builds the release binaries. The output only depends on the source, the version
# and the Go toolchain in go.mod.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <version> <output directory>" >&2
  exit 2
fi
version="$1"
mkdir -p "$2"
out="$(cd "$2" && pwd)"
cd "$(dirname "$0")"

export CGO_ENABLED=0 GOFLAGS=-mod=readonly GOAMD64=v1 GOARM64=v8.0
GOTOOLCHAIN="$(go mod edit -json | sed -n 's/.*"Toolchain": "\(.*\)".*/\1/p')"
export GOTOOLCHAIN
names=()
for platform in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  GOOS="${platform%/*}"
  GOARCH="${platform#*/}"
  name="distroless-tool_${GOOS}_${GOARCH}"
  if [[ "$GOOS" == windows ]]; then
    name+=.exe
  fi
  GOOS="$GOOS" GOARCH="$GOARCH" go build -trimpath -buildvcs=false \
    -ldflags "-s -w -X github.com/perplexityai/rules_distroless/tools/distroless/internal/cli.Version=$version" \
    -o "$out/$name" ./cmd/distroless-tool
  names+=("$name")
done
cd "$out"
if command -v sha256sum > /dev/null; then
  sha256sum "${names[@]}" | tee SHA256SUMS
else
  shasum -a 256 "${names[@]}" | tee SHA256SUMS
fi
