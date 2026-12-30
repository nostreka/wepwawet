#!/bin/sh
# Builds the release binaries of one exact commit and the manifest that binds
# them to it. Usage: build-release.sh <commit> <output directory>
set -eu

commit=$1
out=$2

git config --global --add safe.directory "$(pwd)" 2>/dev/null || true
test "$(git rev-parse HEAD)" = "$commit"
test -z "$(git status --porcelain --untracked-files=no)"
toolchain=$(go env GOVERSION)
test "$toolchain" = "go$(go list -m -f '{{.GoVersion}}')"

mkdir -p "$out"
entries=
for platform in linux/amd64 linux/arm64 darwin/arm64; do
  file="wepwawet-${platform%/*}-${platform#*/}-${commit}"
  CGO_ENABLED=0 GOOS=${platform%/*} GOARCH=${platform#*/} \
    go build -trimpath -buildvcs=false -o "$out/$file" ./cmd/wepwawet
  test "$(go version "$out/$file")" = "$out/$file: $toolchain"
  (cd "$out" && sha256sum "$file" > "$file.sha256")
  digest=$(cut -d ' ' -f 1 "$out/$file.sha256")
  entries="${entries:+$entries,
}    {\"platform\": \"$platform\", \"file\": \"$file\", \"sha256\": \"$digest\"}"
done

cat > "$out/wepwawet-release-${commit}.json" <<EOF
{
  "schemaVersion": 1,
  "product": "wepwawet",
  "sourceProject": "nostreka/wepwawet",
  "commit": "$commit",
  "go": "$toolchain",
  "artifacts": [
$entries
  ]
}
EOF
