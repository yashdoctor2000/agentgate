#!/usr/bin/env bash
# Builds the release downloads into ./dist: one archive per OS and CPU, plus
# SHA256SUMS.txt. The CI release job runs this; you can run it locally too:
#
#   bash scripts/build-release.sh v0.1.0
#
# Needs: go, zip, tar, sha256sum. No C compiler: the SQLite driver is pure Go.
set -euo pipefail

version="${1:?usage: build-release.sh vX.Y.Z}"
if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
  echo "version must look like v1.2.3 or v1.2.3-rc1, got: $version" >&2
  exit 1
fi

cd "$(dirname "$0")/.."
rm -rf dist
mkdir dist

targets="windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64"

for target in $targets; do
  os="${target%/*}"
  arch="${target#*/}"
  name="agentgate_${version}_${os}_${arch}"
  stage="dist/$name"
  mkdir "$stage"

  ext=""
  [[ "$os" == "windows" ]] && ext=".exe"

  for cmd in agentgate agentgate-hook; do
    # -X sets the version string the program prints; -s -w shrinks the file.
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
      go build -trimpath -ldflags "-s -w -X main.version=${version#v}" \
      -o "$stage/$cmd$ext" "./cmd/$cmd"
  done
  cp README.md "$stage/"

  if [[ "$os" == "windows" ]]; then
    (cd dist && zip -qr "$name.zip" "$name")
  else
    tar -C dist -czf "dist/$name.tar.gz" "$name"
  fi
  rm -rf "$stage"
  echo "built $name"
done

(cd dist && sha256sum ./*.zip ./*.tar.gz | sed 's|\./||' > SHA256SUMS.txt)
echo
cat dist/SHA256SUMS.txt
