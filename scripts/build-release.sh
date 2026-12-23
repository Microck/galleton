#!/bin/sh
# Builds the program for every supported system into dist/, with the galleton.json
# that other programs embed: the version, and the address and checksum per system.
set -eu
cd "$(dirname "$0")/.."
version=$(go run ./cmd/galleton version)
if [ "${1-v$version}" != "v$version" ]; then
    echo "The tag is $1, but internal/core/types.go says $version." >&2
    exit 1
fi
rm -rf dist
mkdir dist
files=
for platform in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64 windows-arm64; do
    name=galleton-$platform
    case $platform in windows-*) name=$name.exe ;; esac
    CGO_ENABLED=0 GOOS=${platform%-*} GOARCH=${platform#*-} \
        go build -trimpath -buildvcs=false -ldflags "-s -w" -o "dist/$name" ./cmd/galleton
    sum=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "dist/$name")
    files="$files${files:+,}
    \"$platform\": {
      \"url\": \"https://github.com/Microck/galleton/releases/download/v$version/$name\",
      \"sha256\": \"$sum\"
    }"
done
printf '{\n  "version": "%s",\n  "files": {%s\n  }\n}\n' "$version" "$files" > dist/galleton.json
