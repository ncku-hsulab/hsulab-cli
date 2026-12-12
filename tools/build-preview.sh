#!/bin/sh
# Build one native preview without installing it or cleaning other release files.
set -eu
cd "$(dirname "$0")/.."
tags=
version_only=0
out=dist/preview
for arg do
  case "$arg" in
    --version-only) version_only=1 ;;
    --connect2) tags=connect2; out=dist/preview-connect2 ;;
    *) echo "usage: sh tools/build-preview.sh [--connect2] [--version-only]" >&2; exit 2 ;;
  esac
done

# Select the next patch by default. NEXT_VERSION can name a planned minor/major.
stable=$(git tag --list 'v*' --sort=-version:refname | awk '/^v[0-9]+\.[0-9]+\.[0-9]+$/ {print; exit}')
if [ -z "$stable" ]; then
  echo "No local stable release tag. Fetch release tags before building a preview." >&2
  exit 1
fi
next=${NEXT_VERSION:-${stable%.*}.$((${stable##*.} + 1))}
if ! PREVIEW_TARGET="$next" awk -v prev="$stable" 'BEGIN {
  v=ENVIRON["PREVIEW_TARGET"]
  if (v !~ /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/) exit 1
  split(substr(v,2),a,"[.]"); split(substr(prev,2),b,"[.]")
  for(i=1;i<=3;i++) if (a[i]+0 != b[i]+0) exit (a[i]+0 > b[i]+0 ? 0 : 1)
  exit 1
}'; then
  echo "NEXT_VERSION must be a stable vMAJOR.MINOR.PATCH greater than $stable" >&2
  exit 1
fi
commit=$(git rev-parse HEAD)
version="$next-dev.g$(git rev-parse --short=12 HEAD)"
if [ -n "$(git status --porcelain --untracked-files=normal)" ]; then
  version="$version+dirty"
fi
printf '%s\n' "$version"
if [ "$version_only" = 1 ]; then exit 0; fi
pkg=github.com/ncku-hsulab/hsulab-cli/internal/build
mkdir -p "$out"
CGO_ENABLED=0 go build -tags "$tags" -ldflags "-s -w -X $pkg.Version=$version -X $pkg.Commit=$commit" \
  -o "$out/hsulab$(go env GOEXE)" ./cmd/hsulab
