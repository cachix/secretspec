#!/usr/bin/env bash
# Stage the shared conformance fixtures inside Cabal's package root.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 OUTPUT_DIRECTORY" >&2
  exit 2
fi

mkdir -p "$1"
output_directory="$(cd "$1" && pwd)"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
staging="$(mktemp -d)"
trap 'rm -rf -- "$staging"' EXIT

sdk="$repo_root/secretspec-hs"
cp -R "$sdk/secretspec.cabal" "$sdk/LICENSE" "$sdk/README.md" \
  "$sdk/src" "$sdk/examples" "$sdk/test" "$staging/"
mkdir -p "$staging/test/fixtures"
cp -R "$repo_root/conformance/fixtures/." "$staging/test/fixtures/"

cd "$staging"
cabal sdist --output-directory "$output_directory"
