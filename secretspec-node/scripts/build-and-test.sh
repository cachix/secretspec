#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

target="$(rustc -vV | sed -n 's/^host: //p' | tr -d '\r')"
profile="${SECRETSPEC_NODE_PROFILE:-release}"

# Build the CLI for the schema test in the same Cargo invocation as the addon
# so both targets share one build of the resolver and its dependencies.
bash scripts/build-addon.sh --target "$target" --package secretspec-node-native \
  -- --package secretspec --lib --bin secretspec

target_dir="$(cargo metadata --no-deps --format-version 1 \
  | node -p 'JSON.parse(require("node:fs").readFileSync(0, "utf8")).target_directory')"
cli="$target_dir/$target/$profile/secretspec"
if [[ "$target" == *-windows-* ]]; then
  cli+=".exe"
fi

SECRETSPEC_BIN="$cli" node --test
