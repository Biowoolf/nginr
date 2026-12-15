#!/usr/bin/env sh
# COMPAT-01: stock-shaped config fixtures and the fail-closed gate.
# Extra arguments are passed to `cargo test` (for example, a test-name filter).
# NGINR_COMPAT_BINARY overrides the binary used for `nginr --test`; see
# tests/compat/README.md.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
cd "$repo_root"

exec cargo test --offline --locked --test compat "$@"
