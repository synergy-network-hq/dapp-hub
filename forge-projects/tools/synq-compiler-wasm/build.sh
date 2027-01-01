#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
app_dir="$(cd "$script_dir/../.." && pwd)"
source_dir="$(cd "$script_dir/../../../../../../PortableSSD/02-Synergy-Network/04-SynQ/synq-language" && pwd)"
expected_revision=e504de35f31d58621bc21869fcdb1d99da7368ba
if [ "$(git -C "$source_dir" rev-parse HEAD)" != "$expected_revision" ]; then
  echo 'SynQ checkout does not match the saved reviewed compiler revision' >&2; exit 1
fi
# Pin the exact compiler inputs, including the uncommitted byte encoder that
# replaces the historical executable VM dependency in the canonical checkout.
expected_sources=d391d1addde570a1a76683cdb9822ac211c505e2038f715d3c01c313fa3b1fd1
actual_sources=$(cd "$source_dir" && export LC_ALL=C && shasum -a 256 compiler/Cargo.toml compiler/src/*.rs compiler/src/*.pest | shasum -a 256)
if [ "${actual_sources%% *}" != "$expected_sources" ]; then
  echo 'SynQ compiler source bytes differ from the reviewed inputs' >&2; exit 1
fi
artifact_dir="$(mktemp -d)"
trap 'rm -rf "$artifact_dir"' EXIT
wasm-pack build "$script_dir" --target web --release --no-opt --out-dir "$artifact_dir" --out-name synq_compiler --locked
mkdir -p "$app_dir/assets/compiler" "$app_dir/src/lib/ide/generated"
cp "$artifact_dir/synq_compiler.js" "$app_dir/src/lib/ide/generated/synq_compiler.js"
cp "$artifact_dir/synq_compiler.d.ts" "$app_dir/src/lib/ide/generated/synq_compiler.d.ts"
cp "$artifact_dir/synq_compiler_bg.wasm" "$app_dir/assets/compiler/synq_compiler_bg.wasm"

python3 - "$app_dir/src/lib/ide/generated/synq_compiler.js" <<'PYTHON'
import sys
from pathlib import Path
p=Path(sys.argv[1]);p.write_text(p.read_text().replace("new URL('synq_compiler_bg.wasm', import.meta.url)","new URL('../../../../assets/compiler/synq_compiler_bg.wasm', import.meta.url)"))
PYTHON
