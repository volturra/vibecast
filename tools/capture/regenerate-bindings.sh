#!/usr/bin/env bash
# Build the `vibecast-primitives-ffi` cdylib and (re)generate the UniFFI Python
# bindings + native library into ./generated (git-ignored). Re-run whenever the
# FFI surface changes.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"

case "$(uname -s)" in
  Darwin) lib="libvibecast_primitives_ffi.dylib" ;;
  *)      lib="libvibecast_primitives_ffi.so" ;;
esac

cd "$repo"
target="${CARGO_TARGET_DIR:-target}"
# Not --release: release builds are stripped, which removes the UniFFI metadata.
cargo build -p vibecast-primitives-ffi
cargo run -p uniffi-bindgen -- generate \
  --library "$target/debug/$lib" \
  --language python \
  --out-dir "$here/generated"

# The generated module loads the native library from its own directory. Replace the
# file instead of writing into it: a running daemon has it mapped.
cp "$target/debug/$lib" "$here/generated/$lib.new"
mv -f "$here/generated/$lib.new" "$here/generated/$lib"
echo "Wrote bindings + $lib to $here/generated/"
