#!/usr/bin/env bash
# Short deterministic-start parser fuzz runs, not a substitute for long fuzzing.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/fuzz}"
CORPUS="$CARGO_TARGET_DIR/corpus"
rm -rf "$CORPUS"
mkdir -p "$CORPUS"
cp -a fuzz/corpus/. "$CORPUS/"
RUNS="${FUZZ_RUNS:-1000}"
# cargo-fuzz otherwise defaults to musl on Linux; ASan uses the host GNU target.
FUZZ_TARGET="${CARGO_FUZZ_TARGET:-x86_64-unknown-linux-gnu}"
for target in response_jwe credential_request; do
  echo "=== fuzz $target ($RUNS runs) ==="
  cargo +nightly fuzz run "$target" "$CORPUS/$target" --target "$FUZZ_TARGET" -- \
    -runs="$RUNS" -max_len=65536 -timeout=5 -rss_limit_mb=2048
done
