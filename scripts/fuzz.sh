#!/usr/bin/env bash
# Build and run a blackhawk fuzz target with libFuzzer.
#   scripts/fuzz.sh                 list targets
#   scripts/fuzz.sh <target> [secs] run one target (default 300 s)
#   scripts/fuzz.sh all [secs]      run every target in turn
# Stable Rust: coverage flags work without nightly. turso's `branches`
# dependency does not build on current nightly, so AddressSanitizer is not
# used; the fuzzed crates are safe Rust apart from vetted FFI.
set -euo pipefail
cd "$(dirname "$0")/../fuzz"
TARGET_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
export RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares --cfg fuzzing -Cdebug-assertions"
TARGETS=$(sed -n 's/^name = "\(.*\)"/\1/p' Cargo.toml | grep -v '^blackhawk-fuzz$')
if [ $# -eq 0 ]; then echo "$TARGETS"; exit 0; fi
SECS="${2:-300}"
[ "$1" = all ] && RUN="$TARGETS" || RUN="$1"
cargo build --release --bins --target "$TARGET_TRIPLE"
for t in $RUN; do
  mkdir -p "corpus/$t" "artifacts/$t"
  echo "== $t ($SECS s)"
  "target/$TARGET_TRIPLE/release/$t" "corpus/$t" -artifact_prefix="artifacts/$t/" \
    -max_total_time="$SECS" -max_len=4096
done
