#!/usr/bin/env bash
# Build and run blackhawk fuzz targets with libFuzzer.
#   scripts/fuzz.sh                 list targets
#   scripts/fuzz.sh <target> [secs] run one target (default 300 s)
#   scripts/fuzz.sh main [secs]     run every target in fuzz/
#   scripts/fuzz.sh crypto [secs]   run every target in fuzz-crypto/
#   scripts/fuzz.sh all [secs]      run every target
# FUZZ_JOBS=<n>        run up to n targets at the same time (default 1).
# FUZZ_MAX_LEN=<bytes> overrides each target's input cap (see max_len below).
# FUZZ_ASAN=1          use nightly and AddressSanitizer (fuzz-crypto/ only).
# Stable Rust: coverage flags work without nightly. fuzz/ links turso, whose
# `branches` dependency does not build on current nightly, so it runs without
# AddressSanitizer. fuzz-crypto/ has no such dependency.
set -euo pipefail
cd "$(dirname "$0")/.."
TARGET_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
export RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares --cfg fuzzing"
targets() { sed -n 's/^name = "\(.*\)"/\1/p' "$1/Cargo.toml" | tail -n +2; }
# libFuzzer -max_len per target.
max_len() {
  case "$1" in
    turn_handle_packet) echo $((256 * 1024)) ;;
    chat_frames | chat_clue_and_notice) echo 8192 ;;
    compact_pir_decode | compact_pir_query) echo $((40 * 1024)) ;;
    # A digest of one chunk is 40,965 bytes. A shorter cap would cut every valid one.
    unifomr_digest_decode) echo $((48 * 1024)) ;;
    *) echo 4096 ;;
  esac
}
if [ $# -eq 0 ]; then targets fuzz; targets fuzz-crypto; exit 0; fi
SECS="${2:-300}"
CARGO=(cargo)
if [ "${FUZZ_ASAN:-0}" = 1 ]; then
  CARGO=(cargo +nightly)
  RUSTFLAGS="$RUSTFLAGS -Zsanitizer=address"
fi

run_dir() { # directory, targets...
  local dir=$1 failed=0 running=0 t
  shift
  if [ "${FUZZ_ASAN:-0}" = 1 ] && [ "$dir" = fuzz ]; then
    echo "fuzz.sh: targets in fuzz/ do not build with AddressSanitizer" >&2
    return 2
  fi
  # fuzz-crypto/ sets debug assertions per crate in its Cargo.toml.
  [ "$dir" = fuzz ] && local -x RUSTFLAGS="$RUSTFLAGS -Cdebug-assertions"
  (cd "$dir" && "${CARGO[@]}" build --release --bins --target "$TARGET_TRIPLE")
  for t in "$@"; do
    if [ "$running" -ge "${FUZZ_JOBS:-1}" ]; then
      wait -n || failed=1
      running=$((running - 1))
    fi
    run_target "$dir" "$t" &
    running=$((running + 1))
  done
  while [ "$running" -gt 0 ]; do
    wait -n || failed=1
    running=$((running - 1))
  done
  return "$failed"
}

run_target() {
  local dir=$1 t=$2 len seeds=()
  cd "$dir"
  mkdir -p "corpus/$t" "artifacts/$t"
  [ -d "seeds/$t" ] && seeds=("seeds/$t")
  len="${FUZZ_MAX_LEN:-$(max_len "$t")}"
  # libFuzzer cuts longer inputs, so a seed above the cap is no longer valid.
  if [ -d "seeds/$t" ] && [ -n "$(find "seeds/$t" -type f -size +"$len"c)" ]; then
    echo "fuzz.sh: $t has seeds longer than max_len $len" >&2
    return 1
  fi
  echo "== $t ($SECS s, max_len $len)"
  "target/$TARGET_TRIPLE/release/$t" "corpus/$t" "${seeds[@]}" \
    -artifact_prefix="artifacts/$t/" -max_total_time="$SECS" -max_len="$len" \
    -print_final_stats=1 2>&1 | sed "s/^/$t: /"
}

mapfile -t MAIN < <(targets fuzz)
mapfile -t CRYPTO < <(targets fuzz-crypto)
case "$1" in
  all)
    run_dir fuzz "${MAIN[@]}"
    run_dir fuzz-crypto "${CRYPTO[@]}"
    ;;
  main) run_dir fuzz "${MAIN[@]}" ;;
  crypto) run_dir fuzz-crypto "${CRYPTO[@]}" ;;
  *)
    if [[ " ${CRYPTO[*]} " == *" $1 "* ]]; then
      run_dir fuzz-crypto "$1"
    elif [[ " ${MAIN[*]} " == *" $1 "* ]]; then
      run_dir fuzz "$1"
    else
      echo "fuzz.sh: unknown target '$1'" >&2
      exit 2
    fi
    ;;
esac
