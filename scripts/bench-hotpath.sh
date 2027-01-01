#!/usr/bin/env bash
# Hyperfine performance regression gate for blackhawk hot path (chat frame encode/decode + crypto).
# Fails if mean latency exceeds PERF_MAX_MS (default 500 ms).
set -euo pipefail

MAX_MS="${PERF_MAX_MS:-500}"
RUNS="${PERF_RUNS:-5}"
WARMUP="${PERF_WARMUP:-2}"
CRATE="${PERF_CRATE:-blackhawk-chat-frames}"

if ! command -v hyperfine >/dev/null 2>&1; then
  echo "ERROR: hyperfine is not installed" >&2
  exit 1
fi

echo "[perf-gate] Building release test binary for $CRATE..."
TEST_BIN="$(cargo test -p "$CRATE" --locked --release --no-run --message-format=json | python3 -c '
import json, sys
bins = []
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except Exception:
        continue
    if msg.get("reason") == "compiler-artifact" and msg.get("profile", {}).get("test") and msg.get("executable"):
        if msg.get("target", {}).get("name") == "frames":
            bins.append(msg["executable"])
print(bins[-1] if bins else "")
')"

if [ -z "$TEST_BIN" ] || [ ! -x "$TEST_BIN" ]; then
  echo "ERROR: could not locate release test binary for $CRATE" >&2
  exit 1
fi


PRE_OUT="$("$TEST_BIN" 2>&1)"
echo "$PRE_OUT" | grep -Eq "[1-9][0-9]* passed" || {
  echo "ERROR: expected >=1 test to pass in $TEST_BIN; output:" >&2
  echo "$PRE_OUT" >&2
  exit 1
}

OUT_JSON="$(mktemp -t bh-hyperfine-XXXXXX.json)"
trap 'rm -f "$OUT_JSON"' EXIT

echo "[perf-gate] Benchmarking $CRATE hot path with hyperfine (ceiling=${MAX_MS}ms)..."
hyperfine --warmup "$WARMUP" --runs "$RUNS" --export-json "$OUT_JSON" \
  "$TEST_BIN --quiet"

python3 - "$OUT_JSON" "$MAX_MS" <<'PYEOF'
import json, sys
path, max_ms = sys.argv[1], float(sys.argv[2])
data = json.loads(open(path, encoding="utf-8").read())
res = data["results"][0]
if "mean" in res:
    mean_ms = res["mean"] * 1000.0
    median_ms = res.get("median", res["mean"]) * 1000.0
elif "summary" in res and isinstance(res["summary"], dict):
    s = res["summary"]
    wt = s.get("time_wall_clock") or s.get("wall_time") or s
    mean_ms = wt["mean"] * 1000.0
    median_ms = wt.get("median", wt["mean"]) * 1000.0
else:
    raise AssertionError(f"unexpected hyperfine JSON keys: {list(res.keys())}")
print(f"[perf-gate] mean={mean_ms:.2f}ms median={median_ms:.2f}ms ceiling={max_ms:.0f}ms")
if mean_ms > max_ms:
    print(f"ERROR: performance regression detected ({mean_ms:.2f}ms > {max_ms:.0f}ms ceiling)", file=sys.stderr)
    sys.exit(1)
print("[perf-gate] PASS")
PYEOF
