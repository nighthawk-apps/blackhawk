#!/usr/bin/env bash
# Cross-compile isolated blackhawk-rtc-ffi UniFFI core for iOS and generate
# Swift bindings + BlackhawkRtc.xcframework.
set -euo pipefail

export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BLACKHAWK_ROOT="${BLACKHAWK_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
ROOT="${WALLET_ROOT:-$(cd "$BLACKHAWK_ROOT/../nighthawk-ios-wallet" && pwd)}"
FFI_SRC="$BLACKHAWK_ROOT/crates/blackhawk-rtc-ffi"
MODULES="$ROOT/modules/Sources/BlackhawkRtc"
XCFRAMEWORK="$MODULES/BlackhawkRtc.xcframework"
export CARGO_HOME="${CARGO_HOME:-$ROOT/.cargo-home}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/rust/target}"

IOS_DEPLOY="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"

echo "Building isolated blackhawk-rtc-ffi for iOS from $FFI_SRC ..."

SIM_ONLY="${SIM_ONLY:-0}"
DEVICE_ONLY="${DEVICE_ONLY:-0}"
if [ "$SIM_ONLY" = "1" ] && [ "$DEVICE_ONLY" = "1" ]; then
  echo "SIM_ONLY and DEVICE_ONLY are mutually exclusive" >&2
  exit 1
fi

cd "$BLACKHAWK_ROOT"

if [ "$DEVICE_ONLY" != "1" ]; then
  IPHONEOS_DEPLOYMENT_TARGET="$IOS_DEPLOY" \
    cargo build --release --lib --target aarch64-apple-ios-sim -p blackhawk-rtc-ffi
  mkdir -p "$CARGO_TARGET_DIR"
  cp "$CARGO_TARGET_DIR/aarch64-apple-ios-sim/release/libblackhawk_rtc.a" \
    "$CARGO_TARGET_DIR/universal-sim-libblackhawk_rtc.a"
fi

if [ "$SIM_ONLY" != "1" ]; then
  IPHONEOS_DEPLOYMENT_TARGET="$IOS_DEPLOY" \
    cargo build --release --lib --target aarch64-apple-ios -p blackhawk-rtc-ffi
fi

mkdir -p "$MODULES"
rm -rf "$XCFRAMEWORK"

BINDGEN_OUT="$(mktemp -d)"
cargo run -p blackhawk-rtc-ffi --bin uniffi-bindgen -- generate \
    "$FFI_SRC/src/blackhawk_rtc.udl" \
    --language swift \
    --crate blackhawk_rtc \
    --config "$FFI_SRC/uniffi-bindgen.toml" \
    --metadata-no-deps \
    --out-dir "$BINDGEN_OUT" \
    --no-format

cp "$BINDGEN_OUT/BlackhawkRtc.swift" "$MODULES/BlackhawkRtc.swift"
cp "$BINDGEN_OUT/blackhawk_rtcFFI.h" "$MODULES/blackhawk_rtcFFI.h"
if [ -f "$BINDGEN_OUT/blackhawk_rtcFFI.modulemap" ]; then
  cp "$BINDGEN_OUT/blackhawk_rtcFFI.modulemap" "$MODULES/blackhawk_rtcFFI.modulemap"
fi
rm -rf "$BINDGEN_OUT"

rm -rf "$CARGO_TARGET_DIR/RtcHeaders"
mkdir -p "$CARGO_TARGET_DIR/RtcHeaders/blackhawk_rtcFFI"
cp "$MODULES/blackhawk_rtcFFI.h" "$CARGO_TARGET_DIR/RtcHeaders/blackhawk_rtcFFI/"
cp "$MODULES/blackhawk_rtcFFI.modulemap" "$CARGO_TARGET_DIR/RtcHeaders/blackhawk_rtcFFI/module.modulemap"

if [ "$SIM_ONLY" = "1" ]; then
    xcodebuild -create-xcframework \
        -library "$CARGO_TARGET_DIR/universal-sim-libblackhawk_rtc.a" \
        -headers "$CARGO_TARGET_DIR/RtcHeaders" \
        -output "$XCFRAMEWORK"
elif [ "$DEVICE_ONLY" = "1" ]; then
    xcodebuild -create-xcframework \
        -library "$CARGO_TARGET_DIR/aarch64-apple-ios/release/libblackhawk_rtc.a" \
        -headers "$CARGO_TARGET_DIR/RtcHeaders" \
        -output "$XCFRAMEWORK"
else
    xcodebuild -create-xcframework \
        -library "$CARGO_TARGET_DIR/aarch64-apple-ios/release/libblackhawk_rtc.a" \
        -headers "$CARGO_TARGET_DIR/RtcHeaders" \
        -library "$CARGO_TARGET_DIR/universal-sim-libblackhawk_rtc.a" \
        -headers "$CARGO_TARGET_DIR/RtcHeaders" \
        -output "$XCFRAMEWORK"
fi

echo "Wrote $XCFRAMEWORK"
if [ "$DEVICE_ONLY" = "1" ]; then
  echo "warning: BlackhawkRtc.xcframework now has only the device slice; simulator builds fail until this runs without DEVICE_ONLY=1." >&2
elif [ "$SIM_ONLY" = "1" ]; then
  echo "warning: BlackhawkRtc.xcframework now has only the simulator slice; device builds and archives fail until this runs without SIM_ONLY=1." >&2
fi
