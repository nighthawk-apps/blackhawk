#!/usr/bin/env bash
# Cross-compile isolated blackhawk-rtc-ffi (UniFFI cdylib) for Android ABIs
# and generate Kotlin bindings into com.nighthawkapps.lib.uniffi.blackhawk_rtc.
set -euo pipefail

export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BLACKHAWK_ROOT="${BLACKHAWK_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
ROOT="${WALLET_ROOT:-$(cd "$BLACKHAWK_ROOT/../nighthawk-android-wallet" && pwd)}"
ARTIFACTS="$ROOT/artifacts/mobile-ffi"
ANDROID_API="${ANDROID_API:-27}"

pinned_ndk_version() {
  if [[ -n "${ANDROID_NDK_VERSION:-}" ]]; then
    printf '%s' "$ANDROID_NDK_VERSION"
    return
  fi
  local gp="$ROOT/gradle.properties" v
  if [[ -f "$gp" ]]; then
    v="$(awk -F= '/^[[:space:]]*ANDROID_NDK_VERSION=/{gsub(/\r/,"",$2); gsub(/ /,"",$2); print $2; exit}' "$gp")"
    if [[ -n "$v" ]]; then
      printf '%s' "$v"
      return
    fi
  fi
  printf '%s' "30.0.16248370"
}

resolve_ndk_home() {
  local pinned found_rev c sdk
  pinned="$(pinned_ndk_version)"

  for c in ${ANDROID_NDK_HOME:+"$ANDROID_NDK_HOME"} ${ANDROID_NDK_ROOT:+"$ANDROID_NDK_ROOT"}; do
    if [[ -f "$c/source.properties" ]]; then
      found_rev="$(awk -F= '/^Pkg\.Revision/{gsub(/[ \r]/,"",$2); print $2; exit}' "$c/source.properties")"
      if [[ "$found_rev" == "$pinned" ]]; then
        printf '%s' "$c"
        return
      fi
      echo "error: NDK at $c is ${found_rev:-unknown}, expected ${pinned} (gradle.properties ANDROID_NDK_VERSION)." >&2
      exit 1
    fi
    if [[ -f "$c/$pinned/source.properties" ]]; then
      printf '%s' "$c/$pinned"
      return
    fi
  done

  for sdk in ${ANDROID_HOME:+"$ANDROID_HOME"} ${ANDROID_SDK_ROOT:+"$ANDROID_SDK_ROOT"}; do
    if [[ -f "$sdk/ndk/$pinned/source.properties" ]]; then
      printf '%s' "$sdk/ndk/$pinned"
      return
    fi
  done

  echo "error: Android NDK ${pinned} not found." >&2
  exit 1
}

target_env_prefix() {
  echo "$1" | tr '[:lower:]' '[:upper:]' | tr '-' '_'
}

ndk_prebuilt_dir() {
  find "$NDK/toolchains/llvm/prebuilt" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -1
}

ndk_sysroot_lib_dir() {
  local abi="$1" triple
  case "$abi" in
    arm64-v8a) triple="aarch64-linux-android" ;;
    armeabi-v7a) triple="arm-linux-androideabi" ;;
    x86) triple="i686-linux-android" ;;
    x86_64) triple="x86_64-linux-android" ;;
    *) echo "unsupported abi: $abi" >&2; exit 1 ;;
  esac
  echo "$(ndk_prebuilt_dir)/sysroot/usr/lib/${triple}/${ANDROID_API}"
}

configure_ndk_link_for_abi() {
  local abi="$1" rust_triple clang_triple target_prefix ndk_lib_dir bin_dir
  case "$abi" in
    arm64-v8a)
      rust_triple="aarch64-linux-android"
      clang_triple="aarch64-linux-android"
      ;;
    armeabi-v7a)
      rust_triple="armv7-linux-androideabi"
      clang_triple="armv7a-linux-androideabi"
      ;;
    x86)
      rust_triple="i686-linux-android"
      clang_triple="i686-linux-android"
      ;;
    x86_64)
      rust_triple="x86_64-linux-android"
      clang_triple="x86_64-linux-android"
      ;;
    *)
      echo "unsupported abi: $abi" >&2
      exit 1
      ;;
  esac
  target_prefix="$(target_env_prefix "$rust_triple")"
  ndk_lib_dir="$(ndk_sysroot_lib_dir "$abi")"
  bin_dir="$(ndk_prebuilt_dir)/bin"

  export "AR_${target_prefix}=${bin_dir}/llvm-ar"
  export "CARGO_TARGET_${target_prefix}_AR=${bin_dir}/llvm-ar"
  export "CC_${target_prefix}=${bin_dir}/${clang_triple}${ANDROID_API}-clang"
  export "CXX_${target_prefix}=${bin_dir}/${clang_triple}${ANDROID_API}-clang++"
  export "RANLIB_${target_prefix}=${bin_dir}/llvm-ranlib"

  local flags="-L native=${ndk_lib_dir} -C link-arg=-Wl,-z,max-page-size=16384"
  if [[ "${FDROID_BUILD:-0}" == "1" ]]; then
    local root_real blackhawk_real cargo_home sysroot prefix_maps
    root_real="$(cd "$ROOT" && pwd -P)"
    blackhawk_real="$(cd "$BLACKHAWK_ROOT" && pwd -P)"
    cargo_home="$(cd "$CARGO_HOME" && pwd -P)"
    sysroot="$(rustc --print sysroot)"
    flags+=" -C codegen-units=1"
    flags+=" -C link-arg=-Wl,--build-id=none"
    flags+=" --remap-path-prefix=${cargo_home}=/cargo"
    flags+=" --remap-path-prefix=${sysroot}=/sysroot"
    flags+=" --remap-path-prefix=${root_real}=/buildroot"
    flags+=" --remap-path-prefix=${blackhawk_real}=/blackhawk"
    flags+=" --remap-path-prefix=${HOME}=/home"
    flags+=" --remap-path-prefix=/home/build=/buildroot"
    flags+=" -C strip=none"
    prefix_maps="-ffile-prefix-map=${cargo_home}=/cargo -ffile-prefix-map=${sysroot}=/sysroot -ffile-prefix-map=${root_real}=/buildroot -ffile-prefix-map=${blackhawk_real}=/blackhawk -ffile-prefix-map=${HOME}=/home"
    prefix_maps+=" -ffile-prefix-map=/home/build=/buildroot"
    prefix_maps+=" -fdebug-prefix-map=${cargo_home}=/cargo -fdebug-prefix-map=${sysroot}=/sysroot -fdebug-prefix-map=${root_real}=/buildroot -fdebug-prefix-map=${blackhawk_real}=/blackhawk -fdebug-prefix-map=${HOME}=/home"
    prefix_maps+=" -fdebug-prefix-map=/home/build=/buildroot"
    export "CFLAGS_${target_prefix}=${prefix_maps}"
    export "CXXFLAGS_${target_prefix}=${prefix_maps}"
  fi
  export "CARGO_TARGET_${target_prefix}_RUSTFLAGS=${flags}"
}

abi_to_triple() {
  case "$1" in
    arm64-v8a) echo "aarch64-linux-android" ;;
    armeabi-v7a) echo "armv7-linux-androideabi" ;;
    x86) echo "i686-linux-android" ;;
    x86_64) echo "x86_64-linux-android" ;;
    *) echo "unsupported abi: $1" >&2; return 1 ;;
  esac
}

if [[ ! -d "$BLACKHAWK_ROOT/crates/blackhawk-rtc-ffi" ]]; then
  echo "Expected blackhawk-rtc-ffi crate at $BLACKHAWK_ROOT/crates/blackhawk-rtc-ffi" >&2
  exit 1
fi

ANDROID_NDK_HOME="$(resolve_ndk_home)"
export ANDROID_NDK_HOME
export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"
export NDK="$ANDROID_NDK_HOME"
export CARGO_HOME="${CARGO_HOME:-$ROOT/.cargo-home}"
mkdir -p "$CARGO_HOME"

if [[ "${FDROID_BUILD:-0}" == "1" ]]; then
  export CARGO_INCREMENTAL=0
  export CARGO_PROFILE_RELEASE_INCREMENTAL=false
  export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
  export CARGO_PROFILE_RELEASE_LTO=off
  export CARGO_PROFILE_RELEASE_STRIP=false
  if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
    SOURCE_DATE_EPOCH="$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || echo 0)"
    export SOURCE_DATE_EPOCH
  fi
fi

export PATH="${CARGO_HOME}/bin:${HOME}/.cargo/bin:${PATH}"
if ! command -v cargo-ndk >/dev/null 2>&1; then
  echo "error: cargo-ndk not found on PATH." >&2
  exit 1
fi

abis="${MOBILE_FFI_ABIS:-arm64-v8a x86_64}"
for abi in $abis; do
  configure_ndk_link_for_abi "$abi"
  mkdir -p "$ARTIFACTS/$abi"
done

ndk_args=()
for abi in $abis; do
  ndk_args+=(-t "$abi")
done

(
  cd "$BLACKHAWK_ROOT"
  if [[ "${FDROID_BUILD:-0}" == "1" ]]; then
    cargo clean -p blackhawk-rtc-ffi --release
  fi
  cargo ndk "${ndk_args[@]}" build --release -p blackhawk-rtc-ffi --lib
)

T="${CARGO_TARGET_DIR:-$BLACKHAWK_ROOT/target}"
for abi in $abis; do
  triple="$(abi_to_triple "$abi")" || exit 1
  src="$T/$triple/release/libblackhawk_rtc.so"
  if [[ ! -f "$src" ]]; then
    echo "error: missing $src" >&2
    exit 1
  fi
  mkdir -p "$ARTIFACTS/$abi"
  cp -f "$src" "$ARTIFACTS/$abi/libblackhawk_rtc.so"
  echo "OK RTC $abi"
done

if [[ "${SKIP_UNIFFI_BINDGEN:-0}" != "1" && "${FDROID_BUILD:-0}" != "1" ]]; then
  echo "Regenerating blackhawk_rtc Kotlin UniFFI bindings..."
  (
    cd "$BLACKHAWK_ROOT"
    cargo build -p blackhawk-rtc-ffi --lib >/dev/null
    cargo run -p blackhawk-rtc-ffi --bin uniffi-bindgen -- generate \
      crates/blackhawk-rtc-ffi/src/blackhawk_rtc.udl \
      --language kotlin \
      --crate blackhawk_rtc \
      --config crates/blackhawk-rtc-ffi/uniffi-bindgen.toml \
      --metadata-no-deps \
      --out-dir "$ROOT/darkfi-android-sdk/src/main/java" \
      --no-format
  )
  KT_GEN="$ROOT/darkfi-android-sdk/src/main/java/com/nighthawkapps/lib/uniffi/blackhawk_rtc/blackhawk_rtc.kt"
  if [[ -f "$KT_GEN" ]]; then
    perl -i -pe 's/^(\}|public typealias \S+ = \S+) fun `/$1\n\nfun `/g' "$KT_GEN"
  fi
fi

echo "RTC UniFFI libs installed under artifacts/mobile-ffi/"
