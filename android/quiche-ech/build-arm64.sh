#!/bin/sh
set -eu
cd "$(dirname "$0")"
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME first}"
llvm="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64"
export CC_aarch64_linux_android="$llvm/bin/clang"
export CXX_aarch64_linux_android="$llvm/bin/clang++"
export AR_aarch64_linux_android="$llvm/bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$llvm/bin/aarch64-linux-android24-clang"
export BINDGEN_EXTRA_CLANG_ARGS="--sysroot=$llvm/sysroot -isystem $($CC_aarch64_linux_android -print-resource-dir)/include -isystem $llvm/sysroot/usr/include/aarch64-linux-android"
cargo rustc --locked --release --target aarch64-linux-android -- -C link-arg=-Wl,-z,max-page-size=16384
lib="${CARGO_TARGET_DIR:-target}/aarch64-linux-android/release/libquiche_ml.so"
dest=../app/src/main/jniLibs/arm64-v8a
"$llvm/bin/llvm-nm" -D "$lib" | grep -q ' T quiche_connect$'
"$llvm/bin/llvm-nm" -D "$lib" | grep -q ' T ml_quiche_set_ech$'
install -m 644 "$lib" "${ML_OUTPUT:-$dest/libquiche.so}"
