#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
ndk=${ANDROID_NDK_HOME:-${ANDROID_HOME:?}/ndk/27.3.13750724}
case "$(uname -s)" in
 Darwin) tag=darwin-x86_64;;
 Linux) tag=linux-x86_64;;
 *) exit 1;;
esac
bin=$ndk/toolchains/llvm/prebuilt/$tag/bin
export CC_aarch64_linux_android="$bin/aarch64-linux-android29-clang"
export CXX_aarch64_linux_android="$bin/aarch64-linux-android29-clang++"
export AR_aarch64_linux_android="$bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
export ANDROID_NDK_HOME="$ndk"
export PATH="$bin:$PATH"
cargo build --locked --target aarch64-linux-android -p meow-collab-android --release
