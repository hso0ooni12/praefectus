#!/usr/bin/env bash
set -euo pipefail
target=$1 manifest=$2 package=$3 module=$4
case "$target" in
    aarch64-apple-ios-sim) sdk=iphonesimulator; triple=arm64-apple-ios18.0-simulator ;;
    aarch64-apple-ios) sdk=iphoneos; triple=arm64-apple-ios18.0 ;;
    aarch64-apple-visionos-sim) sdk=xrsimulator; triple=arm64-apple-xros${XROS_DEPLOYMENT_TARGET:-1.0}-simulator ;;
    aarch64-apple-visionos) sdk=xros; triple=arm64-apple-xros${XROS_DEPLOYMENT_TARGET:-1.0} ;;
    aarch64-apple-darwin) sdk=macosx; triple=arm64-apple-macos14.0 ;;
    *) exit 2 ;;
esac
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
profile=${5:-debug}
flags=()
if [[ $profile == release ]]; then flags+=(--release); fi
lib="$CARGO_TARGET_DIR/$target/$profile"
out="$lib/$module"
cargo eqswift build --locked --manifest-path "$manifest" --package "$package" --static \
    --target "$target" --out-dir "$out" ${flags[@]+"${flags[@]}"}
# Expose the generated FFI module through Swift's default module map path.
crate=${package//-/_}
cp "$out/${crate}FFI.modulemap" "$out/module.modulemap"
xcrun --sdk "$sdk" swiftc -target "$triple" -sdk "$(xcrun --sdk "$sdk" --show-sdk-path)" \
    -O -I "$out" -module-name "$module" -emit-module -emit-module-path "$out/$module.swiftmodule" \
    -emit-library -static "$out/$crate.swift" -o "$lib/lib$module.a"
