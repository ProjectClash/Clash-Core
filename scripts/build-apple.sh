#!/usr/bin/env bash
# Builds dist/Clash.xcframework with its five slices, checks each one, and packs it. Needs macOS and Xcode.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
out=$root/dist
framework=$out/Clash.xcframework
headers=$root/crates/clash-apple/include
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml)

export IPHONEOS_DEPLOYMENT_TARGET=15.0 MACOSX_DEPLOYMENT_TARGET=13.0 TVOS_DEPLOYMENT_TARGET=17.0
export ZERO_AR_DATE=1
# The builder's own directories stay out of the published binary.
export CARGO_ENCODED_RUSTFLAGS
CARGO_ENCODED_RUSTFLAGS=$(printf '%s\x1f%s\x1f%s' \
    "--remap-path-prefix=$root=/clash-core" \
    "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" \
    "--remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup")
# Parts in C carry notes for debuggers, which name the folders they were built in. A folder may have a space in its name.
export CC_SHELL_ESCAPED_FLAGS=1 CFLAGS
CFLAGS=$(printf '%s %q %q' "${CFLAGS:-}" \
    "-ffile-prefix-map=$root=/clash-core" \
    "-ffile-prefix-map=${CARGO_HOME:-$HOME/.cargo}=/cargo")

# Slice, architectures as lipo names them, SDK, clang target suffix, then the Rust targets.
# Rust ships no standard library for the Intel tvOS simulator, so that slice is arm64 alone.
slices=(
    "ios-arm64|arm64|iphoneos|apple-ios15.0|aarch64-apple-ios"
    "ios-arm64_x86_64-simulator|arm64 x86_64|iphonesimulator|apple-ios15.0-simulator|aarch64-apple-ios-sim x86_64-apple-ios"
    "macos-arm64_x86_64|arm64 x86_64|macosx|apple-macos13.0|aarch64-apple-darwin x86_64-apple-darwin"
    "tvos-arm64|arm64|appletvos|apple-tvos17.0|aarch64-apple-tvos"
    "tvos-arm64-simulator|arm64|appletvsimulator|apple-tvos17.0-simulator|aarch64-apple-tvos-sim"
)

rm -rf "$out"
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# All targets in one go: each ends in a long step on a single core, and this way those steps share the cores.
all=()
for slice in "${slices[@]}"; do
    for target in ${slice##*|}; do all+=("$target"); done
done
rustup target add "${all[@]}"
cargo build --release --locked -p clash-apple "${all[@]/#/--target=}"

arguments=()
for slice in "${slices[@]}"; do
    IFS='|' read -r name _ _ _ targets <<<"$slice"
    libraries=()
    for target in $targets; do
        libraries+=("target/$target/release/libclash_apple.a")
    done
    mkdir -p "$work/$name"
    lipo -create "${libraries[@]}" -output "$work/$name/libclash.a"
    arguments+=(-library "$work/$name/libclash.a" -headers "$headers")
done
xcodebuild -create-xcframework "${arguments[@]}" -output "$framework"

# What was built is what the list above says, and a program links against every slice.
printf '#include "ClashCore.h"\n#include <stdio.h>\nint main(void) { return puts(clash_core_version()) < 0; }\n' >"$work/main.c"
[ "$(find "$framework" -mindepth 1 -maxdepth 1 -type d | wc -l)" -eq "${#slices[@]}" ]
for slice in "${slices[@]}"; do
    IFS='|' read -r name architectures sdk system _ <<<"$slice"
    library=$framework/$name/libclash.a
    [ "$(lipo -archs "$library" | tr ' ' '\n' | sort | xargs)" = "$(tr ' ' '\n' <<<"$architectures" | sort | xargs)" ]
    for architecture in $architectures; do
        xcrun --sdk "$sdk" clang -target "$architecture-$system" -I "$framework/$name/Headers" \
            "$work/main.c" "$library" -o "$work/$name-$architecture"
    done
done
[ "$("$work/macos-arm64_x86_64-$(uname -m)")" = "$version" ]

cp LICENSE "$framework/LICENSE"
python3 scripts/leak_gate.py --artifact "$framework"
python3 scripts/pack.py "$framework" "$out/Clash.xcframework.zip"
rm -rf "$framework"
(cd "$out" && shasum -a 256 Clash.xcframework.zip >SHA256SUMS && cat SHA256SUMS)
