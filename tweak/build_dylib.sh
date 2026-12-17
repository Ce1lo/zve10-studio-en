#!/usr/bin/env bash
set -euo pipefail

# Build arm64 iOS ZVStudioEN.dylib on macOS runner (no jailbreak SDK required).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_PATH="${1:-$SCRIPT_DIR/ZVStudioEN.dylib}"
BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR"' EXIT

SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
TARGET="arm64-apple-ios16.0"

echo "Building ZVStudioEN.dylib with iPhoneOS SDK: $SDK"

xcrun --sdk iphoneos swiftc \
    -swift-version 5 \
    -target "$TARGET" \
    -sdk "$SDK" \
    -O \
    -parse-as-library \
    -module-name ZVStudioEN \
    -emit-object \
    "$SCRIPT_DIR/ZVStudioEN.swift" \
    -o "$BUILD_DIR/ZVStudioEN.o"

xcrun --sdk iphoneos clang \
    -target "$TARGET" \
    -isysroot "$SDK" \
    -O2 \
    -Wall -Wextra \
    -c "$SCRIPT_DIR/ZVStudioENHook.c" \
    -o "$BUILD_DIR/ZVStudioENHook.o"

xcrun --sdk iphoneos swiftc \
    -swift-version 5 \
    -target "$TARGET" \
    -sdk "$SDK" \
    -emit-library \
    -Xlinker -install_name -Xlinker "@rpath/ZVStudioEN.dylib" \
    -framework Foundation \
    -framework UIKit \
    -framework SwiftUI \
    -lobjc \
    "$BUILD_DIR/ZVStudioEN.o" \
    "$BUILD_DIR/ZVStudioENHook.o" \
    -o "$OUT_PATH"

echo "=== Verification ==="
file "$OUT_PATH"
otool -L "$OUT_PATH"
nm -gU "$OUT_PATH" | grep -E "zv_hook|zv_install" || true

# Verify all expected hook entrypoints are exported (exact Darwin leading-underscore symbols)
for sym in \
    _zv_hook_Text_StringProtocol \
    _zv_hook_LSK_appendInterpolation_String \
    _zv_hook_Label_StringProtocol \
    _zv_hook_Button_StringProtocol \
    _zv_hook_ButtonRole_StringProtocol \
    _zv_hook_Section_StringProtocol \
    _zv_install_objc_hooks; do
    if ! nm -gU "$OUT_PATH" | grep -q " ${sym}$"; then
        echo "ERROR: Missing expected exported symbol: $sym" >&2
        exit 1
    fi
done

echo "All hook symbols verified -> $OUT_PATH"
