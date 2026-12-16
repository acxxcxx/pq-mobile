#!/bin/sh
# Assemble pq_mobile_ffiFFI.xcframework from the Rust static libraries.
#
# Device and simulator cannot live in one static archive, so the two simulator
# architectures are fused with lipo and the result is paired with the device
# slice. Run from the repository root; requires macOS with Xcode.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

BINDINGS=crates/pq-mobile-ffi/bindings/apple
OUT=apple/Frameworks
PROFILE=${PROFILE:-release}

case "$PROFILE" in
  release) CARGO_PROFILE_FLAG=--release ;;
  debug)   CARGO_PROFILE_FLAG= ;;
  *) echo "PROFILE must be release or debug" >&2; exit 2 ;;
esac

echo "==> Building the Rust static libraries ($PROFILE)"
for target in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
  # shellcheck disable=SC2086
  cargo build -p pq-mobile-ffi --target "$target" $CARGO_PROFILE_FLAG
done

echo "==> Fusing the simulator slices"
rm -rf "$OUT"
mkdir -p "$OUT/sim" "$OUT/headers"
lipo -create \
  "target/aarch64-apple-ios-sim/$PROFILE/libpq_mobile_ffi.a" \
  "target/x86_64-apple-ios/$PROFILE/libpq_mobile_ffi.a" \
  -output "$OUT/sim/libpq_mobile_ffi.a"

# The module map must be named module.modulemap inside the framework's header
# directory; UniFFI emits it under the library's own name.
cp "$BINDINGS/pq_mobile_ffiFFI.h" "$OUT/headers/"
cp "$BINDINGS/pq_mobile_ffiFFI.modulemap" "$OUT/headers/module.modulemap"

echo "==> Creating the XCFramework"
xcodebuild -create-xcframework \
  -library "target/aarch64-apple-ios/$PROFILE/libpq_mobile_ffi.a" -headers "$OUT/headers" \
  -library "$OUT/sim/libpq_mobile_ffi.a" -headers "$OUT/headers" \
  -output "$OUT/pq_mobile_ffiFFI.xcframework"

rm -rf "$OUT/sim" "$OUT/headers"
echo "==> Done: $OUT/pq_mobile_ffiFFI.xcframework"
