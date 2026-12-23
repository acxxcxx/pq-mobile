#!/bin/sh
# Copy the KAT vectors the Swift tests replay into the SwiftPM test resource
# directory. The vectors live in exactly one place in this repository
# (crates/pq-mobile-core/tests/vectors/acvp) and are copied, never duplicated,
# because SwiftPM refuses resources outside the target directory. The Android
# build solves the same problem by pointing its androidTest assets at that
# directory.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SRC="$ROOT/crates/pq-mobile-core/tests/vectors/acvp"
DST="$ROOT/apple/Tests/PqMobileTests/Resources"

SAMPLE="$ROOT/apple/Sample/Resources"

mkdir -p "$DST" "$SAMPLE"
cp "$SRC/ml-dsa-65-sigver.txt" \
    "$SRC/ml-dsa-44-keygen.txt" \
    "$SRC/ml-dsa-65-keygen.txt" \
    "$SRC/ml-dsa-87-keygen.txt" "$DST/"
# The sample app replays the same vectors on a real device, which is the only
# place the conformance check runs on hardware rather than a simulator.
cp "$SRC/ml-dsa-65-sigver.txt" "$SAMPLE/"
echo "staged ACVP vectors -> apple/Tests/PqMobileTests/Resources/ and apple/Sample/Resources/"
