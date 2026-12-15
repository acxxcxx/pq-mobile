#!/bin/sh
# Installs the R8-minified sample app on the connected device, launches it, and
# fails unless it logs "SELF-CHECK PASS". Run from the android/ directory after
# `./gradlew :sample:assembleRelease`.
set -eu

apk=sample/build/outputs/apk/release/sample-release.apk
pkg=io.github.armaxlab.pqmobile.sample

adb install -r "$apk"
adb logcat -c
adb shell am start -W -n "$pkg/.MainActivity"

i=0
while [ "$i" -lt 60 ]; do
    line=$(adb logcat -d -s PqMobileSample:I | grep -E 'SELF-CHECK (PASS|FAIL)' || true)
    if [ -n "$line" ]; then
        echo "$line"
        case "$line" in
            *"SELF-CHECK PASS"*) exit 0 ;;
            *) exit 1 ;;
        esac
    fi
    i=$((i + 1))
    sleep 2
done

echo "sample self-check produced no result" >&2
adb logcat -d -b crash || true
exit 1
