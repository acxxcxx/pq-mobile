# Apple platforms

Swift bindings for `pq-mobile-ffi`, packaged as an XCFramework around the Rust
static library. Layout:

```
Package.swift                 # at the repository root, where SwiftPM looks
apple/
  scripts/build-xcframework.sh  # device + simulator slices -> XCFramework
  scripts/stage-test-vectors.sh # copies the KAT vectors SwiftPM cannot reach
  Tests/PqMobileTests/          # the only tests here that cross the boundary
  Sample/                       # app for running the library on real hardware
  Frameworks/                   # build output, never committed
```

The generated Swift surface lives in
`crates/pq-mobile-ffi/bindings/apple/` and **is** tracked, exactly as the
Kotlin bindings are, so a Swift reader does not need a Rust toolchain to see
the API. CI regenerates it and fails on any drift.

## What is proven, and what is not

| Claim | Status |
|---|---|
| Builds for `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios` | CI |
| Swift bindings cross the FFI boundary correctly | CI, **x86_64 iOS Simulator only** |
| ACVP signature-verification vectors agree through the Swift bindings | CI, same simulator |
| The `aarch64-apple-ios` device slice is ever **executed** | **no** — only compiled |
| Runs on a physical iPhone | **not yet** |
| Secure Enclave / biometric-gated keys | not supported; keys are in app memory |

Do not describe this as tested on an iPhone until the sample app below has
actually been run on one and the result recorded in `docs/REPORT.md`.

CI runs on an **Intel** macOS runner, because GitHub is currently unable to
allocate arm64 macOS runners for this repository (see the comment on the `ios`
job in `.github/workflows/ci.yml`). An Intel host can only run the x86_64
simulator, so the arm64 code an actual iPhone executes is compiled in CI but
never run there. Sideloading the sample app is therefore not a nice-to-have:
it is the only thing that exercises the device slice at all.

## Build locally (needs macOS with Xcode)

```sh
sh apple/scripts/build-xcframework.sh
sh apple/scripts/stage-test-vectors.sh
xcodebuild test -scheme PqMobile \
  -destination 'platform=iOS Simulator,name=iPhone 16'
```

`Package.swift` points its binary target at `apple/Frameworks/`, which exists
only after the first command. A checkout alone will therefore not resolve —
that is deliberate: the framework is a build output, like the Android `.so`
files. Tagged releases instead attach a prebuilt XCFramework.

## Running on a real iPhone without owning a Mac

CI publishes `ios-sample-unsigned-ipa`, an **unsigned** build of the sample
app. It can be re-signed with a free Apple ID and installed over USB from
Windows or macOS. No paid Apple Developer membership is required.

1. Download the `ios-sample-unsigned-ipa` artifact from the CI run.
2. Install Apple's USB drivers on Windows (iTunes or Apple Devices, **from
   apple.com** — the Microsoft Store build has historically not shipped them).
3. Connect the iPhone, tap **Trust This Computer**.
4. Re-sign and install with Sideloadly or AltStore, entering your Apple ID.
5. On the phone: **Settings → General → VPN & Device Management** → trust the
   profile for your Apple ID.
6. **Settings → Privacy & Security → Developer Mode → on**, then restart and
   confirm with the passcode. The toggle often appears only after a
   development-signed app is already installed, so do this after step 4.
7. Launch **pq-mobile**. It runs the self-check and the on-device ACVP vectors
   immediately; **Run timings** then measures every export. **Copy** puts the
   whole report on the clipboard.

Limits of a free Apple ID: the signature expires after **7 days**, at most
3 sideloaded apps at a time, and there is a weekly cap on new App IDs. That is
enough to take a set of measurements; it is not a distribution channel.

When taking timings, match the discipline used for the Android numbers: Low
Power Mode off, other apps closed, screen kept awake, and let the device cool
first. The app records `ProcessInfo.thermalState` and the Low Power Mode flag
in its header precisely so a throttled run cannot be mistaken for a cool one.

## TestFlight (the paid alternative, not used here)

With the Apple Developer Program (US$99/year) CI could sign and upload builds
and the app would install through TestFlight: no Developer Mode, no USB, and a
90-day validity instead of 7 days. It also means answering App Store Connect's
encryption export-compliance question. `apple/Sample/project.yml` deliberately
does **not** set `ITSAppUsesNonExemptEncryption`: this app does use
non-exempt encryption, and pre-declaring otherwise to speed up an upload would
be untrue.
