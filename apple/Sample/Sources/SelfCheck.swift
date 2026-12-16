import Foundation

/// Signs, verifies and runs a KEM exchange once, then replays the NIST ACVP
/// signature-verification vectors if they were staged into the bundle. This is
/// the only place the conformance check runs on real hardware rather than a
/// simulator.
enum SelfCheck {
    static func run() -> [String] {
        var lines: [String] = []
        do {
            let ctx = Data("pq-mobile-sample/v1".utf8)
            let msg = Data("hello from a sideloaded app".utf8)

            var dsa = try mldsa65Keypair()
            let sig = try mldsa65Sign(secretKey: dsa.secretKey, msg: msg, ctx: ctx)
            let ok = try mldsa65Verify(publicKey: dsa.publicKey, msg: msg, ctx: ctx, signature: sig)
            let forged = try mldsa65Verify(
                publicKey: dsa.publicKey, msg: Data("other".utf8), ctx: ctx, signature: sig)

            var kem = try mlkem768Keypair()
            let enc = try mlkem768Encapsulate(publicKey: kem.publicKey)
            let agreed = try mlkem768Decapsulate(
                secretKey: kem.secretKey, ciphertext: enc.ciphertext) == enc.sharedSecret

            // The secret keys are plain Data now; clear what we can reach.
            dsa.secretKey.resetBytes(in: dsa.secretKey.startIndex..<dsa.secretKey.endIndex)
            kem.secretKey.resetBytes(in: kem.secretKey.startIndex..<kem.secretKey.endIndex)

            let sizesOk = sig.count == 3309 && dsa.publicKey.count == 1952
                && enc.ciphertext.count == 1088 && enc.sharedSecret.count == 32
            guard ok, !forged, agreed, sizesOk else {
                return ["SELF-CHECK FAIL: verify=\(ok) forged=\(forged) kem=\(agreed) sizes=\(sizesOk)"]
            }
            lines.append("SELF-CHECK PASS (sign, verify, reject forgery, KEM agreement)")
        } catch {
            return ["SELF-CHECK FAIL: \(error)"]
        }

        lines.append(contentsOf: acvp())
        return lines
    }

    /// Replays the committed ACVP sigVer vectors through the FFI boundary.
    private static func acvp() -> [String] {
        guard let url = Bundle.main.url(forResource: "ml-dsa-65-sigver", withExtension: "txt"),
              let text = try? String(contentsOf: url, encoding: .utf8)
        else {
            return ["KAT SKIPPED: vectors not bundled (run apple/scripts/stage-test-vectors.sh)"]
        }

        var accepted = 0
        var rejected = 0
        for (n, raw) in text.split(whereSeparator: \.isNewline).enumerated() {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let f = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard f.count == 5 else { return ["KAT FAIL: vector \(n) has \(f.count) fields"] }
            let shouldAccept = f[0] == "1"

            var got: Bool
            do {
                got = try mldsa65Verify(publicKey: unhex(f[1]), msg: unhex(f[2]),
                                        ctx: unhex(f[3]), signature: unhex(f[4]))
            } catch {
                // A malformed reject vector surfaces as a typed error; still a reject.
                if shouldAccept { return ["KAT FAIL: vector \(n) accept case threw \(error)"] }
                got = false
            }
            guard got == shouldAccept else {
                return ["KAT FAIL: vector \(n) expected \(shouldAccept), got \(got)"]
            }
            if shouldAccept { accepted += 1 } else { rejected += 1 }
        }
        guard accepted > 0, rejected > 0 else {
            return ["KAT FAIL: want both accept and reject cases"]
        }
        return ["KAT PASS: ACVP sigVer \(accepted) accept / \(rejected) reject, on device"]
    }

    private static func unhex(_ s: String) -> Data {
        if s == "-" { return Data() }
        var out = Data(capacity: s.count / 2)
        var i = s.startIndex
        while i < s.endIndex, let j = s.index(i, offsetBy: 2, limitedBy: s.endIndex) {
            out.append(UInt8(s[i..<j], radix: 16) ?? 0)
            i = j
        }
        return out
    }
}
