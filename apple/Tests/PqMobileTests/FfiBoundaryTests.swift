import XCTest
@testable import PqMobile

/// Exercises the library the way an iOS app does: the UniFFI-generated Swift
/// bindings calling into the Rust static library through the XCFramework, with
/// `Data` marshalled across the boundary. The Rust unit tests in
/// `pq-mobile-ffi` cover the same functions as Rust; these are the only tests
/// on this platform that cross the boundary.
///
/// Deliberately mirrors `android/.../JniBoundaryTest.kt` case for case, so a
/// divergence between the two platforms shows up as a failing test rather than
/// as a bug report.
final class FfiBoundaryTests: XCTestCase {
    private let empty = Data()

    // MARK: - ML-DSA

    func testMldsaRoundTripHasFips204Sizes() throws {
        let kp = try mldsa65Keypair()
        XCTAssertEqual(kp.publicKey.count, 1952)
        XCTAssertEqual(kp.secretKey.count, 32, "secret key is the 32-byte seed")

        let msg = Data("across the ffi boundary".utf8)
        let sig = try mldsa65Sign(secretKey: kp.secretKey, msg: msg, ctx: empty)
        XCTAssertEqual(sig.count, 3309)
        XCTAssertTrue(try mldsa65Verify(publicKey: kp.publicKey, msg: msg, ctx: empty, signature: sig))
    }

    func testDefaultSigningIsHedgedAndDeterministicReproduces() throws {
        let kp = try mldsa65Keypair()
        let msg = Data("mode selection".utf8)
        let ctx = Data("app/v1".utf8)

        let a = try mldsa65Sign(secretKey: kp.secretKey, msg: msg, ctx: ctx)
        let b = try mldsa65Sign(secretKey: kp.secretKey, msg: msg, ctx: ctx)
        XCTAssertNotEqual(a, b, "default sign must be hedged")

        let c = try mldsa65SignDeterministic(secretKey: kp.secretKey, msg: msg, ctx: ctx)
        let d = try mldsa65SignDeterministic(secretKey: kp.secretKey, msg: msg, ctx: ctx)
        XCTAssertEqual(c, d, "deterministic sign must reproduce its bytes")

        for sig in [a, b, c] {
            XCTAssertTrue(try mldsa65Verify(publicKey: kp.publicKey, msg: msg, ctx: ctx, signature: sig))
        }
    }

    func testWrongMessageContextOrKeyVerifiesFalseNotThrows() throws {
        let kp = try mldsa65Keypair()
        let other = try mldsa65Keypair()
        let msg = Data("signed".utf8)
        let ctx = Data("ctx-a".utf8)
        let sig = try mldsa65Sign(secretKey: kp.secretKey, msg: msg, ctx: ctx)

        XCTAssertFalse(try mldsa65Verify(
            publicKey: kp.publicKey, msg: Data("tampered".utf8), ctx: ctx, signature: sig))
        XCTAssertFalse(try mldsa65Verify(
            publicKey: kp.publicKey, msg: msg, ctx: Data("ctx-b".utf8), signature: sig))
        XCTAssertFalse(try mldsa65Verify(
            publicKey: other.publicKey, msg: msg, ctx: ctx, signature: sig))
    }

    func testContextLengthBoundIsEnforcedAcrossTheBoundary() throws {
        let kp = try mldsa65Keypair()
        let msg = Data("m".utf8)
        // Written out rather than as Data(range.map { ... }): untyped integer
        // literals inside a generic Data initialiser make the Swift
        // type-checker give up (it does, on the 4 MiB case below).
        var ctxBytes = [UInt8](repeating: 0, count: 255)
        for i in 0..<255 { ctxBytes[i] = UInt8(truncatingIfNeeded: i) }
        let maxCtx = Data(ctxBytes)
        let sig = try mldsa65Sign(secretKey: kp.secretKey, msg: msg, ctx: maxCtx)
        XCTAssertTrue(try mldsa65Verify(publicKey: kp.publicKey, msg: msg, ctx: maxCtx, signature: sig))

        let tooLong = Data(count: 256)
        expect(.ContextTooLong) { _ = try mldsa65Sign(secretKey: kp.secretKey, msg: msg, ctx: tooLong) }
        expect(.ContextTooLong) { _ = try mldsa65SignDeterministic(secretKey: kp.secretKey, msg: msg, ctx: tooLong) }
        expect(.ContextTooLong) { _ = try mldsa65Verify(publicKey: kp.publicKey, msg: msg, ctx: tooLong, signature: sig) }
    }

    func testMalformedInputSurfacesAsTypedSwiftErrors() throws {
        let kp = try mldsa65Keypair()
        expect(.BadLength) { _ = try mldsa65Sign(secretKey: Data(count: 7), msg: self.empty, ctx: self.empty) }
        expect(.BadLength) { _ = try mldsa65PublicKey(secretKey: Data(count: 31)) }
        expect(.BadLength) {
            _ = try mldsa65Verify(publicKey: Data(count: 7), msg: self.empty, ctx: self.empty,
                                  signature: Data(count: 3309))
        }
        expect(.BadSignature) {
            _ = try mldsa65Verify(publicKey: kp.publicKey, msg: self.empty, ctx: self.empty,
                                  signature: Data(repeating: 0xFF, count: 3309))
        }
        expect(.BadLength) { _ = try mlkem768Encapsulate(publicKey: Data(count: 7)) }
        expect(.InvalidKey) { _ = try mlkem768Encapsulate(publicKey: Data(repeating: 0xFF, count: 1184)) }
        expect(.BadLength) { _ = try mlkem768Decapsulate(secretKey: Data(count: 7), ciphertext: Data(count: 1088)) }
        let kem = try mlkem768Keypair()
        expect(.BadLength) { _ = try mlkem768Decapsulate(secretKey: kem.secretKey, ciphertext: Data(count: 7)) }
    }

    // MARK: - ML-KEM

    func testMlkemAgreesOnTheSharedSecretWithFips203Sizes() throws {
        let kp = try mlkem768Keypair()
        XCTAssertEqual(kp.publicKey.count, 1184)
        XCTAssertEqual(kp.secretKey.count, 64, "secret key is the 64-byte seed")

        let enc = try mlkem768Encapsulate(publicKey: kp.publicKey)
        XCTAssertEqual(enc.ciphertext.count, 1088)
        XCTAssertEqual(enc.sharedSecret.count, 32)
        XCTAssertEqual(enc.sharedSecret,
                       try mlkem768Decapsulate(secretKey: kp.secretKey, ciphertext: enc.ciphertext))
    }

    func testTamperedCiphertextIsImplicitlyRejected() throws {
        // FIPS 203 decapsulation never fails on a well-sized ciphertext; it
        // returns a pseudorandom secret instead. Callers must not expect an error.
        let kp = try mlkem768Keypair()
        let enc = try mlkem768Encapsulate(publicKey: kp.publicKey)
        var tampered = enc.ciphertext
        tampered[tampered.startIndex] ^= 1
        let got = try mlkem768Decapsulate(secretKey: kp.secretKey, ciphertext: tampered)
        XCTAssertEqual(got.count, 32)
        XCTAssertNotEqual(got, enc.sharedSecret)
    }

    // MARK: - Platform behaviour

    func testOsRandomnessVariesOnThisPlatform() throws {
        let a = try mldsa65Keypair()
        let b = try mldsa65Keypair()
        XCTAssertNotEqual(a.secretKey, b.secretKey)

        let k = try mlkem768Keypair()
        let e1 = try mlkem768Encapsulate(publicKey: k.publicKey)
        let e2 = try mlkem768Encapsulate(publicKey: k.publicKey)
        XCTAssertNotEqual(e1.sharedSecret, e2.sharedSecret)
    }

    func testLargeMessageCrossesTheBoundaryIntact() throws {
        let kp = try mldsa65Keypair()
        let size = 4 * 1024 * 1024
        var bytes = [UInt8](repeating: 0, count: size)
        for i in 0..<size { bytes[i] = UInt8(truncatingIfNeeded: i &* 31) }
        var msg = Data(bytes)
        let sig = try mldsa65Sign(secretKey: kp.secretKey, msg: msg, ctx: empty)
        XCTAssertTrue(try mldsa65Verify(publicKey: kp.publicKey, msg: msg, ctx: empty, signature: sig))
        msg[msg.index(before: msg.endIndex)] ^= 1
        XCTAssertFalse(try mldsa65Verify(publicKey: kp.publicKey, msg: msg, ctx: empty, signature: sig))
    }

    func testConcurrentCallsFromManyQueuesAreIndependent() {
        let done = expectation(description: "32 concurrent round trips")
        done.expectedFulfillmentCount = 32
        let failures = Failures()

        DispatchQueue.concurrentPerform(iterations: 32) { i in
            do {
                let kp = try mldsa65Keypair()
                let msg = Data("queue \(i)".utf8)
                let sig = try mldsa65Sign(secretKey: kp.secretKey, msg: msg, ctx: self.empty)
                let kem = try mlkem768Keypair()
                let enc = try mlkem768Encapsulate(publicKey: kem.publicKey)
                let ok = try mldsa65Verify(publicKey: kp.publicKey, msg: msg, ctx: self.empty, signature: sig)
                    && (try mlkem768Decapsulate(secretKey: kem.secretKey, ciphertext: enc.ciphertext)
                        == enc.sharedSecret)
                if !ok { failures.record("iteration \(i) produced a wrong result") }
            } catch {
                failures.record("iteration \(i) threw \(error)")
            }
            done.fulfill()
        }

        wait(for: [done], timeout: 300)
        XCTAssertEqual(failures.all, [], "concurrent calls must not interfere")
    }

    // MARK: - Conformance through the boundary

    /// The same NIST ACVP vectors the Rust KAT harness uses, replayed through
    /// the Swift bindings. Staged by `apple/scripts/stage-test-vectors.sh`.
    func testAcvpSigVerVectorsGiveTheSameVerdictThroughTheBoundary() throws {
        let lines = try vectorLines("ml-dsa-65-sigver")

        var accepted = 0
        var rejected = 0
        for (n, line) in lines.enumerated() {
            let f = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            XCTAssertEqual(f.count, 5, "vector \(n): expected 5 fields")
            let shouldAccept = f[0] == "1"

            // A reject vector may be well-formed (false) or malformed (a typed
            // error); both are a reject. Anything else is a failure.
            var got: Bool
            do {
                got = try mldsa65Verify(publicKey: unhex(f[1]), msg: unhex(f[2]),
                                        ctx: unhex(f[3]), signature: unhex(f[4]))
            } catch let error as PqError {
                XCTAssertFalse(shouldAccept, "vector \(n): accept case threw \(error)")
                got = false
            }
            XCTAssertEqual(got, shouldAccept, "ACVP sigVer vector \(n)")
            if shouldAccept { accepted += 1 } else { rejected += 1 }
        }
        XCTAssertGreaterThan(accepted, 0, "want accept cases")
        XCTAssertGreaterThan(rejected, 0, "want reject cases")
    }

    /// Restoring a key from its seed must land on the NIST answer here too.
    /// Mirrors `acvpKeyGenVectorsDeriveTheSamePublicKeyThroughJni`.
    func testAcvpKeyGenVectorsDeriveTheSamePublicKeyThroughTheBoundary() throws {
        try checkKeyGenVectors("ml-dsa-44-keygen", publicKey: mldsa44PublicKey)
        try checkKeyGenVectors("ml-dsa-65-keygen", publicKey: mldsa65PublicKey)
        try checkKeyGenVectors("ml-dsa-87-keygen", publicKey: mldsa87PublicKey)
    }

    private func checkKeyGenVectors(_ name: String, publicKey: (Data) throws -> Data) throws {
        let lines = try vectorLines(name)
        XCTAssertGreaterThanOrEqual(lines.count, 25, "\(name): expected the full keyGen set")
        for (n, line) in lines.enumerated() {
            let f = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            XCTAssertEqual(f.count, 2, "\(name) vector \(n): expected 2 fields")
            let got = try publicKey(unhex(f[0]))
            XCTAssertEqual(got, unhex(f[1]), "\(name) vector \(n)")
        }
    }

    // MARK: - Helpers

    /// The non-comment lines of a staged vector file.
    private func vectorLines(_ name: String) throws -> [String] {
        // `.copy("Resources")` preserves the directory, so the file sits in a
        // subdirectory of the bundle; fall back to the flat location in case a
        // future SwiftPM flattens it.
        let url = try XCTUnwrap(
            Bundle.module.url(forResource: name, withExtension: "txt", subdirectory: "Resources")
                ?? Bundle.module.url(forResource: name, withExtension: "txt"),
            "ACVP vectors missing: run apple/scripts/stage-test-vectors.sh"
        )
        return try String(contentsOf: url, encoding: .utf8)
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
    }

    private func unhex(_ s: String) -> Data {
        if s == "-" { return Data() }
        var out = Data(capacity: s.count / 2)
        var i = s.startIndex
        while i < s.endIndex, let j = s.index(i, offsetBy: 2, limitedBy: s.endIndex) {
            out.append(UInt8(s[i..<j], radix: 16) ?? 0)
            i = j
        }
        return out
    }

    // MARK: - Parameter-set breadth

    /// One ML-DSA parameter set, end to end across the FFI.
    ///
    /// Written as a helper with explicit parameter types and called three
    /// times, rather than a table of closures: Swift's type checker gives up on
    /// large heterogeneous literals containing function values, and this suite
    /// has already hit that once.
    private func checkMldsaSet(
        name: String,
        keypair: () throws -> KeyPair,
        publicKey: (Data) throws -> Data,
        sign: (Data, Data, Data) throws -> Data,
        verify: (Data, Data, Data, Data) throws -> Bool,
        publicKeyLength: Int,
        signatureLength: Int
    ) throws {
        let kp = try keypair()
        XCTAssertEqual(kp.publicKey.count, publicKeyLength, "\(name) public key")
        XCTAssertEqual(kp.secretKey.count, 32, "\(name) seed")
        let derived = try publicKey(kp.secretKey)
        XCTAssertEqual(derived, kp.publicKey, "\(name) public key from seed")

        let msg = Data("\(name) across the ffi".utf8)
        let sig = try sign(kp.secretKey, msg, Data())
        XCTAssertEqual(sig.count, signatureLength, "\(name) signature")

        let good = try verify(kp.publicKey, msg, Data(), sig)
        XCTAssertTrue(good, "\(name) must verify its own signature")

        let bad = try verify(kp.publicKey, Data("other".utf8), Data(), sig)
        XCTAssertFalse(bad, "\(name) must not verify a different message")
    }

    /// Every exported ML-DSA parameter set must cross the FFI, not just
    /// category 3. The deep behavioural checks above stay on ML-DSA-65; this is
    /// the breadth check that no set was generated or wired wrongly, which a
    /// Rust-side test cannot see because it never crosses the boundary.
    ///
    /// Mirrors `everyMldsaParameterSetCrossesTheBoundary` in the Android suite.
    /// The sizes are FIPS 204's, repeated here deliberately: if a binding ever
    /// marshalled the wrong set, matching lengths is the first thing to break.
    func testEveryMldsaParameterSetCrossesTheBoundary() throws {
        try checkMldsaSet(
            name: "ML-DSA-44",
            keypair: mldsa44Keypair,
            publicKey: mldsa44PublicKey,
            sign: mldsa44Sign,
            verify: mldsa44Verify,
            publicKeyLength: 1312,
            signatureLength: 2420
        )
        try checkMldsaSet(
            name: "ML-DSA-65",
            keypair: mldsa65Keypair,
            publicKey: mldsa65PublicKey,
            sign: mldsa65Sign,
            verify: mldsa65Verify,
            publicKeyLength: 1952,
            signatureLength: 3309
        )
        try checkMldsaSet(
            name: "ML-DSA-87",
            keypair: mldsa87Keypair,
            publicKey: mldsa87PublicKey,
            sign: mldsa87Sign,
            verify: mldsa87Verify,
            publicKeyLength: 2592,
            signatureLength: 4627
        )
    }

    /// One ML-KEM parameter set, end to end across the FFI.
    private func checkMlkemSet(
        name: String,
        keypair: () throws -> KeyPair,
        encapsulate: (Data) throws -> Encapsulation,
        decapsulate: (Data, Data) throws -> Data,
        publicKeyLength: Int,
        ciphertextLength: Int
    ) throws {
        let kp = try keypair()
        XCTAssertEqual(kp.publicKey.count, publicKeyLength, "\(name) public key")
        XCTAssertEqual(kp.secretKey.count, 64, "\(name) seed")

        let enc = try encapsulate(kp.publicKey)
        XCTAssertEqual(enc.ciphertext.count, ciphertextLength, "\(name) ciphertext")
        XCTAssertEqual(enc.sharedSecret.count, 32, "\(name) shared secret")

        let reopened = try decapsulate(kp.secretKey, enc.ciphertext)
        XCTAssertEqual(reopened, enc.sharedSecret,
                       "\(name) shared secrets must agree across the boundary")
    }

    /// Breadth check for the KEM sets: ciphertext sizes differ per category,
    /// the shared secret is 32 bytes in all of them, and encapsulation and
    /// decapsulation must agree across the boundary.
    func testEveryMlkemParameterSetAgreesAcrossTheBoundary() throws {
        try checkMlkemSet(
            name: "ML-KEM-512",
            keypair: mlkem512Keypair,
            encapsulate: mlkem512Encapsulate,
            decapsulate: mlkem512Decapsulate,
            publicKeyLength: 800,
            ciphertextLength: 768
        )
        try checkMlkemSet(
            name: "ML-KEM-768",
            keypair: mlkem768Keypair,
            encapsulate: mlkem768Encapsulate,
            decapsulate: mlkem768Decapsulate,
            publicKeyLength: 1184,
            ciphertextLength: 1088
        )
        try checkMlkemSet(
            name: "ML-KEM-1024",
            keypair: mlkem1024Keypair,
            encapsulate: mlkem1024Encapsulate,
            decapsulate: mlkem1024Decapsulate,
            publicKeyLength: 1568,
            ciphertextLength: 1568
        )
    }

    /// A key from one parameter set must be refused by another. The sets differ
    /// in key length, so this surfaces as a typed error, not as a silent
    /// operation at the wrong security level.
    func testParameterSetsRefuseEachOthersKeysAcrossTheBoundary() throws {
        let kp = try mldsa65Keypair()
        let msg = Data("cross set".utf8)
        let sig = try mldsa65Sign(secretKey: kp.secretKey, msg: msg, ctx: Data())
        expect(PqError.BadLength) {
            _ = try mldsa44Verify(publicKey: kp.publicKey, msg: msg, ctx: Data(), signature: sig)
        }
        expect(PqError.BadLength) {
            _ = try mldsa87Verify(publicKey: kp.publicKey, msg: msg, ctx: Data(), signature: sig)
        }

        let kem = try mlkem768Keypair()
        expect(PqError.BadLength) { _ = try mlkem512Encapsulate(publicKey: kem.publicKey) }
        expect(PqError.BadLength) { _ = try mlkem1024Encapsulate(publicKey: kem.publicKey) }
    }

    private func expect(_ expected: PqError, _ body: () throws -> Void,
                        file: StaticString = #filePath, line: UInt = #line) {
        do {
            try body()
            XCTFail("expected \(expected), nothing was thrown", file: file, line: line)
        } catch let error as PqError {
            XCTAssertEqual(String(describing: error), String(describing: expected),
                           file: file, line: line)
        } catch {
            XCTFail("expected \(expected), got \(error)", file: file, line: line)
        }
    }
}

/// Collects failures from concurrent iterations without data races.
private final class Failures {
    private let lock = NSLock()
    private var messages: [String] = []

    func record(_ message: String) {
        lock.lock()
        defer { lock.unlock() }
        messages.append(message)
    }

    var all: [String] {
        lock.lock()
        defer { lock.unlock() }
        return messages
    }
}
