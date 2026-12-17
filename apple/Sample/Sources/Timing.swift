import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// Median end-to-end timing of every export from the app, so the figures
/// include the Swift/C boundary an application actually pays for. Same shape
/// as `pq-mobile-bench` and the Android sample: 200 iterations after a 10 %
/// warm-up, a different message per signing iteration.
enum Timing {
    private static let iters = 200

    static func run() -> [String] {
        do {
            var dsa = try mldsa65Keypair()
            var kem = try mlkem768Keypair()
            let empty = Data()
            let sig = try mldsa65Sign(secretKey: dsa.secretKey, msg: message(0), ctx: empty)
            let enc = try mlkem768Encapsulate(publicKey: kem.publicKey)
            let tooShort = Data(count: 7)

            let dsaSecret = dsa.secretKey
            let dsaPublic = dsa.publicKey
            let kemSecret = kem.secretKey
            let kemPublic = kem.publicKey

            var rows: [(String, Double)] = []
            // No crypto at all: fails length validation in Rust immediately, so
            // this is the pure boundary + typed-error cost.
            rows.append(("error path (BadLength thrown)", medianUs { _ in
                _ = try? mlkem768Encapsulate(publicKey: tooShort)
            }))
            rows.append(("ML-DSA-65 keygen", medianUs { _ in _ = try? mldsa65Keypair() }))
            rows.append(("ML-DSA-65 sign (hedged)", medianUs { i in
                _ = try? mldsa65Sign(secretKey: dsaSecret, msg: message(i), ctx: empty)
            }))
            rows.append(("ML-DSA-65 sign (deterministic)", medianUs { i in
                _ = try? mldsa65SignDeterministic(secretKey: dsaSecret, msg: message(i), ctx: empty)
            }))
            rows.append(("ML-DSA-65 verify", medianUs { _ in
                _ = try? mldsa65Verify(publicKey: dsaPublic, msg: message(0), ctx: empty, signature: sig)
            }))
            rows.append(("ML-KEM-768 keygen", medianUs { _ in _ = try? mlkem768Keypair() }))
            rows.append(("ML-KEM-768 encaps", medianUs { _ in
                _ = try? mlkem768Encapsulate(publicKey: kemPublic)
            }))
            rows.append(("ML-KEM-768 decaps", medianUs { _ in
                _ = try? mlkem768Decapsulate(secretKey: kemSecret, ciphertext: enc.ciphertext)
            }))

            dsa.secretKey.resetBytes(in: dsa.secretKey.startIndex..<dsa.secretKey.endIndex)
            kem.secretKey.resetBytes(in: kem.secretKey.startIndex..<kem.secretKey.endIndex)

            return ["TIMING \(environment()), median of \(iters) (us)"]
                + rows.map { (op: String, us: Double) -> String in
                    let name = op.padding(toLength: 32, withPad: " ", startingAt: 0)
                    let value = String(format: "%9.1f", us)
                    return "TIMING   \(name) \(value)"
                }
        } catch {
            return ["TIMING FAILED: \(error)"]
        }
    }

    private static func message(_ i: Int) -> Data { Data("message \(i)".utf8) }

    private static func medianUs(_ block: (Int) -> Void) -> Double {
        for i in 0..<(iters / 10) { block(-1 - i) }
        var samples = [UInt64](repeating: 0, count: iters)
        for i in 0..<iters {
            let t = DispatchTime.now().uptimeNanoseconds
            block(i)
            samples[i] = DispatchTime.now().uptimeNanoseconds - t
        }
        samples.sort()
        return Double(samples[iters / 2]) / 1000.0
    }

    /// Thermal state and Low Power Mode are recorded because they change the
    /// numbers: a throttled run and a cool run must not be compared silently.
    static func environment() -> String {
        var parts: [String] = []
        #if canImport(UIKit)
        parts.append("\(UIDevice.current.systemName) \(UIDevice.current.systemVersion)")
        #endif
        parts.append(machine())
        parts.append("thermal=\(thermal())")
        parts.append("lowPower=\(ProcessInfo.processInfo.isLowPowerModeEnabled)")
        return parts.joined(separator: ", ")
    }

    private static func thermal() -> String {
        switch ProcessInfo.processInfo.thermalState {
        case .nominal: return "nominal"
        case .fair: return "fair"
        case .serious: return "serious"
        case .critical: return "critical"
        @unknown default: return "unknown"
        }
    }

    /// The hardware identifier, e.g. `iPhone14,5` for an iPhone 13.
    private static func machine() -> String {
        var info = utsname()
        uname(&info)
        let raw = withUnsafePointer(to: &info.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: Int(_SYS_NAMELEN)) { String(cString: $0) }
        }
        return raw.isEmpty ? "unknown" : raw
    }
}
