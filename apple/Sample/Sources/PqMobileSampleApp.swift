import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

/// The sample app. It runs the self-check on launch and can then run the
/// timing pass, showing everything on screen: a sideloaded build has no Xcode
/// console attached, so the results have to be readable and exportable from
/// the device itself.
@main
struct PqMobileSampleApp: App {
    var body: some Scene {
        WindowGroup { ResultsView() }
    }
}

private struct ResultsView: View {
    @State private var lines: [String] = ["running self-check..."]
    @State private var busy = true
    @State private var timed = false

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.system(.footnote, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .padding()
            }
            .navigationTitle("pq-mobile")
            .toolbar {
                ToolbarItemGroup(placement: .bottomBar) {
                    Button("Run timings") { runTimings() }
                        .disabled(busy || timed)
                    Spacer()
                    Button("Copy") { copyReport() }
                        .disabled(busy)
                }
            }
        }
        .navigationViewStyle(.stack)
        .onAppear(perform: runSelfCheck)
    }

    private func runSelfCheck() {
        busy = true
        DispatchQueue.global(qos: .userInitiated).async {
            let header = ["pq-mobile sample", Timing.environment(), ""]
            let result = SelfCheck.run()
            DispatchQueue.main.async {
                lines = header + result
                busy = false
            }
        }
    }

    private func runTimings() {
        busy = true
        lines.append("")
        lines.append("running timings, keep the screen on...")
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Timing.run()
            DispatchQueue.main.async {
                lines.removeLast()
                lines.append(contentsOf: result)
                busy = false
                timed = true
            }
        }
    }

    private func copyReport() {
        #if canImport(UIKit)
        UIPasteboard.general.string = lines.joined(separator: "\n")
        lines.append("")
        lines.append("(report copied to the clipboard)")
        #endif
    }
}
