import NetworkExtension
import SwiftUI

@main
struct LimitsApp: App {
    @State private var runner = Runner()

    var body: some Scene {
        WindowGroup {
            VStack(alignment: .leading) {
                HStack {
                    Button("Run") { Task { await runner.run() } }
                    Button("Remove") { Task { await runner.remove() } }
                    Spacer()
                    Text(runner.state)
                }
                .buttonStyle(.borderedProminent)
                .disabled(runner.isBusy)
                ScrollView {
                    Text(runner.text)
                        .font(.system(size: 9, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .defaultScrollAnchor(.bottom)
            }
            .padding()
            .task {
                // So that it can be started with a cable.
                let words = ProcessInfo.processInfo.arguments
                if words.contains("run") { await runner.run() }
                if words.contains("remove") { await runner.remove() }
            }
        }
    }
}

struct Failure: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

@MainActor @Observable
final class Runner {
    var text = ""
    var state = "ready"
    var isBusy = false

    private let file = URL.documentsDirectory.appending(path: "result.txt")

    private func say(_ line: String) {
        text += line + "\n"
        try? text.write(to: file, atomically: true, encoding: .utf8)
    }

    func run() async {
        guard !isBusy else { return }
        (isBusy, text) = (true, "")
        UIApplication.shared.isIdleTimerDisabled = true
        defer {
            UIApplication.shared.isIdleTimerDisabled = false
            isBusy = false
        }
        do {
            state = "waits for the tunnel"
            let session = try await connect()
            defer { session.stopTunnel() }
            say("iOS \(UIDevice.current.systemVersion), \(ProcessInfo.processInfo.activeProcessorCount) cores")
            say("way mtu batch work | Gbit/s | s/GB | cores | a read | again | failed why | MB | warm")
            let kinds: [(Int, Int)] = [(1, 0), (32, 0), (32, 1), (32, 2)]
            for round in 1...3 {
                for way in ["down", "up"] {
                    for mtu in [1500, 4064, 16000, 65535] {
                        for (batch, work) in kinds {
                            state = "round \(round): \(way) \(mtu) \(batch) \(work)"
                            do {
                                say(try await one(session, way, mtu, batch, work))
                            } catch {
                                say("\(way) \(mtu) \(batch) \(work) | \(error.localizedDescription)")
                                // Without a tunnel nothing that follows would be a result.
                                guard session.status == .connected else { throw Failure("the tunnel broke off") }
                            }
                        }
                    }
                }
            }
            state = "ciphers"
            say("in the tunnel:\n" + (try await ask(session, "ciphers")))
            say("in the app:\n" + (await Self.ciphers()))
            say("done")
            state = "done"
        } catch {
            say("stopped: \(error.localizedDescription)")
            state = "stopped"
        }
    }

    private func one(_ session: NETunnelProviderSession, _ way: String, _ mtu: Int, _ batch: Int, _ work: Int) async throws -> String {
        let ready = try await ask(session, "plan \(mtu) \(batch) \(way) \(work)")
        guard ready.hasPrefix("ready") else { throw Failure(ready) }
        let isDown = way == "down"
        let why = await Task.detached { limits_carry(isDown) }.value
        guard why == 0 else { throw Failure("no connection: \(why), \(ready)") }
        defer { limits_carry_stop() }
        try await Task.sleep(for: .seconds(1))
        _ = try await ask(session, "begin")
        let (clock, before) = (ContinuousClock.now, limits_carried())
        try await Task.sleep(for: .seconds(3))
        let (carried, took) = (limits_carried() - before, ContinuousClock.now - clock)
        let numbers = try await ask(session, "end").split(separator: " ").compactMap { Double($0) }
        guard numbers.count == 8 else { throw Failure("no numbers") }
        let seconds = Double(took.components.seconds) + Double(took.components.attoseconds) / 1e18
        let gigabytes = Double(carried) / 1e9
        let warm = ["cool", "fair", "serious", "critical"][ProcessInfo.processInfo.thermalState.rawValue]
        return String(
            format: "%@ %d %d %d | %.2f | %.3f | %.2f | %.1f | %.0f | %.0f %.0f | %.1f | %@",
            way, mtu, batch, work, gigabytes * 8 / seconds, numbers[0] / 1e9 / gigabytes, numbers[1] / 1e9 / seconds,
            numbers[2] / max(numbers[3], 1), numbers[4], numbers[5], numbers[6], numbers[7] / 1e6, warm)
    }

    nonisolated private static func ciphers() async -> String {
        await Task.detached {
            var bytes = [CChar](repeating: 0, count: 8192)
            limits_ciphers(&bytes, bytes.count)
            return String(cString: bytes)
        }.value
    }

    private func ask(_ session: NETunnelProviderSession, _ text: String) async throws -> String {
        try await withCheckedThrowingContinuation { continuation in
            do {
                try session.sendProviderMessage(Data(text.utf8)) { data in
                    continuation.resume(returning: String(decoding: data ?? Data(), as: UTF8.self))
                }
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }

    private func connect() async throws -> NETunnelProviderSession {
        let manager = try await NETunnelProviderManager.loadAllFromPreferences().first ?? NETunnelProviderManager()
        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = (Bundle.main.bundleIdentifier ?? "") + ".tunnel"
        configuration.serverAddress = "192.0.2.2"
        manager.protocolConfiguration = configuration
        manager.localizedDescription = "Limits"
        manager.isEnabled = true
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        guard let session = manager.connection as? NETunnelProviderSession else { throw Failure("no session") }
        try session.startTunnel()
        for _ in 0..<100 {
            if session.status == .connected { return session }
            try await Task.sleep(for: .milliseconds(100))
        }
        throw Failure("the tunnel did not start")
    }

    /// Takes the tunnel out of the settings of the phone.
    func remove() async {
        for manager in (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? [] {
            try? await manager.removeFromPreferences()
        }
        state = "removed"
    }
}
