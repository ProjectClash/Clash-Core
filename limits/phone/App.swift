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

struct Plan: CustomStringConvertible {
    let isDown: Bool
    var batch = 32
    var acks = 32
    var isUrgent = false
    var work = 0
    var helpers = 0
    var scale = 4
    var room = 0

    var description: String {
        "\(isDown ? "down" : "up") \(batch) \(acks) \(isUrgent ? 1 : 0) \(work) \(helpers) \(scale) \(room)"
    }

    /// One thing after the other is changed, to see what it is that helps.
    static let all = [
        Plan(isDown: true, work: 2, helpers: 1),
        Plan(isDown: false, acks: 8, scale: 2),
        Plan(isDown: false, acks: 8, scale: 3),
        Plan(isDown: false, acks: 8, scale: 4),
        Plan(isDown: false, acks: 8, scale: 5),
        Plan(isDown: false, acks: 8, work: 2, helpers: 1, scale: 2),
        Plan(isDown: false, acks: 8, work: 2, helpers: 1, scale: 3),
        Plan(isDown: false, acks: 8, work: 2, helpers: 1, scale: 4),
        Plan(isDown: false, acks: 8, work: 2, helpers: 2, scale: 3),
    ]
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
            say("iOS \(UIDevice.current.systemVersion), \(ProcessInfo.processInfo.activeProcessorCount) cores")
            say("way mtu batch acks urgent work helpers scale room | Gbit/s | s/GB | cores | a read | a packet | again | failed why | "
                + "mtu room waiting | MB | speed, fast cores, cycles/byte | warm")
            for round in 1...2 {
                for mtu in [4064] {
                    state = "waits for the tunnel"
                    let session = try await connect(mtu: mtu)
                    for plan in Plan.all {
                        state = "round \(round): \(mtu) \(plan)"
                        do {
                            say(try await one(session, mtu, plan))
                        } catch {
                            say("\(mtu) \(plan) | \(error.localizedDescription)")
                            // Without a tunnel nothing that follows would be a result.
                            guard session.status == .connected else { throw Failure("the tunnel broke off") }
                        }
                    }
                    try await stop(session)
                }
            }
            for mtu in [4096, 4500, 5000, 6000, 8000] {
                let session = try await connect(mtu: mtu)
                _ = try await ask(session, "plan \(mtu) 32 32 1 0 0 0 4")
                say("\(mtu) asked for, \(try await ask(session, "mtu")) is what there is")
                try await stop(session)
            }
            state = "ciphers"
            let session = try await connect(mtu: 1500)
            _ = try await ask(session, "ciphers")
            limits_ciphers(6)
            try await Task.sleep(for: .seconds(12))
            say("in the tunnel:\n" + (try await ask(session, "table")))
            var bytes = [CChar](repeating: 0, count: 4096)
            limits_table(&bytes, bytes.count)
            say("in the app:\n" + String(cString: bytes))
            try await stop(session)
            say("done")
            state = "done"
        } catch {
            say("stopped: \(error.localizedDescription)")
            state = "stopped"
        }
    }

    private func one(_ session: NETunnelProviderSession, _ mtu: Int, _ plan: Plan) async throws -> String {
        let (isDown, room) = (plan.isDown, Int32(plan.room))
        let words = [mtu, plan.batch, plan.acks, isDown ? 1 : 0, plan.isUrgent ? 1 : 0, plan.work, plan.helpers, plan.scale]
        let ready = try await ask(session, "plan " + words.map(String.init).joined(separator: " "))
        guard ready.hasPrefix("ready") else { throw Failure(ready) }
        let why = await Task.detached { limits_carry(isDown, room) }.value
        guard why == 0 else { throw Failure("no connection: \(why), \(ready)") }
        defer { limits_carry_stop() }
        try await Task.sleep(for: .seconds(1))
        _ = try await ask(session, "begin")
        let (clock, before) = (ContinuousClock.now, limits_carried())
        try await Task.sleep(for: .seconds(3))
        let (carried, took) = (limits_carried() - before, ContinuousClock.now - clock)
        let numbers = try await ask(session, "end").split(separator: " ").compactMap { Double($0) }
        guard numbers.count == 17 else { throw Failure("no numbers") }
        let seconds = Double(took.components.seconds) + Double(took.components.attoseconds) / 1e18
        let gigabytes = Double(carried) / 1e9
        let warm = ["cool", "fair", "serious", "critical"][ProcessInfo.processInfo.thermalState.rawValue]
        let size = isDown ? numbers[8] : numbers[7] / max(numbers[2], 1)
        let shown = [
            String(format: "%.2f | %.3f", gigabytes * 8 / seconds, numbers[0] / 1e9 / gigabytes),
            String(format: "%.2f | %.1f", numbers[1] / 1e9 / seconds, numbers[2] / max(numbers[3], 1)),
            String(format: "%.0f | %.0f | %.0f %.0f", size, numbers[4], numbers[5], numbers[6]),
            String(format: "%.0f %.0f %.0f", numbers[9], numbers[10], numbers[11]),
            String(format: "%.1f", numbers[12] / 1e6),
            // Cycles in a second of work, the part of them on fast cores, and how many it takes for a byte.
            String(format: "%.2f GHz %.0f%% %.2f", numbers[14] / max(numbers[1], 1), numbers[16] / max(numbers[14], 1) * 100,
                   numbers[14] / max(Double(carried), 1)),
        ]
        return (["\(mtu) \(plan)"] + shown + [warm]).joined(separator: " | ")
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

    private func connect(mtu: Int) async throws -> NETunnelProviderSession {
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
        try session.startTunnel(options: ["mtu": NSNumber(value: mtu)])
        for _ in 0..<100 {
            if session.status == .connected { return session }
            try await Task.sleep(for: .milliseconds(100))
        }
        throw Failure("the tunnel did not start")
    }

    private func stop(_ session: NETunnelProviderSession) async throws {
        session.stopTunnel()
        for _ in 0..<100 where session.status != .disconnected { try await Task.sleep(for: .milliseconds(100)) }
    }

    /// Takes the tunnel out of the settings of the phone.
    func remove() async {
        for manager in (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? [] {
            try? await manager.removeFromPreferences()
        }
        state = "removed"
    }
}
