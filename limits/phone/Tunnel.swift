import NetworkExtension

/// The tunnel. It reads and writes the device itself, and does what the app asks for.
final class Tunnel: NEPacketTunnelProvider {
    private var device: Int32 = -1
    private var before: [UInt64] = []

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        open(mtu: options?["mtu"] as? Int ?? 1500, then: completionHandler)
    }

    /// Only addresses that are kept for examples go through it, so nothing else on the phone notices.
    private func open(mtu: Int, then: @escaping (Error?) -> Void) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let addresses = NEIPv4Settings(addresses: ["192.0.2.1"], subnetMasks: ["255.255.255.0"])
        addresses.includedRoutes = [NEIPv4Route(destinationAddress: "192.0.2.0", subnetMask: "255.255.255.0")]
        settings.ipv4Settings = addresses
        settings.mtu = NSNumber(value: mtu)
        setTunnelNetworkSettings(settings) { error in
            self.device = limits_device()
            let isMissing = error == nil && self.device < 0
            then(isMissing ? NEVPNError(.configurationInvalid) : error)
        }
    }

    override func handleAppMessage(_ message: Data, completionHandler: ((Data?) -> Void)?) {
        let reply = { (text: String) in completionHandler?(Data(text.utf8)) ?? () }
        let words = String(decoding: message, as: UTF8.self).split(separator: " ").map(String.init)
        switch words.first {
        case "plan" where words.count == 9:
            let numbers = words.dropFirst().compactMap { UInt32($0) }
            guard numbers.count == 8 else { return reply("not a plan") }
            let why = limits_answer(
                device, numbers[0], numbers[1], numbers[2], numbers[3] == 1, numbers[4] == 1, numbers[5],
                numbers[6], UInt8(numbers[7]))
            reply("ready \(why)")
        case "begin":
            before = Self.counted()
            limits_stage(1)
            reply("")
        case "end":
            limits_stage(2)
            let counted = zip(Self.counted(), before).map { $0 &- $1 }
            // The thread notes what it did as soon as it sees that.
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) {
                let numbers = [limits_number(0), counted[0]] + (2...11).map { limits_number($0) } + [Self.memory()]
                    + counted[1...]
                reply(numbers.map(String.init).joined(separator: " "))
            }
        case "sample":
            let numbers = Self.counted() + [limits_number(4), limits_number(5), Self.memory()]
            reply(numbers.map(String.init).joined(separator: " "))
        case "mtu":
            reply("\(Int32(truncatingIfNeeded: limits_number(9)))")
        case "ciphers":
            limits_ciphers(1)
            reply("")
        case "table":
            var bytes = [CChar](repeating: 0, count: 4096)
            limits_table(&bytes, bytes.count)
            reply(String(cString: bytes))
        default:
            reply("what?")
        }
    }

    /// Nanoseconds of work, and what the processor counted.
    private static func counted() -> [UInt64] { ([1] + Array(12...15)).map { limits_number($0) } }

    /// How much memory counts towards what an extension may have.
    private static func memory() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? info.phys_footprint : 0
    }
}
