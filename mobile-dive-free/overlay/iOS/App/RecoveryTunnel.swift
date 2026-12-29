import Foundation

/// Free sideload build: no packet-tunnel extension (a free Apple ID cannot
/// sign Network Extensions). An external loopback VPN (sing-box MT, Clash Mi,
/// WireGuard Loopback, …) must return 10.7.0.1 to this iPhone. We only probe
/// that route; we never create, modify, or stop another app's VPN.
@MainActor final class RecoveryTunnel {
    private(set) var shared = false
    private(set) var displaced = false
    enum Launch { case app, control(allowSwitch: Bool) }

    private var loopback: Task<Bool, Never>?
    func checkExistingRoute() {
        guard loopback == nil, LoopbackProbe.hasVPN() else { return }
        loopback = Task { await LoopbackProbe.returns() }
    }

    func start(service: UInt16 = FlightPort.usual, launch: Launch = .app) async throws {
        shared = false
        displaced = false
        guard LoopbackProbe.hasVPN() else { throw FlightFault.vpnPermission }
        let returns: Bool
        if let loopback { returns = await loopback.value }
        else { returns = await LoopbackProbe.returns() }
        loopback = nil
        try Task.checkCancellation()
        guard returns else { throw FlightFault.vpnStart }
        shared = true
    }

    func requestStop() { shared = false }
    func close() async -> Bool {
        loopback?.cancel()
        loopback = nil
        shared = false
        return true
    }
    func remove() async throws { _ = await close() }
}

#if DIVE_FLIGHT
extension RecoveryTunnel {
    var connected: Bool { shared && LoopbackProbe.hasVPN() }
    func progress() async -> Int { shared ? -4 : -1 }
    func follow(_ port: UInt16) async {}
    func search(_ on: Bool) async {}
}
#endif
