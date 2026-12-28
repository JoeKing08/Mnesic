import SwiftUI

final class MnesicNodeManager: ObservableObject {
    @Published var tunnelOnline = false
    @Published var statusText = "Mnesic Node: Offline"

    private let bridge = NodeBridge()

    init() {
        let docs = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let homeDir = docs.appendingPathComponent("mnesic-home", isDirectory: true)
        try? FileManager.default.createDirectory(at: homeDir, withIntermediateDirectories: true)
        bridge.ensureStarted(homeDir: homeDir, deviceId: "ios-device") { [weak self] json in
            DispatchQueue.main.async {
                self?.statusText = json
            }
        }
        bridge.sendIpcCommand(#"{"id":"start","cmd":"start","enableTunnel":false}"#)
    }

    func toggleTunnel() {
        tunnelOnline.toggle()
        bridge.sendIpcCommand(#"{"id":"toggle","cmd":"toggle_tunnel","enabled":\#(tunnelOnline)}"#)
        statusText = tunnelOnline ? "Mnesic Node: Online (Foreground Tunnel)" : "Mnesic Node: Local Bank Active (Offline)"
    }

    func handleScenePhase(_ phase: ScenePhase) {
        switch phase {
        case .background:
            bridge.sendIpcCommand(#"{"id":"pause","cmd":"lifecycle_pause"}"#)
        case .active:
            bridge.sendIpcCommand(#"{"id":"resume","cmd":"lifecycle_resume"}"#)
        default:
            break
        }
    }
}

@main
struct MnesicMobileApp: App {
    @StateObject private var manager = MnesicNodeManager()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            VStack(spacing: 20) {
                Text("Mnesic Equal-Citizen Node").font(.headline)
                Text(manager.statusText).font(.subheadline).multilineTextAlignment(.center)
                Button(manager.tunnelOnline ? "Stop Reverse MCP Tunnel" : "Start Reverse MCP Tunnel") {
                    manager.toggleTunnel()
                }
                .buttonStyle(.borderedProminent)
            }
            .padding()
            .onChange(of: scenePhase) { newPhase in
                manager.handleScenePhase(newPhase)
            }
        }
    }
}
