import Foundation
#if canImport(NodeMobile)
import NodeMobile
#endif

/// Launches the embedded `nodejs-mobile` runtime inside the iOS app process
/// (leaving the OS VPN Network Extension slot untouched) and connects two
/// anonymous POSIX pipe pairs for JSON-line IPC and synchronous SQLite calls.
final class NodeBridge {
    private let sqliteBridge = IosSqliteBridge()
    private var ipcWriteHandle: FileHandle?
    private var started = false
    private let stopLock = NSLock()
    private var stopAckSemaphore: DispatchSemaphore?

    func ensureStarted(homeDir: URL, deviceId: String, onStatusJson: @escaping (String) -> Void) {
        guard !started else { return }
        started = true

        var ipcToNode: [Int32] = [0, 0]
        var ipcFromNode: [Int32] = [0, 0]
        var sqlToSwift: [Int32] = [0, 0]
        var sqlFromSwift: [Int32] = [0, 0]
        pipe(&ipcToNode)
        pipe(&ipcFromNode)
        pipe(&sqlToSwift)
        pipe(&sqlFromSwift)

        ipcWriteHandle = FileHandle(fileDescriptor: ipcToNode[1], closeOnDealloc: true)

        DispatchQueue.global(qos: .utility).async {
            let reader = FileHandle(fileDescriptor: ipcFromNode[0], closeOnDealloc: true)
            self.readLines(from: reader) { line in
                if let data = line.data(using: .utf8),
                   let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   (obj["id"] as? String) == "stop" {
                    self.stopLock.lock()
                    self.stopAckSemaphore?.signal()
                    self.stopLock.unlock()
                }
                onStatusJson(line)
            }
        }

        DispatchQueue.global(qos: .userInitiated).async {
            let reqReader = FileHandle(fileDescriptor: sqlToSwift[0], closeOnDealloc: true)
            let respWriter = FileHandle(fileDescriptor: sqlFromSwift[1], closeOnDealloc: true)
            self.readLines(from: reqReader) { line in
                let resp = self.handleSqliteRequest(line)
                if let data = (resp + "\n").data(using: .utf8) {
                    respWriter.write(data)
                }
            }
        }

        let mainScript = Bundle.main.url(forResource: "main", withExtension: "mjs", subdirectory: "nodejs-project")?.path ?? ""
        let args = [
            "node",
            mainScript,
            "--home", homeDir.path,
            "--device-id", deviceId,
            "--ipc-in-fd", String(ipcToNode[0]),
            "--ipc-out-fd", String(ipcFromNode[1]),
            "--sqlite-out-fd", String(sqlToSwift[1]),
            "--sqlite-in-fd", String(sqlFromSwift[0]),
        ]

        DispatchQueue.global(qos: .userInitiated).async {
            self.startNodeEngine(arguments: args)
            self.started = false
        }
    }

    func sendIpcCommand(_ jsonLine: String) {
        guard let data = (jsonLine + "\n").data(using: .utf8) else { return }
        ipcWriteHandle?.write(data)
    }

    func shutdown() {
        let sem = DispatchSemaphore(value: 0)
        stopLock.lock()
        stopAckSemaphore = sem
        stopLock.unlock()
        sendIpcCommand(#"{"id":"stop","cmd":"stop"}"#)
        DispatchQueue.global(qos: .utility).async {
            _ = sem.wait(timeout: .now() + 3.0)
            self.stopLock.lock()
            self.stopAckSemaphore = nil
            self.stopLock.unlock()
            self.sqliteBridge.closeAll()
        }
    }

    private func startNodeEngine(arguments: [String]) {
        // Bound to NodeMobile.xcframework's C entrypoint `node_start(int argc, char* argv[])`
        var cStrings: [UnsafeMutablePointer<CChar>?] = arguments.map { strdup($0) }
        defer { cStrings.forEach { if let p = $0 { free(p) } } }
        #if canImport(NodeMobile)
        node_start(Int32(cStrings.count), &cStrings)
        #endif
    }

    private func handleSqliteRequest(_ raw: String) -> String {
        do {
            guard let data = raw.data(using: .utf8),
                  let req = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let op = req["op"] as? String else {
                return #"{"ok":false,"error":"invalid sqlite request"}"#
            }
            var out: [String: Any] = ["ok": true]
            switch op {
            case "open":
                let handle = try sqliteBridge.open(
                    dbPath: req["dbPath"] as? String ?? "",
                    readOnly: req["readOnly"] as? Bool ?? false
                )
                out["handle"] = handle
            case "exec":
                try sqliteBridge.exec(handle: req["handle"] as? Int ?? 0, sql: req["sql"] as? String ?? "")
            case "run":
                let changes = try sqliteBridge.run(
                    handle: req["handle"] as? Int ?? 0,
                    sql: req["sql"] as? String ?? "",
                    params: req["params"] as? [Any] ?? []
                )
                out["changes"] = changes
            case "get":
                let rows = try sqliteBridge.all(
                    handle: req["handle"] as? Int ?? 0,
                    sql: req["sql"] as? String ?? "",
                    params: req["params"] as? [Any] ?? []
                )
                out["row"] = rows.first ?? NSNull()
            case "all":
                let rows = try sqliteBridge.all(
                    handle: req["handle"] as? Int ?? 0,
                    sql: req["sql"] as? String ?? "",
                    params: req["params"] as? [Any] ?? []
                )
                out["rows"] = rows
            case "close":
                sqliteBridge.close(handle: req["handle"] as? Int ?? 0)
            default:
                return #"{"ok":false,"error":"unknown sqlite op"}"#
            }
            let encoded = try JSONSerialization.data(withJSONObject: out)
            return String(data: encoded, encoding: .utf8) ?? #"{"ok":false,"error":"encode failed"}"#
        } catch {
            let errObj: [String: Any] = ["ok": false, "error": error.localizedDescription]
            let encoded = (try? JSONSerialization.data(withJSONObject: errObj)) ?? Data()
            return String(data: encoded, encoding: .utf8) ?? #"{"ok":false,"error":"sqlite error"}"#
        }
    }

    private func readLines(from handle: FileHandle, onLine: (String) -> Void) {
        var buffer = Data()
        while true {
            let chunk = handle.availableData
            if chunk.isEmpty { break }
            buffer.append(chunk)
            while let nl = buffer.firstIndex(of: 0x0A) {
                let lineData = buffer.subdata(in: 0..<nl)
                buffer.removeSubrange(0...nl)
                if let line = String(data: lineData, encoding: .utf8), !line.isEmpty {
                    onLine(line)
                }
            }
        }
    }
}
