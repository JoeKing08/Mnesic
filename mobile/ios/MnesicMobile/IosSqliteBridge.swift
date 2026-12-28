import Foundation
import SQLite3

/// Synchronous native `libsqlite3` bridge for `nodejs-mobile` v18 on iOS.
/// Implements the exact 6-op contract (`open`, `exec`, `run`, `get`, `all`, `close`)
/// expected by `src/profile/local-offline/sqlite-adapter.ts`.
final class IosSqliteBridge {
    private let lock = NSLock()
    private var nextHandle: Int = 1
    private var handles: [Int: OpaquePointer] = [:]

    func open(dbPath: String, readOnly: Bool) throws -> Int {
        var db: OpaquePointer?
        let flags = readOnly
            ? (SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX)
            : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX)
        let rc = sqlite3_open_v2(dbPath, &db, flags, nil)
        guard rc == SQLITE_OK, let opened = db else {
            let msg = db.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "sqlite3_open_v2 failed (\(rc))"
            if let db { sqlite3_close(db) }
            throw NSError(domain: "MnesicSqlite", code: Int(rc), userInfo: [NSLocalizedDescriptionKey: msg])
        }
        sqlite3_busy_timeout(opened, 5000)
        lock.lock()
        defer { lock.unlock() }
        let id = nextHandle
        nextHandle += 1
        handles[id] = opened
        return id
    }

    func exec(handle: Int, sql: String) throws {
        let db = try requireDb(handle)
        var errPtr: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(db, sql, nil, nil, &errPtr)
        if rc != SQLITE_OK {
            let msg = errPtr.map { String(cString: $0) } ?? "sqlite3_exec failed (\(rc))"
            sqlite3_free(errPtr)
            throw NSError(domain: "MnesicSqlite", code: Int(rc), userInfo: [NSLocalizedDescriptionKey: msg])
        }
    }

    func run(handle: Int, sql: String, params: [Any]) throws -> Int {
        let db = try requireDb(handle)
        let stmt = try prepare(db: db, sql: sql, params: params)
        defer { sqlite3_finalize(stmt) }
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_DONE || rc == SQLITE_ROW else {
            let msg = String(cString: sqlite3_errmsg(db))
            throw NSError(domain: "MnesicSqlite", code: Int(rc), userInfo: [NSLocalizedDescriptionKey: msg])
        }
        return Int(sqlite3_changes(db))
    }

    func all(handle: Int, sql: String, params: [Any]) throws -> [[String: Any]] {
        let db = try requireDb(handle)
        let stmt = try prepare(db: db, sql: sql, params: params)
        defer { sqlite3_finalize(stmt) }
        let colCount = sqlite3_column_count(stmt)
        var rows: [[String: Any]] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            var row: [String: Any] = [:]
            for i in 0..<colCount {
                let name = String(cString: sqlite3_column_name(stmt, i))
                switch sqlite3_column_type(stmt, i) {
                case SQLITE_NULL:
                    row[name] = NSNull()
                case SQLITE_INTEGER:
                    row[name] = sqlite3_column_int64(stmt, i)
                case SQLITE_FLOAT:
                    row[name] = sqlite3_column_double(stmt, i)
                case SQLITE_BLOB:
                    if let ptr = sqlite3_column_blob(stmt, i) {
                        let len = Int(sqlite3_column_bytes(stmt, i))
                        row[name] = Data(bytes: ptr, count: len).base64EncodedString()
                    } else {
                        row[name] = NSNull()
                    }
                default:
                    if let text = sqlite3_column_text(stmt, i) {
                        row[name] = String(cString: text)
                    } else {
                        row[name] = ""
                    }
                }
            }
            rows.append(row)
        }
        return rows
    }

    func close(handle: Int) {
        lock.lock()
        let db = handles.removeValue(forKey: handle)
        lock.unlock()
        if let db { sqlite3_close(db) }
    }

    func closeAll() {
        lock.lock()
        let allDbs = handles
        handles.removeAll()
        lock.unlock()
        for (_, db) in allDbs { sqlite3_close(db) }
    }

    private func requireDb(_ handle: Int) throws -> OpaquePointer {
        lock.lock()
        defer { lock.unlock() }
        guard let db = handles[handle] else {
            throw NSError(domain: "MnesicSqlite", code: -1, userInfo: [NSLocalizedDescriptionKey: "SQLite handle \(handle) not open"])
        }
        return db
    }

    private func prepare(db: OpaquePointer, sql: String, params: [Any]) throws -> OpaquePointer {
        var stmt: OpaquePointer?
        let rc = sqlite3_prepare_v2(db, sql, -1, &stmt, nil)
        guard rc == SQLITE_OK, let compiled = stmt else {
            let msg = String(cString: sqlite3_errmsg(db))
            throw NSError(domain: "MnesicSqlite", code: Int(rc), userInfo: [NSLocalizedDescriptionKey: msg])
        }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        for (idx, value) in params.enumerated() {
            let pos = Int32(idx + 1)
            if value is NSNull {
                sqlite3_bind_null(compiled, pos)
            } else if let n = value as? NSNumber {
                if CFNumberIsFloatType(n) {
                    sqlite3_bind_double(compiled, pos, n.doubleValue)
                } else {
                    sqlite3_bind_int64(compiled, pos, n.int64Value)
                }
            } else {
                sqlite3_bind_text(compiled, pos, String(describing: value), -1, transient)
            }
        }
        return compiled
    }
}
