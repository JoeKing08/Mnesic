package dev.mnesic.mobile

import android.database.Cursor
import android.database.sqlite.SQLiteCursor
import android.database.sqlite.SQLiteDatabase
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Synchronous native SQLite bridge for `nodejs-mobile` v18 (which lacks Node 22's
 * built-in `node:sqlite`). Exposes the exact 5-operation surface required by
 * `src/profile/local-offline/sqlite-adapter.ts`: open, exec, run, get, all, close.
 */
class AndroidSqliteBridge {
    private val nextHandle = AtomicInteger(1)
    private val handles = ConcurrentHashMap<Int, SQLiteDatabase>()

    fun open(dbPath: String, readOnly: Boolean): Int {
        val flags = if (readOnly) {
            SQLiteDatabase.OPEN_READONLY
        } else {
            SQLiteDatabase.OPEN_READWRITE or SQLiteDatabase.CREATE_IF_NECESSARY
        }
        val db = SQLiteDatabase.openDatabase(dbPath, null, flags)
        val id = nextHandle.getAndIncrement()
        handles[id] = db
        return id
    }

    private fun stripLeadingSqlComments(sql: String): String {
        var i = 0
        val n = sql.length
        while (i < n) {
            while (i < n && sql[i].isWhitespace()) i += 1
            if (i + 1 < n && sql[i] == '-' && sql[i + 1] == '-') {
                i += 2
                while (i < n && sql[i] != '\n') i += 1
                continue
            }
            if (i + 1 < n && sql[i] == '/' && sql[i + 1] == '*') {
                i += 2
                while (i + 1 < n && !(sql[i] == '*' && sql[i + 1] == '/')) i += 1
                i = if (i + 1 < n) i + 2 else n
                continue
            }
            break
        }
        return sql.substring(i)
    }

    private fun execOne(db: SQLiteDatabase, stmt: String) {
        val cleaned = stripLeadingSqlComments(stmt).trimEnd()
        if (cleaned.isEmpty()) return
        val upper = cleaned.uppercase()
        // Android SQLiteDatabase.execSQL() throws SQLiteException on statements that return rows
        // (e.g., `PRAGMA journal_mode = WAL;` or `PRAGMA busy_timeout = 5000;`), and explicit
        // BEGIN/COMMIT/ROLLBACK must bind through SQLiteSession so WAL reads/writes share the connection.
        when {
            upper.startsWith("PRAGMA") -> {
                db.rawQuery(cleaned, null).use { it.moveToFirst() }
            }
            upper == "BEGIN" || upper.startsWith("BEGIN ") -> {
                db.beginTransactionNonExclusive()
            }
            upper == "COMMIT" || upper.startsWith("COMMIT ") || upper == "END" || upper.startsWith("END ") -> {
                if (db.inTransaction()) {
                    db.setTransactionSuccessful()
                    db.endTransaction()
                } else {
                    db.execSQL(cleaned)
                }
            }
            (upper == "ROLLBACK" || upper.startsWith("ROLLBACK ")) && !upper.contains(" TO ") -> {
                if (db.inTransaction()) {
                    db.endTransaction()
                } else {
                    db.execSQL(cleaned)
                }
            }
            else -> {
                db.execSQL(cleaned)
            }
        }
    }

    fun exec(handle: Int, sql: String) {
        val db = requireDb(handle)
        val statements = splitSqlStatements(sql)
        if (statements.size <= 1) {
            statements.firstOrNull()?.let { execOne(db, it) }
            return
        }
        // PRAGMA journal_mode and explicit transaction control statements cannot be wrapped in beginTransaction().
        val bypassTx = statements.any {
            val upper = stripLeadingSqlComments(it).uppercase()
            upper.startsWith("PRAGMA") ||
                upper.startsWith("BEGIN") ||
                upper.startsWith("COMMIT") ||
                upper.startsWith("END") ||
                upper.startsWith("ROLLBACK") ||
                upper.startsWith("SAVEPOINT") ||
                upper.startsWith("RELEASE")
        }
        if (bypassTx) {
            for (stmt in statements) {
                execOne(db, stmt)
            }
            return
        }
        db.beginTransaction()
        try {
            for (stmt in statements) {
                execOne(db, stmt)
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    private fun splitSqlStatements(sql: String): List<String> {
        val out = ArrayList<String>()
        val cur = StringBuilder()
        var inSingleQuote = false
        var inLineComment = false
        var i = 0
        while (i < sql.length) {
            val ch = sql[i]
            if (inLineComment) {
                if (ch == '\n') {
                    inLineComment = false
                    cur.append(ch)
                }
                i += 1
                continue
            }
            if (!inSingleQuote && ch == '-' && i + 1 < sql.length && sql[i + 1] == '-') {
                inLineComment = true
                i += 2
                continue
            }
            if (ch == '\'') {
                cur.append(ch)
                if (inSingleQuote && i + 1 < sql.length && sql[i + 1] == '\'') {
                    cur.append('\'')
                    i += 2
                    continue
                }
                inSingleQuote = !inSingleQuote
                i += 1
                continue
            }
            if (ch == ';' && !inSingleQuote) {
                val trimmed = cur.toString().trim()
                if (trimmed.isNotEmpty()) out.add(trimmed)
                cur.setLength(0)
                i += 1
                continue
            }
            cur.append(ch)
            i += 1
        }
        val tail = cur.toString().trim()
        if (tail.isNotEmpty()) out.add(tail)
        return out
    }

    fun run(handle: Int, sql: String, params: Array<Any?>): Map<String, Long> {
        val db = requireDb(handle)
        val stmt = db.compileStatement(sql)
        try {
            params.forEachIndexed { idx, value ->
                val pos = idx + 1
                when (value) {
                    null -> stmt.bindNull(pos)
                    is Number -> if (value is Double || value is Float) {
                        stmt.bindDouble(pos, value.toDouble())
                    } else {
                        stmt.bindLong(pos, value.toLong())
                    }
                    is ByteArray -> stmt.bindBlob(pos, value)
                    else -> stmt.bindString(pos, value.toString())
                }
            }
            val changes = stmt.executeUpdateDelete().toLong()
            return mapOf("changes" to changes)
        } finally {
            stmt.close()
        }
    }

    fun get(handle: Int, sql: String, params: Array<Any?>): Map<String, Any?>? {
        val rows = all(handle, sql, params)
        return rows.firstOrNull()
    }

    fun all(handle: Int, sql: String, params: Array<Any?>): List<Map<String, Any?>> {
        val db = requireDb(handle)
        val cursor = db.rawQueryWithFactory(
            { _, masterQuery, editTable, query ->
                params.forEachIndexed { idx, value ->
                    val pos = idx + 1
                    when (value) {
                        null -> query.bindNull(pos)
                        is Number -> if (value is Double || value is Float) {
                            query.bindDouble(pos, value.toDouble())
                        } else {
                            query.bindLong(pos, value.toLong())
                        }
                        is ByteArray -> query.bindBlob(pos, value)
                        else -> query.bindString(pos, value.toString())
                    }
                }
                SQLiteCursor(masterQuery, editTable, query)
            },
            sql,
            null,
            null,
        )
        val out = ArrayList<Map<String, Any?>>()
        cursor.use { c ->
            val cols = c.columnNames
            while (c.moveToNext()) {
                val row = LinkedHashMap<String, Any?>(cols.size)
                for (i in cols.indices) {
                    row[cols[i]] = readColumn(c, i)
                }
                out.add(row)
            }
        }
        return out
    }

    fun close(handle: Int) {
        handles.remove(handle)?.close()
    }

    fun closeAll() {
        for (key in handles.keys.toList()) {
            handles.remove(key)?.close()
        }
    }

    private fun requireDb(handle: Int): SQLiteDatabase =
        handles[handle] ?: throw IllegalStateException("SQLite handle $handle is not open")

    private fun readColumn(c: Cursor, idx: Int): Any? = when (c.getType(idx)) {
        Cursor.FIELD_TYPE_NULL -> null
        Cursor.FIELD_TYPE_INTEGER -> c.getLong(idx)
        Cursor.FIELD_TYPE_FLOAT -> c.getDouble(idx)
        Cursor.FIELD_TYPE_BLOB -> c.getBlob(idx)
        else -> c.getString(idx)
    }
}
