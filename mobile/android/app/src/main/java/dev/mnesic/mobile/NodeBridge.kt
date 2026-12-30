package dev.mnesic.mobile

import android.content.Context
import android.os.ParcelFileDescriptor
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Manages the embedded `nodejs-mobile` runtime and wires two anonymous OS pipe pairs:
 *  1. Control IPC pipe (JSON-line commands -> `createMobileIpcHandler` in `main.mjs`).
 *  2. Synchronous SQLite pipe (`AndroidSqliteBridge` -> `registerSqliteDriver` in `main.mjs`).
 */
class NodeBridge(
    private val context: Context,
    private val sqliteBridge: AndroidSqliteBridge,
    private val onStatusJson: (String) -> Unit = {},
) {
    companion object {
        init {
            System.loadLibrary("node")
            System.loadLibrary("mnesic_node_bridge")
        }
    }

    private external fun nativeCreatePipe(): IntArray?
    private external fun nativeStartNode(arguments: Array<String>): Int

    private val started = AtomicBoolean(false)
    @Volatile private var ipcWriter: BufferedWriter? = null
    // Retain ParcelFileDescriptor references for the lifetime of the bridge so GC never
    // finalizes and closes active pipe file descriptors while streams are still using them.
    private var ipcOutPfd: ParcelFileDescriptor? = null
    private var ipcInPfd: ParcelFileDescriptor? = null
    private var sqlReqPfd: ParcelFileDescriptor? = null
    private var sqlRespPfd: ParcelFileDescriptor? = null

    fun ensureStarted(homeDir: File, deviceId: String) {
        if (!started.compareAndSet(false, true)) return

        val projectDir = extractNodeAssetsIfNeeded()
        val mainScript = File(projectDir, "main.mjs").absolutePath

        val ipcToNode = nativeCreatePipe() ?: error("failed to create ipcToNode pipe")
        val ipcFromNode = nativeCreatePipe() ?: error("failed to create ipcFromNode pipe")
        val sqlToJava = nativeCreatePipe() ?: error("failed to create sqlToJava pipe")
        val sqlFromJava = nativeCreatePipe() ?: error("failed to create sqlFromJava pipe")

        val outPfd = ParcelFileDescriptor.adoptFd(ipcToNode[1])
        ipcOutPfd = outPfd
        ipcWriter = BufferedWriter(OutputStreamWriter(FileOutputStream(outPfd.fileDescriptor), Charsets.UTF_8))

        // Reader thread for JSON-line responses from Node
        Thread({
            val pfd = ParcelFileDescriptor.adoptFd(ipcFromNode[0])
            ipcInPfd = pfd
            BufferedReader(InputStreamReader(FileInputStream(pfd.fileDescriptor), Charsets.UTF_8)).use { reader ->
                while (true) {
                    val line = reader.readLine() ?: break
                    onStatusJson(line)
                }
            }
        }, "mnesic-ipc-reader").apply { isDaemon = true; start() }

        // Synchronous SQLite bridge loop serving Node's `SqliteDriver` over anonymous pipe
        Thread({
            val reqPfd = ParcelFileDescriptor.adoptFd(sqlToJava[0])
            val respPfd = ParcelFileDescriptor.adoptFd(sqlFromJava[1])
            sqlReqPfd = reqPfd
            sqlRespPfd = respPfd
            val reader = BufferedReader(InputStreamReader(FileInputStream(reqPfd.fileDescriptor), Charsets.UTF_8))
            val writer = BufferedWriter(OutputStreamWriter(FileOutputStream(respPfd.fileDescriptor), Charsets.UTF_8))
            reader.use { r ->
                writer.use { w ->
                    while (true) {
                        val line = r.readLine() ?: break
                        val resp = handleSqliteRequest(line)
                        w.write(resp)
                        w.newLine()
                        w.flush()
                    }
                }
            }
        }, "mnesic-sqlite-bridge").apply { isDaemon = true; start() }

        // Launch embedded Node runtime
        Thread({
            nativeStartNode(
                arrayOf(
                    "node",
                    mainScript,
                    "--home", homeDir.absolutePath,
                    "--device-id", deviceId,
                    "--ipc-in-fd", ipcToNode[0].toString(),
                    "--ipc-out-fd", ipcFromNode[1].toString(),
                    "--sqlite-out-fd", sqlToJava[1].toString(),
                    "--sqlite-in-fd", sqlFromJava[0].toString(),
                ),
            )
            started.set(false)
        }, "mnesic-node-runtime").start()
    }

    @Synchronized
    fun sendIpcCommand(jsonLine: String) {
        val w = ipcWriter ?: return
        w.write(jsonLine)
        w.newLine()
        w.flush()
    }

    private fun handleSqliteRequest(raw: String): String {
        return try {
            val req = JSONObject(raw)
            val op = req.getString("op")
            val result = JSONObject().put("ok", true)
            when (op) {
                "open" -> {
                    val handle = sqliteBridge.open(req.getString("dbPath"), req.optBoolean("readOnly", false))
                    result.put("handle", handle)
                }
                "exec" -> {
                    sqliteBridge.exec(req.getInt("handle"), req.getString("sql"))
                }
                "run" -> {
                    val params = jsonArrayToAnyArray(req.optJSONArray("params"))
                    val res = sqliteBridge.run(req.getInt("handle"), req.getString("sql"), params)
                    result.put("changes", res["changes"] ?: 0L)
                }
                "get" -> {
                    val params = jsonArrayToAnyArray(req.optJSONArray("params"))
                    val row = sqliteBridge.get(req.getInt("handle"), req.getString("sql"), params)
                    result.put("row", row?.let { JSONObject(it) } ?: JSONObject.NULL)
                }
                "all" -> {
                    val params = jsonArrayToAnyArray(req.optJSONArray("params"))
                    val rows = sqliteBridge.all(req.getInt("handle"), req.getString("sql"), params)
                    val arr = JSONArray()
                    rows.forEach { arr.put(JSONObject(it)) }
                    result.put("rows", arr)
                }
                "close" -> {
                    sqliteBridge.close(req.getInt("handle"))
                }
                else -> return JSONObject().put("ok", false).put("error", "unknown sqlite op: $op").toString()
            }
            result.toString()
        } catch (e: Exception) {
            JSONObject().put("ok", false).put("error", e.message ?: e.toString()).toString()
        }
    }

    private fun jsonArrayToAnyArray(arr: JSONArray?): Array<Any?> {
        if (arr == null) return emptyArray()
        return Array(arr.length()) { idx -> if (arr.isNull(idx)) null else arr.get(idx) }
    }

    private fun jsonArrayToStringArray(arr: JSONArray?): Array<String> {
        if (arr == null) return emptyArray()
        return Array(arr.length()) { idx -> if (arr.isNull(idx)) "" else arr.get(idx).toString() }
    }

    private fun extractNodeAssetsIfNeeded(): File {
        val dest = File(context.filesDir, "nodejs-project")
        val stampFile = File(dest, ".asset-stamp")
        val currentStamp = try {
            val info = context.packageManager.getPackageInfo(context.packageName, 0)
            "${info.lastUpdateTime}:${info.longVersionCode}"
        } catch (_: Exception) {
            "unknown"
        }
        val existingStamp = if (stampFile.exists()) stampFile.readText().trim() else ""
        if (existingStamp == currentStamp &&
            File(dest, "main.mjs").exists() &&
            File(dest, "dist/src/memory/mobile-runtime.js").exists()
        ) {
            return dest
        }
        if (dest.exists()) dest.deleteRecursively()
        copyAssetTree("nodejs-project", dest)
        stampFile.writeText(currentStamp)
        return dest
    }

    private fun copyAssetTree(assetPath: String, destDir: File) {
        val children = context.assets.list(assetPath) ?: emptyArray()
        if (children.isEmpty()) {
            destDir.parentFile?.mkdirs()
            context.assets.open(assetPath).use { input ->
                FileOutputStream(destDir).use { output -> input.copyTo(output) }
            }
        } else {
            destDir.mkdirs()
            for (child in children) {
                copyAssetTree("$assetPath/$child", File(destDir, child))
            }
        }
    }
}
