package dev.mnesic.mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.IBinder
import org.json.JSONObject
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Explicit user-toggled Foreground Service hosting the embedded Mnesic Node
 * runtime (`nodejs-mobile`). Keeps the Reverse MCP Tunnel alive only while
 * the user has toggled it on, and exposes a one-tap Stop action in the
 * persistent notification.
 */
class MnesicNodeService : Service() {

    companion object {
        const val CHANNEL_ID = "mnesic_node_channel"
        const val NOTIFICATION_ID = 4102
        const val ACTION_START = "dev.mnesic.mobile.ACTION_START"
        const val ACTION_STOP = "dev.mnesic.mobile.ACTION_STOP"
        const val ACTION_TOGGLE_TUNNEL = "dev.mnesic.mobile.ACTION_TOGGLE_TUNNEL"
        const val ACTION_STATUS_BROADCAST = "dev.mnesic.mobile.ACTION_STATUS_BROADCAST"
        const val EXTRA_TUNNEL_ENABLED = "tunnel_enabled"
        const val EXTRA_STATUS_JSON = "status_json"
    }

    private val sqliteBridge = AndroidSqliteBridge()
    private lateinit var nodeBridge: NodeBridge
    private var tunnelEnabled = false
    @Volatile private var stopAckLatch: CountDownLatch? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
        nodeBridge = NodeBridge(applicationContext, sqliteBridge) { statusJson ->
            try {
                val obj = JSONObject(statusJson)
                if (obj.optString("id") == "stop") {
                    stopAckLatch?.countDown()
                }
            } catch (_: Exception) {
            }
            val broadcast = Intent(ACTION_STATUS_BROADCAST).apply {
                setPackage(packageName)
                putExtra(EXTRA_STATUS_JSON, statusJson)
            }
            sendBroadcast(broadcast)
        }
        val homeDir = java.io.File(filesDir, "mnesic-home").apply { mkdirs() }
        nodeBridge.ensureStarted(homeDir, "android-device")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                val latch = CountDownLatch(1)
                stopAckLatch = latch
                sendIpcCommand("""{"id":"stop","cmd":"stop"}""")
                Thread({
                    try {
                        latch.await(3, TimeUnit.SECONDS)
                    } catch (_: InterruptedException) {
                    }
                    sqliteBridge.closeAll()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }, "mnesic-stop-drain").start()
                return START_NOT_STICKY
            }
            ACTION_TOGGLE_TUNNEL -> {
                tunnelEnabled = intent.getBooleanExtra(EXTRA_TUNNEL_ENABLED, false)
                sendIpcCommand("""{"id":"toggle","cmd":"toggle_tunnel","enabled":$tunnelEnabled}""")
                startForeground(NOTIFICATION_ID, buildNotification(tunnelEnabled))
                return START_STICKY
            }
            else -> {
                val enableTunnel = intent?.getBooleanExtra(EXTRA_TUNNEL_ENABLED, false) ?: false
                tunnelEnabled = enableTunnel
                startForeground(NOTIFICATION_ID, buildNotification(tunnelEnabled))
                sendIpcCommand("""{"id":"start","cmd":"start","enableTunnel":$enableTunnel}""")
                return START_STICKY
            }
        }
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Flush pending stream/outbox state before OS teardown.
        sendIpcCommand("""{"id":"pause","cmd":"lifecycle_pause"}""")
        super.onTaskRemoved(rootIntent)
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun buildNotification(online: Boolean): Notification {
        val stopIntent = Intent(this, MnesicNodeService::class.java).apply { action = ACTION_STOP }
        val stopPending = PendingIntent.getService(
            this,
            0,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val title = if (online) {
            "Mnesic Node Online — Tap to Stop"
        } else {
            "Mnesic Local Bank Active (Offline)"
        }
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle(title)
            .setContentText("Encrypted local memory bank & on-demand Reverse MCP")
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setOngoing(true)
            .setContentIntent(stopPending)
            .build()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Mnesic Node",
                NotificationManager.IMPORTANCE_LOW,
            )
            val nm = getSystemService(NotificationManager::class.java)
            nm?.createNotificationChannel(channel)
        }
    }

    private fun sendIpcCommand(jsonLine: String) {
        if (::nodeBridge.isInitialized) {
            nodeBridge.sendIpcCommand(jsonLine)
        }
    }
}
