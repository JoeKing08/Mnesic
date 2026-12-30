package dev.mnesic.mobile

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import org.json.JSONObject

/**
 * Minimal thin shell UI for Mnesic on Android:
 * displays real IPC node state from `MnesicNodeService` and provides a one-tap
 * Reverse MCP Tunnel toggle.
 */
class MainActivity : Activity() {
    private var tunnelActive = false
    private lateinit var statusView: TextView
    private lateinit var toggleBtn: Button

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val raw = intent?.getStringExtra(MnesicNodeService.EXTRA_STATUS_JSON) ?: return
            runOnUiThread { applyIpcStatus(raw) }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 64, 48, 48)
        }

        statusView = TextView(this).apply {
            text = "Mnesic Node: Offline"
            textSize = 18f
        }

        toggleBtn = Button(this).apply {
            text = "Start Reverse MCP Tunnel"
            setOnClickListener { toggleTunnel() }
        }

        root.addView(statusView)
        root.addView(toggleBtn)
        setContentView(root)

        val filter = IntentFilter(MnesicNodeService.ACTION_STATUS_BROADCAST)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(statusReceiver, filter, RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(statusReceiver, filter)
        }
    }

    override fun onDestroy() {
        try {
            unregisterReceiver(statusReceiver)
        } catch (_: Exception) {
        }
        super.onDestroy()
    }

    private fun applyIpcStatus(raw: String) {
        try {
            val obj = JSONObject(raw)
            if (!obj.optBoolean("ok", true)) {
                val err = obj.optString("error", "unknown error")
                tunnelActive = false
                statusView.text = "Mnesic Node Error: $err"
                toggleBtn.text = "Start Reverse MCP Tunnel"
                return
            }
            val status = obj.optJSONObject("result") ?: obj.optJSONObject("status") ?: return
            if (!status.has("running")) return
            val running = status.optBoolean("running", false)
            val state = status.optString("tunnelState", "OFFLINE")
            tunnelActive = running && status.optBoolean("tunnelEnabled", false)
            statusView.text = if (running) {
                "Mnesic Node: $state"
            } else {
                "Mnesic Node: Offline"
            }
            toggleBtn.text = if (tunnelActive) "Stop Mnesic Node" else "Start Reverse MCP Tunnel"
        } catch (_: Exception) {
        }
    }

    private fun toggleTunnel() {
        val wantOnline = !tunnelActive
        val intent = Intent(this, MnesicNodeService::class.java).apply {
            action = if (wantOnline) MnesicNodeService.ACTION_START else MnesicNodeService.ACTION_STOP
            putExtra(MnesicNodeService.EXTRA_TUNNEL_ENABLED, wantOnline)
        }
        if (wantOnline && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        statusView.text = if (wantOnline) "Mnesic Node: Connecting…" else "Mnesic Node: Stopping…"
    }
}
