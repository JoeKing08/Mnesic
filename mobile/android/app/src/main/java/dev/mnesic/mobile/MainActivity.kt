package dev.mnesic.mobile

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Minimal thin shell UI for Mnesic on Android:
 * displays node state and provides a one-tap Reverse MCP Tunnel toggle backed
 * by `MnesicNodeService`.
 */
class MainActivity : Activity() {
    private var tunnelActive = false
    private lateinit var statusView: TextView
    private lateinit var toggleBtn: Button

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
    }

    private fun toggleTunnel() {
        tunnelActive = !tunnelActive
        val intent = Intent(this, MnesicNodeService::class.java).apply {
            action = if (tunnelActive) MnesicNodeService.ACTION_START else MnesicNodeService.ACTION_STOP
            putExtra(MnesicNodeService.EXTRA_TUNNEL_ENABLED, tunnelActive)
        }
        if (tunnelActive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        statusView.text = if (tunnelActive) "Mnesic Node: Online (Tunnel Active)" else "Mnesic Node: Offline"
        toggleBtn.text = if (tunnelActive) "Stop Mnesic Node" else "Start Reverse MCP Tunnel"
    }
}
