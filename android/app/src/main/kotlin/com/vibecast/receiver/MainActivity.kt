package com.vibecast.receiver

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity

/**
 * Receiver dashboard: where players connect, and the [ReceiverLog] tail. No
 * controls — the receiver is always-on: opening the app ensures it is
 * running, "off" is force-stopping the app or uninstalling it.
 */
class MainActivity : AppCompatActivity() {
    private val localNetworkRequest =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { renderConnection() }

    private lateinit var connectionView: TextView
    private lateinit var logScroll: ScrollView
    private lateinit var logView: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        connectionView = findViewById(R.id.connection)
        logScroll = findViewById(R.id.log_scroll)
        logView = findViewById(R.id.log)

        // Always-on: ensure the receiver service is running.
        CastReceiverService.start(this)
        if (savedInstanceState == null) {
            missingPermission()?.let { localNetworkRequest.launch(it) }
        }
    }

    override fun onStart() {
        super.onStart()
        ReceiverState.setListener { renderConnection() }
        ReceiverLog.setListener { renderLog() }
        renderConnection()
        renderLog()
    }

    override fun onStop() {
        ReceiverState.setListener(null)
        ReceiverLog.setListener(null)
        super.onStop()
    }

    /** Since Android 17, players and senders reach the app only with this permission. */
    private fun missingPermission(): String? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.CINNAMON_BUN) {
            Manifest.permission.ACCESS_LOCAL_NETWORK
                .takeIf { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        } else {
            null
        }

    private fun renderConnection() {
        if (missingPermission() != null) {
            connectionView.setText(R.string.local_network_denied)
            return
        }
        connectionView.text =
            ReceiverState.current.connectionHint
                .takeIf { it.isNotEmpty() }
                ?.let { getString(R.string.connection_format, it) }
                .orEmpty()
    }

    private fun renderLog() {
        // Follow the tail unless the reader scrolled up to inspect a line.
        val follow = !logScroll.canScrollVertically(1)
        logView.text = ReceiverLog.snapshot()
        if (follow) {
            logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
        }
    }
}
