package com.vibecast.receiver

import android.os.Handler
import android.os.Looper

/** Coarse receiver state; the notification has a text for each. */
enum class ReceiverLifecycle {
    STOPPED,
    STARTING,
    RUNNING,
    ERROR,
}

/**
 * One coherent view of the receiver for renderers (dashboard + notification).
 */
data class ReceiverStatus(
    val lifecycle: ReceiverLifecycle,
    /** Names of the players currently connected. */
    val players: List<String> = emptyList(),
    /** Where players connect (e.g. `192.168.2.6:8010`), once known. */
    val connectionHint: String = "",
)

/**
 * Shared UI state between [CastReceiverService] and [MainActivity].
 *
 * The service updates it from its worker and the main thread; updates are
 * marshalled to the main thread before notifying the listener.
 */
object ReceiverState {
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    var current: ReceiverStatus = ReceiverStatus(ReceiverLifecycle.STOPPED)
        private set

    private var listener: (() -> Unit)? = null

    fun setListener(callback: (() -> Unit)?) {
        listener = callback
    }

    fun update(status: ReceiverStatus) {
        current = status
        mainHandler.post { listener?.invoke() }
    }
}
