package com.vibecast.receiver

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import uniffi.vibecast_ffi.LogLevel
import uniffi.vibecast_ffi.LogSink
import uniffi.vibecast_ffi.PlayerStartedInfo
import uniffi.vibecast_ffi.ReceiverException
import uniffi.vibecast_ffi.ReceiverHandle
import uniffi.vibecast_ffi.ReceiverObserver
import uniffi.vibecast_ffi.ServerConfig
import uniffi.vibecast_ffi.TxtEntry
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.SocketException
import java.util.concurrent.Executors

/**
 * `connectedDevice` foreground service hosting the vibecast server.
 *
 * Always-on by design: the service is started at boot, after app updates
 * ([BootReceiver]), and whenever the app is opened, and it restarts itself
 * with backoff if startup fails (e.g. certificates are not provisioned yet).
 * "Off" is force-stopping the app or uninstalling it.
 *
 * It owns the blocking [ReceiverHandle] lifecycle (driven off the main thread),
 * a [WifiManager.WifiLock] held while serving, and — as the [ReceiverObserver] —
 * one `NsdManager` service registration **per player** that registers over the
 * bridge (torn down when the player disconnects). The Rust core advertises
 * nothing itself (`advertise_mdns = false`); discovery is entirely this layer's
 * job. As the [LogSink] it also mirrors the Rust log stream into [ReceiverLog]
 * for the dashboard.
 */
class CastReceiverService :
    Service(),
    ReceiverObserver,
    LogSink {
    private val worker = Executors.newSingleThreadExecutor()

    // Observer callbacks arrive on Rust/Tokio worker threads and NSD callbacks on a
    // system thread. What they change belongs to the main looper, so post it there.
    private val mainHandler = Handler(Looper.getMainLooper())
    private lateinit var nsdManager: NsdManager

    // The running receiver. Touched only on the worker thread.
    private var handle: ReceiverHandle? = null

    @Volatile
    private var wifiLock: WifiManager.WifiLock? = null

    // Serializes destroyed checks with ReceiverState updates and foreground notification changes.
    private val statusLock = Any()

    // Set (on main under statusLock) once the service is being destroyed; read anywhere so the
    // worker and late main-handler posts stop touching a torn-down service —
    // no new handle, no notification updates, no NSD re-registrations.
    @Volatile
    private var destroyed = false

    // The port of the running player bridge; null until it serves.
    @Volatile
    private var servingPort: UShort? = null

    // This device's address for the dashboard. It may arrive after the start (at
    // boot) and change later, so the callback below keeps it current.
    @Volatile
    private var lanIp: String? = null

    // Called on a system thread.
    private val networkCallback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(
                network: Network,
                linkProperties: LinkProperties,
            ) = refreshAddress()

            override fun onLost(network: Network) = refreshAddress()
        }

    // Player names for the notification; refreshed on the main looper, read anywhere.
    @Volatile
    private var playerNames: List<String> = emptyList()

    // Start-retry backoff. Touched only on the worker thread (startReceiver).
    private var retryCount = 0
    private var pendingRetry: Runnable? = null

    // Per-player NSD registrations, keyed by player id. Touched only on the main
    // looper (registerPlayer / unregisterPlayer are always posted there).
    private val registrations = HashMap<String, PlayerRegistration>()

    private data class PlayerAdvertisement(
        val name: String,
        val instanceName: String,
        val castPort: Int,
        val txt: List<TxtEntry>,
        val subtypes: Set<String>,
    )

    private enum class RegistrationState {
        PENDING,
        REGISTERED,
        FAILED,
    }

    private class PlayerRegistration(
        val listener: NsdManager.RegistrationListener,
        val advertisement: PlayerAdvertisement,
        var state: RegistrationState = RegistrationState.PENDING,
        var retryTask: Runnable? = null,
        val retryAttempt: Int = 0,
    )

    override fun onCreate() {
        super.onCreate()
        nsdManager = getSystemService(Context.NSD_SERVICE) as NsdManager
        createNotificationChannel()
        (getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager)
            .registerDefaultNetworkCallback(networkCallback)
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int,
    ): Int {
        // Reflect the current state (a re-open of the app must not reset the
        // live notification to "starting"); a fresh process defaults to that.
        startForegroundNotification(notificationText(ReceiverState.current))
        acquireWifiLock()
        worker.execute { startReceiver() }
        return START_STICKY
    }

    @Suppress("TooGenericExceptionCaught", "SwallowedException")
    private fun startReceiver() {
        if (handle != null || destroyed) {
            cancelRetry()
            return
        }
        val certs = Provisioning.certsPath(this)
        if (certs == null) {
            scheduleRetry(
                CERT_RETRY_MS,
                "certs.json not provisioned; push it via adb (debug builds only, see README)",
            )
            return
        }
        val address = updateLanIp()
        val config =
            ServerConfig(
                dataDir = filesDir.absolutePath,
                certsPath = certs,
                model = DEVICE_MODEL,
                bindHost = "0.0.0.0",
                playerPort = PLAYER_PORT,
                // Report this device's LAN address (bindHost is the wildcard, so
                // the Rust routing heuristic can't be trusted on a multi-interface
                // phone); null falls back to that heuristic.
                localIp = address,
            )
        updateStatus(ReceiverLifecycle.STARTING)
        ReceiverLog.append("starting receiver (player bridge port $PLAYER_PORT)")
        var newHandle: ReceiverHandle? = null
        try {
            newHandle = ReceiverHandle()
            newHandle.setLogSink(this)
            newHandle.start(config, this)
            // start() is blocking; returning without error means the bridge is
            // listening. No Cast device exists until a player registers.
            handle = newHandle
            retryCount = 0
            cancelRetry()
            servingPort = PLAYER_PORT
            mainHandler.post { refreshRunningState() }
        } catch (error: Exception) {
            // The failed handle never started, so there is nothing to stop.
            newHandle?.setLogSink(null)
            newHandle?.close()
            val reason =
                when (error) {
                    // Its message names only the port.
                    is ReceiverException.BindFailed -> "port ${error.port} is in use or not permitted"
                    else -> error.message ?: error.toString()
                }
            Log.e(TAG, "receiver start failed", error)
            scheduleRetry(nextBackoff(), "start failed ($reason)")
        }
    }

    // --- ReceiverObserver: invoked from Rust/Tokio worker threads ---

    override fun onPlayerStarted(started: PlayerStartedInfo) {
        mainHandler.post {
            registerPlayer(
                started.playerId,
                PlayerAdvertisement(
                    started.name,
                    started.instanceName,
                    started.castPort.toInt(),
                    started.txt,
                    started.mdnsSubtypes.map { "_$it" }.toSet(),
                ),
            )
            refreshRunningState()
        }
        Log.i(
            TAG,
            "player started: ${started.name} id=${started.playerId} cast=${started.castPort}",
        )
    }

    override fun onPlayerStopped(playerId: String) {
        mainHandler.post {
            unregisterPlayer(playerId)
            refreshRunningState()
        }
        Log.i(TAG, "player stopped: $playerId")
    }

    private fun refreshAddress() {
        updateLanIp()
        mainHandler.post { refreshRunningState() }
    }

    // Read and stored under one lock, so that an older address never replaces a newer one.
    @Synchronized
    private fun updateLanIp(): String? = localIpAddress().also { lanIp = it }

    /** Reflect the running server, its address and its players. Main looper only. */
    private fun refreshRunningState() {
        if (destroyed || servingPort == null) return
        playerNames =
            registrations.values
                .filter { it.state == RegistrationState.REGISTERED }
                .map { it.advertisement.name }
        val lifecycle =
            if (registrations.values.any { it.state == RegistrationState.FAILED }) {
                ReceiverLifecycle.ERROR
            } else {
                ReceiverLifecycle.RUNNING
            }
        updateStatus(lifecycle)
    }

    /**
     * The server keeps running, so its status does not change. The receiver has logged
     * the failure already, which reaches logcat and [onLog].
     */
    override fun onError(message: String) = Unit

    // --- LogSink: invoked from the Rust fan-out dispatcher thread ---

    override fun onLog(
        level: LogLevel,
        message: String,
    ) {
        // The formatted line already carries its level; keep it verbatim.
        ReceiverLog.append(message)
    }

    // --- Status plumbing ---

    private fun updateStatus(lifecycle: ReceiverLifecycle) {
        val connectionHint =
            servingPort?.let { port -> "${lanIp ?: "this tv"}:$port" }.orEmpty()
        val status = ReceiverStatus(lifecycle, playerNames, connectionHint)
        // A start that fails after onDestroy must not replace the final state.
        synchronized(statusLock) {
            if (!destroyed) {
                ReceiverState.update(status)
                startForegroundNotification(notificationText(status))
            }
        }
    }

    private fun notificationText(status: ReceiverStatus): String =
        when (status.lifecycle) {
            ReceiverLifecycle.RUNNING ->
                if (status.players.isEmpty()) {
                    getString(R.string.notification_running)
                } else {
                    resources.getQuantityString(
                        R.plurals.notification_running_players,
                        status.players.size,
                        status.players.size,
                    )
                }
            // STOPPED is transient here: a fresh service is starting next.
            ReceiverLifecycle.STARTING, ReceiverLifecycle.STOPPED ->
                getString(R.string.notification_starting)
            ReceiverLifecycle.ERROR -> getString(R.string.notification_error)
        }

    // --- Start-retry backoff (worker thread only) ---

    private fun scheduleRetry(
        delayMs: Long,
        detail: String,
    ) {
        if (destroyed) return
        updateStatus(ReceiverLifecycle.ERROR)
        ReceiverLog.append("$detail; retrying in ${delayMs / 1000}s")
        cancelRetry()
        val retry =
            Runnable {
                if (!destroyed) {
                    worker.execute { startReceiver() }
                }
            }
        pendingRetry = retry
        mainHandler.postDelayed(retry, delayMs)
    }

    private fun cancelRetry() {
        pendingRetry?.let { mainHandler.removeCallbacks(it) }
        pendingRetry = null
    }

    private fun nextBackoff(): Long {
        val delay = RETRY_BASE_MS shl retryCount.coerceAtMost(4)
        retryCount += 1
        return delay.coerceAtMost(RETRY_MAX_MS)
    }

    // --- NsdManager registration (one service per player) ---

    private fun registerPlayer(
        playerId: String,
        advertisement: PlayerAdvertisement,
        retryAttempt: Int = 0,
    ) {
        if (destroyed) return
        unregisterPlayer(playerId)
        val info =
            NsdServiceInfo().apply {
                serviceName = advertisement.instanceName
                serviceType = SERVICE_TYPE
                setPort(advertisement.castPort)
                advertisement.txt.forEach { entry -> setAttribute(entry.key, entry.value) }
                // Older versions have no documented way to register subtypes.
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                    subtypes = advertisement.subtypes
                }
            }
        val listener =
            object : NsdManager.RegistrationListener {
                override fun onServiceRegistered(info: NsdServiceInfo) {
                    // NsdManager may append " (2)" on a name clash; log the final name.
                    ReceiverLog.append("NSD registered as ${info.serviceName}")
                    Log.i(TAG, "NSD registered as ${info.serviceName}")
                    mainHandler.post { markRegistered(playerId, this) }
                }

                override fun onRegistrationFailed(
                    info: NsdServiceInfo,
                    errorCode: Int,
                ) {
                    Log.e(TAG, "NSD registration failed: $errorCode")
                    mainHandler.post { retryRegistration(playerId, this, errorCode) }
                }

                override fun onServiceUnregistered(info: NsdServiceInfo) {
                    Log.i(TAG, "NSD unregistered")
                }

                override fun onUnregistrationFailed(
                    info: NsdServiceInfo,
                    errorCode: Int,
                ) {
                    Log.e(TAG, "NSD unregistration failed: $errorCode")
                }
            }
        registrations[playerId] = PlayerRegistration(listener, advertisement, retryAttempt = retryAttempt)
        nsdManager.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener)
    }

    private fun markRegistered(
        playerId: String,
        listener: NsdManager.RegistrationListener,
    ) {
        val registration = registrations[playerId]?.takeIf { it.listener === listener } ?: return
        registration.state = RegistrationState.REGISTERED
        refreshRunningState()
    }

    /**
     * Senders cannot find the player until its registration succeeds, so try again
     * unless the player has left or reconnected since.
     */
    private fun retryRegistration(
        playerId: String,
        failed: NsdManager.RegistrationListener,
        errorCode: Int,
    ) {
        val registration = registrations[playerId]?.takeIf { it.listener === failed } ?: return
        registration.state = RegistrationState.FAILED
        registration.retryTask?.let { mainHandler.removeCallbacks(it) }
        refreshRunningState()
        val delayMs = (NSD_RETRY_MS shl registration.retryAttempt.coerceAtMost(4)).coerceAtMost(NSD_RETRY_MAX_MS)
        ReceiverLog.append(
            "NSD registration of ${registration.advertisement.name} failed ($errorCode); " +
                "retrying in ${delayMs / 1000}s",
        )
        val retry =
            Runnable {
                if (!destroyed && registrations[playerId] === registration) {
                    registerPlayer(playerId, registration.advertisement, registration.retryAttempt + 1)
                }
            }
        registration.retryTask = retry
        mainHandler.postDelayed(retry, delayMs)
    }

    @Suppress("SwallowedException")
    private fun unregisterPlayer(playerId: String) {
        registrations.remove(playerId)?.let { registration ->
            registration.retryTask?.let { mainHandler.removeCallbacks(it) }
            registration.retryTask = null
            if (registration.state == RegistrationState.FAILED) return
            try {
                nsdManager.unregisterService(registration.listener)
            } catch (error: IllegalArgumentException) {
                // Its registration failed or did not finish yet, so there is nothing to undo.
                Log.w(TAG, "NSD listener was not registered", error)
            }
        }
    }

    // --- Networking ---

    /**
     * This device's site-local IPv4 address: shown on the dashboard, and the
     * fallback for the eureka `ip_address`. Returns `null` (letting the Rust core
     * fall back to its routed-interface heuristic) if none can be resolved.
     */
    @Suppress("SwallowedException")
    private fun localIpAddress(): String? =
        try {
            NetworkInterface
                .getNetworkInterfaces()
                .asSequence()
                .filter { it.isUp && !it.isLoopback }
                // Mobile data and VPNs have private addresses too; the LAN comes first.
                .sortedByDescending { it.name.startsWith("eth") || it.name.startsWith("wlan") }
                .flatMap { it.inetAddresses.asSequence() }
                .filterIsInstance<Inet4Address>()
                .firstOrNull { it.isSiteLocalAddress }
                ?.hostAddress
        } catch (error: SocketException) {
            Log.w(TAG, "failed to resolve local IP; using core heuristic", error)
            null
        }

    // --- Wi-Fi lock ---

    // Keeps Wi-Fi out of power save. Newer Android versions honour the lock only
    // while the app is in the foreground with the screen on, and offer no substitute.
    @Suppress("DEPRECATION")
    private fun acquireWifiLock() {
        if (wifiLock != null) return
        // May be null on a device without Wi-Fi, such as an Ethernet-only TV.
        val wifi =
            applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
        wifiLock =
            wifi.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "vibecast:receiver").apply {
                setReferenceCounted(false)
                acquire()
            }
    }

    // --- Notification ---

    private fun createNotificationChannel() {
        val channel =
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.channel_name),
                NotificationManager.IMPORTANCE_LOW,
            )
        (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager)
            .createNotificationChannel(channel)
    }

    private fun startForegroundNotification(text: String) {
        ServiceCompat.startForeground(
            this,
            NOTIFICATION_ID,
            buildNotification(text),
            foregroundServiceType(),
        )
    }

    private fun buildNotification(text: String) =
        NotificationCompat
            .Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_launcher)
            .setContentIntent(contentIntent())
            .setOngoing(true)
            .build()

    private fun contentIntent(): PendingIntent {
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        return PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
    }

    private fun foregroundServiceType(): Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
        } else {
            0
        }

    @Suppress("TooGenericExceptionCaught", "SwallowedException")
    override fun onDestroy() {
        // Stop the worker and any late main-handler posts from touching a
        // torn-down service (new handles, notification updates, retries).
        synchronized(statusLock) {
            destroyed = true
            ReceiverState.update(
                ReceiverStatus(ReceiverLifecycle.STOPPED, players = emptyList()),
            )
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        }
        (getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager)
            .unregisterNetworkCallback(networkCallback)
        mainHandler.removeCallbacksAndMessages(null)
        registrations.keys.toList().forEach { unregisterPlayer(it) }
        val lock = wifiLock
        wifiLock = null
        worker.execute {
            // A start in progress has ended by now, so `handle` is what it left.
            try {
                handle?.use {
                    it.setLogSink(null)
                    it.stop()
                }
            } catch (error: Exception) {
                Log.e(TAG, "receiver stop failed", error)
            }
            handle = null
            // Release the Wi-Fi lock only after shutdown completes, so the radio
            // stays up for the receiver's cooperative teardown (clean TCP close,
            // app on_stop / DRM-release traffic). The stop task is the last word
            // on the worker: a final removal in case a racing status update
            // re-issued the notification after the main-thread teardown below.
            lock?.let { if (it.isHeld) it.release() }
            ServiceCompat.stopForeground(
                this@CastReceiverService,
                ServiceCompat.STOP_FOREGROUND_REMOVE,
            )
        }
        worker.shutdown()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "vibecast"
        private const val CHANNEL_ID = "vibecast_receiver"
        private const val NOTIFICATION_ID = 1
        private const val DEVICE_MODEL = "Chromecast"
        private const val PLAYER_PORT: UShort = 8010u
        private const val SERVICE_TYPE = "_googlecast._tcp"

        // Waiting for certificates pushed via adb: poll slowly.
        private const val CERT_RETRY_MS = 30_000L

        // Other start failures (e.g. port in use): 5s, 10s, 20s, 40s, then 60s.
        private const val RETRY_BASE_MS = 5_000L
        private const val RETRY_MAX_MS = 60_000L

        // Failed NSD registrations: 30s, 60s, 120s, 240s, then capped at 300s.
        private const val NSD_RETRY_MS = 30_000L
        private const val NSD_RETRY_MAX_MS = 300_000L

        fun start(context: Context) {
            context.startForegroundService(Intent(context, CastReceiverService::class.java))
        }
    }
}
