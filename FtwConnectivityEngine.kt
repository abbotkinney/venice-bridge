package com.ftw.connectivity.android

import android.content.Context
import androidx.work.*
import com.ftw.connectivity.core.*
import kotlinx.coroutines.*
import java.io.File
import java.util.concurrent.TimeUnit

/** Construct exactly once from Application.onCreate; never embed credentials in source code. */
class FtwConnectivityEngine(
    context: Context,
    endpoints: SecureTransportEndpoints,
    tokens: TransportTokenProvider,
    private val crypto: PacketCrypto,
    private val identity: PacketIdentity,
    private val destination: String,
    storeDirectory: File = File(context.noBackupFilesDir, "ftw-packet-queue"),
    private val onQueueRejected: (packetId: String) -> Unit
) : AutoCloseable {
    private val app = context.applicationContext
    val authorization = NetworkAuthorizationStore(app)
    val discovery = WifiDiscovery(app, authorization)
    val suggestions = ApprovedWifiSuggestions(app, authorization)
    private val store = FilePacketStore(storeDirectory.toPath())
    val monitor: ConnectionMonitor
    val transport: SecureTransport
    private val scheduler: PriorityScheduler
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var foregroundJob: Job? = null
    private var started = false
    @Volatile private var closed = false
    init {
        require(destination in endpoints.uploadByDestination)
        // These lambdas run only AFTER construction, when monitor/transport are both assigned.
        var currentMonitor: ConnectionMonitor? = null
        var currentTransport: SecureTransport? = null
        monitor = ConnectionMonitor(app, authorization, EndpointProbe { currentTransport?.probeEndpoint(it) == true }, onRouteInvalidated = { currentTransport?.onNetworkChanged() })
        currentMonitor = monitor
        transport = SecureTransport(endpoints, NetworkProvider { currentMonitor?.deliveryNetwork() }, tokens, probeNetworkProvider = NetworkProvider { currentMonitor?.approvedNetwork() })
        currentTransport = transport
        scheduler = PriorityScheduler(store, transport)
    }
    @Synchronized fun start() {
        check(!closed); if (started) return
        suggestions.refresh(); discovery.start(); monitor.start(); started = true
        FtwConnectivityRuntime.install(this)
        val periodic = PeriodicWorkRequestBuilder<FtwDeliveryWorker>(15, TimeUnit.MINUTES)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS).build()
        WorkManager.getInstance(app).enqueueUniquePeriodicWork("ftw-connectivity-periodic", ExistingPeriodicWorkPolicy.KEEP, periodic)
    }
    /** Call while the host is legitimately running in the foreground; no background service loophole. */
    @Synchronized fun setForeground(active: Boolean) {
        check(!closed)
        foregroundJob?.cancel(); foregroundJob = null
        if (active) { start(); foregroundJob = scope.launch { while (isActive) { val attempted = tick(); delay(if (attempted) 20 else 1_000) } } }
    }
    /** Metadata should be compressed before this call; bytes are encrypted before they touch disk. */
    fun enqueue(
        kind: PacketKind,
        eventId: String,
        payload: ByteArray,
        expiresAtMillis: Long,
        thumbnailDependencyId: String? = null,
        packetId: String = "$eventId:${kind.name.lowercase()}"
    ): Boolean {
        check(!closed)
        val packet = crypto.seal(PacketMetadata(packetId, kind, eventId, destination, System.currentTimeMillis(), expiresAtMillis, thumbnailDependencyId), identity, payload)
        return enqueueVerified(packet)
    }
    /** For sealed local packets; untrusted peer frames belong in OpaqueRelay, NOT this outbound queue. */
    fun enqueueVerified(packet: QueuedPacket): Boolean {
        check(!closed)
        val verified = crypto.verify(packet)
        require(verified.identity == identity && packet.destination == destination)
        val accepted = scheduler.enqueue(packet)
        if (accepted) requestDelivery() else onQueueRejected(packet.id)
        return accepted
    }
    fun enqueueMetadata(kind: PacketKind, eventId: String, jsonUtf8: ByteArray, expiresAtMillis: Long): Boolean {
        require(kind != PacketKind.VIDEO && kind != PacketKind.THUMBNAIL)
        return enqueue(kind, eventId, MetadataBatcher.compressMetadata(jsonUtf8), expiresAtMillis)
    }
    /** Must run on an IO thread. Each step yields after one <=64 KiB ciphertext chunk. */
    fun tick(): Boolean = if (closed) false else scheduler.tick(monitor.status.value.snapshot)
    fun queuedCount(): Int = if (closed) 0 else store.all().size
    private fun requestDelivery() {
        val work = OneTimeWorkRequestBuilder<FtwDeliveryWorker>()
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS).build()
        // APPEND_OR_REPLACE avoids the enqueue-during-finishing-worker race; queued packets are durable.
        WorkManager.getInstance(app).enqueueUniqueWork("ftw-connectivity-drain", ExistingWorkPolicy.APPEND_OR_REPLACE, work)
    }
    override fun close() {
        closed = true; scope.cancel(); monitor.close(); transport.close(); discovery.close(); suggestions.close()
        synchronized(scheduler) { store.close() }; FtwConnectivityRuntime.uninstall(this)
    }
}

/** Application must install the same single-writer engine before a worker can execute after restart. */
object FtwConnectivityRuntime {
    @Volatile private var installed: FtwConnectivityEngine? = null
    @Synchronized fun install(engine: FtwConnectivityEngine) {
        require(installed == null || installed === engine) { "FTW engine already installed" }; installed = engine
    }
    internal fun current(): FtwConnectivityEngine? = installed
    @Synchronized internal fun uninstall(engine: FtwConnectivityEngine) { if (installed === engine) installed = null }
}

class FtwDeliveryWorker(context: Context, parameters: WorkerParameters) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val engine = FtwConnectivityRuntime.current() ?: return@withContext Result.retry()
        engine.start()
        // Allow callbacks and TLS reachability validation to arrive, without assuming CONNECTED is usable.
        var waited = 0
        while (engine.monitor.deliveryNetwork() == null && waited < 10 && !isStopped) { delay(1_000); waited++ }
        if (engine.monitor.deliveryNetwork() == null) return@withContext if (engine.queuedCount() > 0) Result.retry() else Result.success()
        val deadline = android.os.SystemClock.elapsedRealtime() + 60_000
        while (!isStopped && android.os.SystemClock.elapsedRealtime() < deadline) {
            ensureActive()
            if (!engine.tick()) break
            yield()
        }
        if (engine.queuedCount() == 0) Result.success() else Result.retry()
    }
}
