package com.ftw.connectivity.android

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.aware.AttachCallback
import android.net.wifi.aware.DiscoverySession
import android.net.wifi.aware.DiscoverySessionCallback
import android.net.wifi.aware.PeerHandle
import android.net.wifi.aware.PublishConfig
import android.net.wifi.aware.PublishDiscoverySession
import android.net.wifi.aware.SubscribeConfig
import android.net.wifi.aware.SubscribeDiscoverySession
import android.net.wifi.aware.WifiAwareManager
import android.net.wifi.aware.WifiAwareNetworkInfo
import android.net.wifi.aware.WifiAwareNetworkSpecifier
import android.net.wifi.aware.WifiAwareSession
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Optional FTW Ring transport. No core dependency, internet routing, identity inference, or plaintext
 * event interpretation. Android 29+, compileSdk 35. Host callbacks must be cancellation-cooperative.
 * Use one role per instance; different devices use opposite roles and the same service name/secret.
 */
class AwareController(
    context: Context,
    private val credentialSource: CredentialSource,
    private val security: SecurityPolicy,
    private val receiver: EncryptedEventReceiver,
    private val observer: Observer,
    private val serviceName: String = "ftw-ring-v1",
) {
    enum class Role { PUBLISHER, SUBSCRIBER }
    enum class State { DISABLED, BLOCKED, ATTACHING, DISCOVERING, CONNECTED, PEER_CLOSED, STOPPED }

    data class Settings(
        val optedIn: Boolean = false,
        val discoveryAllowed: Boolean = true,
        val role: Role = Role.PUBLISHER,
        /** Local host identity, NEVER placed in discovery messages. Required for the subscriber. */
        val initiatorPeerId: String? = null,
    )

    /** Preprovision through a separately authenticated host channel; a random 32-byte per-pair secret. */
    class Credential(val peerId: String, val secret: ByteArray)

    interface CredentialSource {
        /** Return only authenticated, currently allowlisted peers, at most 32. No TOFU or accept-all. */
        suspend fun loadAllowlistedCredentials(): List<Credential>
    }

    interface SecurityPolicy {
        suspend fun authorizePeer(peerId: String, role: Role): Boolean
        /** Validate the host's opaque encrypted/signed envelope, including event replay/dedup policy. */
        suspend fun validateEncryptedSignature(peerId: String, encryptedEnvelope: ByteArray): Boolean
        suspend fun authorizeReceive(peerId: String, encryptedEnvelope: ByteArray): Boolean
        /** Apply audience/privacy/media policy to ciphertext before queueing it. */
        suspend fun authorizeSend(peerId: String, encryptedEnvelope: ByteArray): Boolean
    }

    interface EncryptedEventReceiver {
        /** Hand ciphertext to the host relay core only AFTER signature validation and authorization. */
        suspend fun receiveEncryptedEvent(peerId: String, encryptedEnvelope: ByteArray)
    }

    interface Observer {
        /** Called on the controller worker. Identifiers here are host-local, never discovery IDs. */
        fun onState(state: State, peerId: String? = null)
    }

    data class Readiness(val supported: Boolean, val permissionsGranted: Boolean,
                         val locationReady: Boolean, val available: Boolean) {
        val ready: Boolean get() = supported && permissionsGranted && locationReady && available
    }

    private val app = context.applicationContext
    private val manager = app.getSystemService(WifiAwareManager::class.java)
    private val connectivity = app.getSystemService(ConnectivityManager::class.java)
    private val mainHandler = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "ftw-aware-state") }
        .asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + worker)
    private val random = SecureRandom()
    private var settings = Settings()
    private var generation = 0L
    private var disposed = false
    private var registered = false
    private var attaching = false
    private var aware: WifiAwareSession? = null
    private var discovery: DiscoverySession? = null
    private var credentials = emptyList<Credential>()
    private val peers = mutableMapOf<PeerHandle, Peer>()
    // Session tombstones survive stop/restart for the life of this instance. Fresh responder nonces
    // still make old proofs unusable after process death. No persistent public peer identifiers.
    private val retired = linkedMapOf<String, Long>()
    private var ticker: Job? = null
    private var messageId = 1

    private class Incoming(val generation: Long, val handle: PeerHandle, val message: ByteArray?)
    private val incoming = Channel<Incoming>(64)
    private enum class Phase { CHALLENGE, PROOF, ACCEPT, CONFIRM, READY, NETWORK, CONNECTED }
    private class Peer(
        val handle: PeerHandle,
        val generation: Long,
        val sid: ByteArray,
        val clientNonce: ByteArray,
        var phase: Phase,
        val born: Long = SystemClock.elapsedRealtime(),
    ) {
        var serverNonce: ByteArray? = null
        var credential: Credential? = null
        var transcript: ByteArray? = null
        var sessionKey: ByteArray? = null
        var pmk: ByteArray? = null
        var lastTx: ByteArray? = null
        var lastSent = 0L
        var deadline = born + HANDSHAKE_MS
        var authorizing = false
        var callback: ConnectivityManager.NetworkCallback? = null
        var network: Network? = null
        var info: WifiAwareNetworkInfo? = null
        var server: ServerSocket? = null
        var socket: Socket? = null
        var transfer: Job? = null
        @Volatile var writingSince = 0L
        val outbound = Channel<ByteArray>(QUEUE_CAPACITY)
    }

    private val availabilityReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            // Even a transition to available invalidates every old session, per Android's contract.
            scope.launch { if (!disposed && settings.optedIn) applySettings(settings) }
        }
    }

    init {
        require(serviceName.matches(Regex("[A-Za-z0-9_.-]{1,64}"))) { "Invalid Aware service name" }
        scope.launch {
            for (event in incoming) {
                if (event.generation != generation || !gatesOpen()) continue
                try {
                    if (event.message == null) {
                        if (settings.role == Role.SUBSCRIBER) hello(event.handle)
                    } else handleMessage(event.handle, event.message)
                } catch (e: CancellationException) { throw e }
                catch (_: Exception) { peers[event.handle]?.let { closePeer(it) } }
            }
        }
    }

    /** No permission request UI is performed by this module. The host must request permissions. */
    fun readiness(): Readiness {
        val supported = Build.VERSION.SDK_INT >= 29 &&
            app.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI_AWARE)
        val runtime = if (Build.VERSION.SDK_INT >= 33) Manifest.permission.NEARBY_WIFI_DEVICES
            else Manifest.permission.ACCESS_FINE_LOCATION
        val permissions = listOf(runtime, Manifest.permission.ACCESS_WIFI_STATE,
            Manifest.permission.CHANGE_WIFI_STATE, Manifest.permission.CHANGE_NETWORK_STATE,
            Manifest.permission.INTERNET).all {
            app.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED
        }
        val locationReady = Build.VERSION.SDK_INT >= 33 ||
            (app.getSystemService(LocationManager::class.java)?.isLocationEnabled == true)
        val available = supported && runCatching { manager?.isAvailable == true }.getOrDefault(false)
        return Readiness(supported, permissions, locationReady, available)
    }

    /** Independent opt-in AND discovery gate. Calling with defaults stops everything. */
    suspend fun update(newSettings: Settings = Settings()) = withContext(worker) {
        check(!disposed) { "Controller is shut down" }
        applySettings(newSettings)
    }

    /** Also use update(currentSettings) after permission/credential changes to reload the allowlist. */
    private suspend fun applySettings(newSettings: Settings) {
        settings = newSettings
        reset()
        val epoch = generation
        if (!settings.optedIn || !settings.discoveryAllowed) {
            unregisterAvailability()
            notify(State.DISABLED)
            return
        }
        registerAvailability()
        if (!readiness().ready || connectivity == null) { notify(State.BLOCKED); return }
        val supplied = try { withTimeoutOrNull(POLICY_MS) { credentialSource.loadAllowlistedCredentials() } }
        catch (e: CancellationException) { throw e }
        catch (_: Exception) { notify(State.BLOCKED); return }
        if (epoch != generation || disposed) return
        // Invalid/empty/duplicate credentials fail closed rather than filtering permissively.
        if (supplied == null || supplied.isEmpty() || supplied.size > MAX_CREDENTIALS ||
            supplied.any { it.peerId.isBlank() || it.peerId.length > 256 || it.secret.size != 32 } ||
            supplied.map { it.peerId }.toSet().size != supplied.size ||
            supplied.indices.any { i -> (0 until i).any { j ->
                MessageDigest.isEqual(supplied[i].secret, supplied[j].secret)
            } }) {
            notify(State.BLOCKED); return
        }
        credentials = supplied.map { Credential(it.peerId, it.secret.copyOf()) }
        if (settings.role == Role.SUBSCRIBER && credentials.none { it.peerId == settings.initiatorPeerId }) {
            credentials.forEach { it.secret.fill(0) }; credentials = emptyList()
            notify(State.BLOCKED); return
        }
        attaching = true
        notify(State.ATTACHING)
        try {
            manager!!.attach(object : AttachCallback() {
                override fun onAttached(session: WifiAwareSession) {
                    val work = scope.launch {
                        if (epoch != generation || disposed || !gatesOpen()) { session.close(); return@launch }
                        attaching = false
                        aware = session
                        startDiscovery(epoch, session)
                    }
                    // attach() cannot be canceled before onAttached supplies the session. A canceled
                    // scope may never execute the body, so completion must close that late resource.
                    work.invokeOnCompletion { failure -> if (failure != null) runCatching { session.close() } }
                }
                override fun onAttachFailed() {
                    scope.launch { if (epoch == generation) { reset(); notify(State.BLOCKED) } }
                }
                override fun onAwareSessionTerminated() {
                    scope.launch { if (epoch == generation) { reset(); notify(State.BLOCKED) } }
                }
            }, mainHandler)
            ticker = scope.launch {
                while (isActive && epoch == generation) {
                    delay(RETRY_MS)
                    if (!gatesOpen()) { reset(); notify(State.BLOCKED); break }
                    pruneRetired()
                    for (p in peers.values.toList()) {
                        if (p.writingSince != 0L && now() - p.writingSince > SOCKET_SETUP_MS) closePeer(p)
                        else if (p.phase != Phase.CONNECTED && now() > p.deadline) closePeer(p)
                        else if (p.lastTx != null && now() - p.lastSent >= RETRY_MS) transmit(p, p.lastTx!!)
                    }
                    // Attach/discovery callback loss must not leave an indefinitely held session.
                    if ((attaching || discovery == null) && now() - attachStarted > NETWORK_MS) {
                        reset(); notify(State.BLOCKED); break
                    }
                }
            }
            attachStarted = now()
        } catch (_: Exception) { reset(); notify(State.BLOCKED) }
    }

    private var attachStarted = 0L

    private fun startDiscovery(epoch: Long, session: WifiAwareSession) {
        val callback = object : DiscoverySessionCallback() {
            override fun onPublishStarted(s: PublishDiscoverySession) = started(s)
            override fun onSubscribeStarted(s: SubscribeDiscoverySession) = started(s)
            private fun started(s: DiscoverySession) {
                val work = scope.launch {
                    if (epoch != generation || disposed || !gatesOpen()) { s.close(); return@launch }
                    discovery = s
                    notify(State.DISCOVERING)
                }
                work.invokeOnCompletion { failure -> if (failure != null) runCatching { s.close() } }
            }
            override fun onServiceDiscovered(handle: PeerHandle, info: ByteArray, filter: MutableList<ByteArray>) {
                incoming.trySend(Incoming(epoch, handle, null))
            }
            override fun onMessageReceived(handle: PeerHandle, message: ByteArray) {
                // Bound before copying/dispatch. Callback threads never run crypto, host code, or sockets.
                if (message.size != 50) return
                incoming.trySend(Incoming(epoch, handle, message.copyOf()))
            }
            override fun onSessionConfigFailed() = terminated()
            override fun onSessionTerminated() = terminated()
            private fun terminated() {
                scope.launch { if (epoch == generation) { reset(); notify(State.BLOCKED) } }
            }
            override fun onServiceLost(handle: PeerHandle, reason: Int) {
                scope.launch { if (epoch == generation) peers[handle]?.let { closePeer(it) } }
            }
            // sendMessage success isn't protocol acknowledgement; periodic retransmission handles loss.
        }
        try {
            if (settings.role == Role.PUBLISHER) session.publish(
                PublishConfig.Builder().setServiceName(serviceName).build(), callback, mainHandler)
            else session.subscribe(SubscribeConfig.Builder().setServiceName(serviceName).build(), callback, mainHandler)
        } catch (_: Exception) { reset(); notify(State.BLOCKED) }
    }

    private fun hello(handle: PeerHandle) {
        if (!gatesOpen() || discovery == null || peers.containsKey(handle) || !hasCapacity()) return
        val credential = credentials.singleOrNull { it.peerId == settings.initiatorPeerId } ?: return
        val p = Peer(handle, generation, randomBytes(16), randomBytes(32), Phase.CHALLENGE)
        p.credential = credential
        peers[handle] = p
        transmit(p, packet(HELLO, p.sid, p.clientNonce))
    }

    private suspend fun handleMessage(handle: PeerHandle, bytes: ByteArray) {
        if (bytes.size != 50 || bytes[0] != VERSION) return
        val type = bytes[1]
        val sid = bytes.copyOfRange(2, 18)
        val body = bytes.copyOfRange(18, 50)
        val p = peers[handle]
        if (type == HELLO && settings.role == Role.PUBLISHER) {
            if (p != null) {
                if (equal(p.sid, sid) && equal(p.clientNonce, body)) p.lastTx?.let { transmit(p, it) }
                return
            }
            if (!hasCapacity() || retired.containsKey(id(sid))) return
            // No simultaneous reuse of a session identifier on a different transient peer handle.
            if (peers.values.any { equal(it.sid, sid) }) return
            val fresh = Peer(handle, generation, sid, body, Phase.PROOF)
            fresh.serverNonce = randomBytes(32)
            fresh.transcript = transcript(fresh)
            peers[handle] = fresh
            transmit(fresh, packet(CHALLENGE, sid, fresh.serverNonce!!))
            return
        }
        if (p == null || !active(p) || !equal(p.sid, sid)) return
        if (settings.role == Role.SUBSCRIBER) {
            when (type) {
                CHALLENGE -> {
                    if (p.serverNonce != null) {
                        if (equal(p.serverNonce!!, body)) p.lastTx?.let { transmit(p, it) }
                        return
                    }
                    if (p.phase != Phase.CHALLENGE) return
                    p.serverNonce = body
                    p.transcript = transcript(p)
                    p.phase = Phase.ACCEPT
                    transmit(p, packet(PROOF, sid, proof(p.credential!!.secret, p, "initiator")))
                }
                ACCEPT -> {
                    if (p.transcript == null || !equal(body, proof(p.credential!!.secret, p, "responder"))) return
                    if (p.phase == Phase.READY) { p.lastTx?.let { transmit(p, it) }; return }
                    if (p.phase != Phase.ACCEPT || p.authorizing) return
                    p.authorizing = true
                    val allowed = withTimeoutOrNull(POLICY_MS) {
                        security.authorizePeer(p.credential!!.peerId, settings.role)
                    } == true
                    if (!active(p)) return
                    p.authorizing = false
                    if (!allowed || !uniqueCredential(p)) { closePeer(p); return }
                    establishKey(p)
                    p.phase = Phase.READY
                    transmit(p, packet(CONFIRM, sid, proof(p.credential!!.secret, p, "confirm")))
                }
                READY -> {
                    if (p.phase != Phase.READY || !equal(body, proof(p.credential!!.secret, p, "ready"))) return
                    p.lastTx = null
                    requestDataPath(p, false)
                }
            }
        } else {
            when (type) {
                PROOF -> {
                    if (p.phase != Phase.PROOF) {
                        if (p.credential != null && equal(body, proof(p.credential!!.secret, p, "initiator")))
                            p.lastTx?.let { transmit(p, it) }
                        return
                    }
                    if (p.authorizing) return
                    val matches = credentials.filter { equal(body, proof(it.secret, p, "initiator")) }
                    if (matches.size != 1) { closePeer(p); return }
                    p.credential = matches.single()
                    p.authorizing = true
                    val allowed = withTimeoutOrNull(POLICY_MS) {
                        security.authorizePeer(p.credential!!.peerId, settings.role)
                    } == true
                    if (!active(p)) return
                    p.authorizing = false
                    if (!allowed || !uniqueCredential(p)) { closePeer(p); return }
                    establishKey(p)
                    p.phase = Phase.CONFIRM
                    transmit(p, packet(ACCEPT, sid, proof(p.credential!!.secret, p, "responder")))
                }
                CONFIRM -> {
                    if (p.credential == null || !equal(body, proof(p.credential!!.secret, p, "confirm"))) return
                    if (p.phase == Phase.NETWORK) { p.lastTx?.let { transmit(p, it) }; return }
                    if (p.phase != Phase.CONFIRM) return
                    // Both challenge proofs and host authorization precede ANY responder request.
                    requestDataPath(p, true)
                    if (active(p) && p.callback != null)
                        transmit(p, packet(READY, sid, proof(p.credential!!.secret, p, "ready")))
                }
            }
        }
    }

    private fun uniqueCredential(p: Peer): Boolean = peers.values.none {
        it !== p && it.credential?.peerId == p.credential?.peerId && it.sessionKey != null
    }

    private fun establishKey(p: Peer) {
        p.sessionKey = hkdf(p.credential!!.secret, sha256(p.transcript!!), "ftw-ring/session")
    }

    private fun requestDataPath(p: Peer, publisher: Boolean) {
        if (!active(p) || p.sessionKey == null || p.callback != null) return
        try {
            // Never use the arbitrary-peer PublishDiscoverySession-only Builder constructor.
            val builder = WifiAwareNetworkSpecifier.Builder(discovery!!, p.handle)
            // The framework may retain the byte array; keep it intact until unregistering the request.
            p.pmk = hkdf(p.sessionKey!!, sha256(p.transcript!!), "ftw-ring/ndp-pmk")
            builder.setPmk(p.pmk!!)
            if (publisher) {
                val server = ServerSocket()
                p.server = server
                server.soTimeout = NETWORK_MS.toInt()
                server.bind(InetSocketAddress(InetAddress.getByName("::"), 0), 1)
                builder.setPort(server.localPort).setTransportProtocol(6) // TCP, publisher only.
            }
            val request = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI_AWARE)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .setNetworkSpecifier(builder.build()).build()
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    scope.launch { if (active(p)) { p.network = network; maybeConnect(p, publisher) } }
                }
                override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                    val info = capabilities.transportInfo as? WifiAwareNetworkInfo
                    scope.launch {
                        if (active(p) && (p.network == null || p.network == network)) {
                            p.info = info; maybeConnect(p, publisher)
                        }
                    }
                }
                override fun onLost(network: Network) {
                    scope.launch { if (active(p)) closePeer(p) }
                }
                override fun onUnavailable() {
                    scope.launch { if (active(p)) closePeer(p) }
                }
            }
            p.callback = callback
            p.phase = Phase.NETWORK
            p.deadline = now() + NETWORK_MS
            connectivity!!.requestNetwork(request, callback, mainHandler, NETWORK_MS.toInt())
        } catch (_: Exception) { closePeer(p) }
    }

    private fun maybeConnect(p: Peer, publisher: Boolean) {
        val network = p.network ?: return
        val info = p.info ?: return
        val address = info.peerIpv6Addr ?: return
        if (!active(p) || p.transfer != null || p.phase != Phase.NETWORK) return
        if (!publisher && (info.port !in 1..65535 || info.transportProtocol != 6)) return
        // Copy into the I/O job so reset can wipe state-owned key material without races.
        val key = p.sessionKey!!.copyOf()
        val sid = p.sid.copyOf()
        val transcript = p.transcript!!.copyOf()
        if (!publisher) {
            try { p.socket = network.socketFactory.createSocket() }
            catch (_: Exception) { key.fill(0); closePeer(p); return }
        }
        p.transfer = scope.launch(Dispatchers.IO) {
            try {
                val socket = if (publisher) acceptChosenPeer(p, address) else p.socket!!.also {
                    it.connect(InetSocketAddress(address, info.port), SOCKET_SETUP_MS)
                }
                socket.soTimeout = SOCKET_SETUP_MS
                socket.tcpNoDelay = true
                val input = DataInputStream(socket.getInputStream())
                val output = DataOutputStream(socket.getOutputStream())
                val keys = socketAuthentication(input, output, publisher, key, sid, transcript)
                try {
                    socket.soTimeout = SOCKET_IDLE_MS
                    val connected = withContext(worker) {
                        if (!active(p) || !gatesOpen()) false
                        else { p.phase = Phase.CONNECTED; p.lastTx = null; p.server?.close(); p.server = null
                            notify(State.CONNECTED, p.credential!!.peerId); true }
                    }
                    if (!connected) return@launch
                    transfer(p, input, output, keys.first, keys.second, sid, publisher)
                } finally { keys.first.fill(0); keys.second.fill(0) }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { /* Fail closed; never log envelope, challenges, secrets, or exceptions. */ }
            finally {
                key.fill(0)
                withContext(kotlinx.coroutines.NonCancellable + worker) { if (active(p)) closePeer(p) }
            }
        }
    }

    private suspend fun acceptChosenPeer(p: Peer, address: Inet6Address): Socket {
        // The listener must exist before advertising its port. IPv6 wildcard is the Android documented
        // server pattern; peer address AND fresh mutual socket authentication gate every accepted socket.
        repeat(4) {
            currentCoroutineContext().ensureActive()
            val candidate = p.server!!.accept()
            if (!candidate.inetAddress.address.contentEquals(address.address)) { candidate.close(); return@repeat }
            val accepted = withContext(worker) {
                if (!active(p)) false else { p.socket = candidate; true }
            }
            if (!accepted) { candidate.close(); throw IllegalStateException("Session ended") }
            return candidate
        }
        throw IllegalStateException("Unexpected peer")
    }

    /** Fresh socket challenges prevent replay of a captured socket preamble and rebind traffic keys. */
    private fun socketAuthentication(input: DataInputStream, output: DataOutputStream, publisher: Boolean,
                                     key: ByteArray, sid: ByteArray, transcript: ByteArray): Pair<ByteArray, ByteArray> {
        val client: ByteArray
        val server: ByteArray
        if (publisher) {
            client = ByteArray(32).also { input.readFully(it) }
            server = randomBytes(32)
            output.write(server); output.flush()
        } else {
            client = randomBytes(32)
            output.write(client); output.flush()
            server = ByteArray(32).also { input.readFully(it) }
        }
        val binding = sha256(concat(transcript, sid, client, server))
        fun tag(label: String) = hmac(key, concat(binding, utf8(label)))
        if (publisher) {
            val proof = ByteArray(32).also { input.readFully(it) }
            check(equal(proof, tag("socket-initiator"))) { "Socket authentication failed" }
            output.write(tag("socket-responder")); output.flush()
        } else {
            output.write(tag("socket-initiator")); output.flush()
            val proof = ByteArray(32).also { input.readFully(it) }
            check(equal(proof, tag("socket-responder"))) { "Socket authentication failed" }
        }
        val c2s = hkdf(key, binding, "ftw-ring/aes-gcm/initiator-to-responder")
        val s2c = hkdf(key, binding, "ftw-ring/aes-gcm/responder-to-initiator")
        return if (publisher) s2c to c2s else c2s to s2c
    }

    private suspend fun transfer(p: Peer, input: DataInputStream, output: DataOutputStream,
                                 sendKey: ByteArray, receiveKey: ByteArray, sid: ByteArray,
                                 publisher: Boolean) = coroutineScope {
        val sendRole: Byte = if (publisher) 1 else 0
        val receiveRole: Byte = if (publisher) 0 else 1
        val writer = launch(Dispatchers.IO) {
            var sequence = 0L
            try {
                while (isActive) {
                    val event = withTimeoutOrNull(HEARTBEAT_MS) { p.outbound.receive() } ?: ByteArray(0)
                    try {
                        check(sequence >= 0 && sequence < Long.MAX_VALUE)
                        val length = 8 + event.size + 16
                        val encrypted = crypt(Cipher.ENCRYPT_MODE, sendKey, sequence,
                            aad(sid, sendRole, length, sequence), event)
                        p.writingSince = now()
                        output.writeInt(length); output.writeLong(sequence); output.write(encrypted); output.flush()
                        sequence++
                    } finally { p.writingSince = 0L; event.fill(0) }
                }
            } finally { runCatching { p.socket?.close() } }
        }
        try {
            var expected = 0L
            while (currentCoroutineContext().isActive) {
                val length = input.readInt()
                check(length in 24..MAX_FRAME) { "Invalid frame size" }
                val sequence = input.readLong()
                check(sequence == expected && expected < Long.MAX_VALUE) { "Frame replay/order failure" }
                val encrypted = ByteArray(length - 8).also { input.readFully(it) }
                val envelope = crypt(Cipher.DECRYPT_MODE, receiveKey, sequence,
                    aad(sid, receiveRole, length, sequence), encrypted)
                expected++
                if (envelope.isEmpty()) continue // Encrypted transport heartbeat, not an event.
                try {
                    val peerId = p.credential!!.peerId
                    val accepted = withTimeout(POLICY_MS) {
                        // Defensive copies: a host validator cannot mutate the envelope delivered later.
                        security.validateEncryptedSignature(peerId, envelope.copyOf()) &&
                            security.authorizeReceive(peerId, envelope.copyOf())
                    }
                    currentCoroutineContext().ensureActive()
                    if (!accepted || !withContext(worker) { active(p) && gatesOpen() })
                        throw IllegalStateException("Unauthorized encrypted event")
                    withTimeout(POLICY_MS) { receiver.receiveEncryptedEvent(peerId, envelope.copyOf()) }
                } finally { envelope.fill(0) }
            }
        } finally { runCatching { p.socket?.close() }; writer.cancel() }
    }

    /**
     * Queue an opaque, already encrypted/signed host event for a live authenticated connection.
     * True means accepted into memory, NOT delivery/ACK. Host relay core owns durable outbox and dedup.
     * No plaintext/video or encryption bypass API is exposed. Queue bounded at 16 x 64 KiB per peer.
     */
    suspend fun sendEncrypted(peerId: String, encryptedEnvelope: ByteArray): Boolean = withContext(worker) {
        if (disposed || !gatesOpen() || encryptedEnvelope.size !in 1..MAX_EVENT) return@withContext false
        val p = peers.values.singleOrNull { it.credential?.peerId == peerId && it.phase == Phase.CONNECTED }
            ?: return@withContext false
        val copy = encryptedEnvelope.copyOf()
        val allowed = try { withTimeoutOrNull(POLICY_MS) { security.authorizeSend(peerId, copy.copyOf()) } == true }
        catch (e: CancellationException) { copy.fill(0); throw e }
        catch (_: Exception) { false }
        if (!allowed || !active(p) || !gatesOpen() || !p.outbound.trySend(copy).isSuccess) {
            copy.fill(0); false
        } else true
    }

    suspend fun stop() = update(Settings())

    /** Await full transport cleanup before closing this controller's worker; not reusable afterward. */
    suspend fun shutdown() {
        withContext(worker) {
            if (!disposed) {
                disposed = true
                settings = Settings()
                reset()
                unregisterAvailability()
                notify(State.STOPPED)
            }
        }
        incoming.close()
        scope.cancel()
        // Includes already-retired transfer jobs and the bounded discovery consumer, not just peers
        // still in the map. Call from the host lifecycle, not from inside a controller callback.
        withContext(kotlinx.coroutines.NonCancellable) { scope.coroutineContext[Job]!!.join() }
        worker.close()
    }

    private fun closePeer(p: Peer) {
        if (peers[p.handle] !== p) return
        peers.remove(p.handle)
        retired[id(p.sid)] = now() + REPLAY_TTL_MS
        p.lastTx = null
        p.outbound.close()
        while (true) { val bytes = p.outbound.tryReceive().getOrNull() ?: break; bytes.fill(0) }
        p.transfer?.cancel()
        runCatching { p.socket?.close() }
        runCatching { p.server?.close() }
        p.callback?.let { runCatching { connectivity?.unregisterNetworkCallback(it) } }
        p.callback = null; p.socket = null; p.server = null
        p.sessionKey?.fill(0); p.sessionKey = null
        p.pmk?.fill(0); p.pmk = null
        notify(State.PEER_CLOSED, p.credential?.peerId)
    }

    private fun reset() {
        generation++
        ticker?.cancel(); ticker = null
        for (p in peers.values.toList()) closePeer(p)
        runCatching { discovery?.close() }; discovery = null
        runCatching { aware?.close() }; aware = null
        attaching = false
        credentials.forEach { it.secret.fill(0) }; credentials = emptyList()
    }

    private fun registerAvailability() {
        if (registered) return
        val filter = IntentFilter(WifiAwareManager.ACTION_WIFI_AWARE_STATE_CHANGED)
        filter.addAction(LocationManager.MODE_CHANGED_ACTION)
        if (Build.VERSION.SDK_INT >= 33) app.registerReceiver(availabilityReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        else app.registerReceiver(availabilityReceiver, filter)
        registered = true
    }

    private fun unregisterAvailability() {
        if (registered) { runCatching { app.unregisterReceiver(availabilityReceiver) }; registered = false }
    }

    private fun gatesOpen() = !disposed && settings.optedIn && settings.discoveryAllowed && readiness().ready
    private fun active(p: Peer) = !disposed && p.generation == generation && peers[p.handle] === p
    private fun hasCapacity(): Boolean {
        pruneRetired()
        // Back-pressure instead of evicting unexpired tombstones under an unauthenticated flood.
        return peers.size < MAX_PEERS && retired.size + peers.size < MAX_RETIRED
    }
    private fun pruneRetired() { val time = now(); retired.entries.removeAll { it.value <= time } }
    private fun notify(state: State, peerId: String? = null) { runCatching { observer.onState(state, peerId) } }
    private fun transmit(p: Peer, packet: ByteArray) {
        if (!active(p) || discovery == null || !gatesOpen()) return
        require(packet.size <= MAX_DISCOVERY)
        p.lastTx = packet
        p.lastSent = now()
        if (messageId == Int.MAX_VALUE) messageId = 1
        try { discovery!!.sendMessage(p.handle, messageId++, packet) }
        catch (_: Exception) { closePeer(p) }
    }

    private fun transcript(p: Peer) = concat(utf8("FTW-RING-AWARE-v1|publisher-responder|subscriber-initiator|"),
        byteArrayOf(serviceName.length.toByte()), utf8(serviceName), p.sid, p.clientNonce, p.serverNonce!!)
    private fun proof(secret: ByteArray, p: Peer, label: String) = hmac(secret, concat(p.transcript!!, utf8("|$label")))
    private fun randomBytes(length: Int) = ByteArray(length).also { random.nextBytes(it) }
    private fun packet(type: Byte, sid: ByteArray, body: ByteArray) = concat(byteArrayOf(VERSION, type), sid, body)
    private fun aad(sid: ByteArray, role: Byte, length: Int, sequence: Long) = concat(
        utf8("FTW-RING-FRAME-v1"), sid, byteArrayOf(role), ByteBuffer.allocate(12).putInt(length).putLong(sequence).array())
    private fun crypt(mode: Int, key: ByteArray, sequence: Long, associated: ByteArray, bytes: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val nonce = ByteBuffer.allocate(12).putInt(0).putLong(sequence).array()
        cipher.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(associated)
        return cipher.doFinal(bytes)
    }

    companion object {
        const val MAX_EVENT = 64 * 1024
        private const val MAX_FRAME = MAX_EVENT + 24
        private const val MAX_DISCOVERY = 255
        private const val MAX_CREDENTIALS = 32
        private const val MAX_PEERS = 4
        private const val MAX_RETIRED = 1024
        private const val QUEUE_CAPACITY = 16
        private const val HANDSHAKE_MS = 20_000L
        private const val NETWORK_MS = 30_000L
        private const val RETRY_MS = 1_000L
        private const val POLICY_MS = 10_000L
        private const val HEARTBEAT_MS = 15_000L
        private const val SOCKET_SETUP_MS = 8_000
        private const val SOCKET_IDLE_MS = 45_000
        private const val REPLAY_TTL_MS = 5 * 60_000L
        private const val VERSION: Byte = 1
        private const val HELLO: Byte = 1
        private const val CHALLENGE: Byte = 2
        private const val PROOF: Byte = 3
        private const val ACCEPT: Byte = 4
        private const val CONFIRM: Byte = 5
        private const val READY: Byte = 6
        private fun now() = SystemClock.elapsedRealtime()
        private fun utf8(value: String) = value.toByteArray(Charsets.UTF_8)
        private fun equal(a: ByteArray, b: ByteArray) = MessageDigest.isEqual(a, b)
        private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        private fun concat(vararg arrays: ByteArray): ByteArray {
            val result = ByteArray(arrays.sumOf { it.size })
            var offset = 0
            for (array in arrays) { array.copyInto(result, offset); offset += array.size }
            return result
        }
        private fun hmac(key: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256")); doFinal(data)
        }
        /** RFC 5869 HKDF-SHA256, one 32-byte output block, domain-separated per use/direction. */
        private fun hkdf(ikm: ByteArray, salt: ByteArray, label: String): ByteArray {
            val prk = hmac(salt, ikm)
            return try { hmac(prk, concat(utf8(label), byteArrayOf(1))) } finally { prk.fill(0) }
        }
        private fun id(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it.toInt() and 255) }
    }
}
