package com.ftw.connectivity.android

import android.net.Network
import android.os.Looper
import android.util.JsonReader
import android.util.JsonToken
import com.ftw.connectivity.core.MillisClock
import com.ftw.connectivity.core.PacketTransport
import com.ftw.connectivity.core.QueuedPacket
import com.ftw.connectivity.core.SendResult
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import okhttp3.Authenticator
import okhttp3.CacheControl
import okhttp3.CertificatePinner
import okhttp3.ConnectionSpec
import okhttp3.CookieJar
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.TlsVersion
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.io.Closeable
import java.io.IOException
import java.io.StringReader
import java.net.InetAddress
import java.net.Proxy
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.util.ArrayDeque
import java.util.Collections
import java.util.WeakHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.SocketFactory
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLProtocolException

/** Must return ONLY the currently approved default network, or null. Must be fast/thread-safe. */
fun interface NetworkProvider {
    fun currentAuthorizedNetwork(): Network?
}

enum class TransportTokenPurpose { UPLOAD, EVENTS }

/** Obtain a new, audience-scoped token on each call; any provisioning I/O must also use [network]. */
fun interface TransportTokenProvider {
    fun freshToken(
        network: Network,
        audience: HttpUrl,
        purpose: TransportTokenPurpose
    ): ShortLivedAccessToken?
}

/** Claims are checked locally for sanity; the backend must verify the signed token independently. */
class ShortLivedAccessToken(
    val value: String,
    val issuedAtMillis: Long,
    val expiresAtMillis: Long
) {
    override fun toString(): String = "ShortLivedAccessToken(redacted)"
}

/** Exact endpoints, not caller-controlled URL prefixes. WebSocket URL uses https for the TLS upgrade. */
class SecureTransportEndpoints(
    uploadByDestination: Map<String, HttpUrl>,
    val events: HttpUrl,
    val reachability: HttpUrl
) {
    val uploadByDestination: Map<String, HttpUrl> = Collections.unmodifiableMap(uploadByDestination.toMap())

    init {
        require(this.uploadByDestination.isNotEmpty()) { "At least one upload destination is required" }
        require(this.uploadByDestination.keys.all { it.isNotBlank() && it.length <= 256 })
        (this.uploadByDestination.values + listOf(events, reachability)).forEach { url ->
            require(url.isHttps && url.username.isEmpty() && url.password.isEmpty() &&
                url.fragment == null && url.query == null) { "Endpoints require HTTPS without userinfo, query or fragment" }
        }
    }
}

enum class ReachabilityMethod { HEAD, GET }

interface EncryptedEventsListener {
    /** The server completed the authenticated TLS WebSocket upgrade (HTTP 101). */
    fun onOpen() {}
    /** Binary recipient-encrypted/authenticated application envelope; decrypt outside the transport. */
    fun onCiphertext(ciphertext: ByteArray) {}
    fun onClosed() {}
    /** Sanitized category only: no URLs, tokens, server reasons or exception text. */
    fun onFailure(category: String) {}
}

/**
 * No globals and no injected mutable HTTP client. Uses platform TLS trust/hostname checks.
 * send, probeEndpoint and openEvents MUST run off the main thread (normally Dispatchers.IO).
 * Ciphertext authenticity/encryption is the caller's responsibility; this class never decrypts.
 */
class SecureTransport(
    private val endpoints: SecureTransportEndpoints,
    private val networkProvider: NetworkProvider,
    private val tokenProvider: TransportTokenProvider,
    private val probeNetworkProvider: NetworkProvider = networkProvider,
    private val clock: MillisClock = MillisClock { System.currentTimeMillis() },
    private val certificatePinner: CertificatePinner? = null,
    private val reachabilityMethod: ReachabilityMethod = ReachabilityMethod.HEAD,
    private val uploadTimeoutMillis: Long = 30_000,
    private val probeTimeoutMillis: Long = 5_000,
    private val maxEventBytes: Int = MAX_CHUNK_BYTES,
    private val maxEventBacklogBytes: Long = 256L * 1024,
    private val maxConnectingEvents: Int = 32,
    private val maxEventConnections: Int = 1
) : PacketTransport, Closeable {
    private val lifecycleLock = Any()
    private var binding: Binding? = null
    private var probeBinding: Binding? = null
    private var closed = false
    private val expirationScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    init {
        require(uploadTimeoutMillis in 1..120_000)
        require(probeTimeoutMillis in 1..30_000)
        require(maxEventBytes in 1..MAX_CHUNK_BYTES)
        require(maxEventBacklogBytes in maxEventBytes.toLong()..(1024L * 1024))
        require(maxConnectingEvents in 1..256)
        require(maxEventConnections in 1..8)
    }

    override fun send(packet: QueuedPacket, maxChunkBytes: Int): SendResult {
        requireIoThread()
        val endpoint = endpoints.uploadByDestination[packet.destination]
            ?: return SendResult.Rejected("unknown_destination")
        if (maxChunkBytes <= 0 || !validId(packet.id) || !validId(packet.eventId)) {
            return SendResult.Rejected("invalid_packet_metadata")
        }
        val total = packet.encryptedPayload.size.toLong()
        if (total == 0L || packet.offset !in 0..total || packet.expiresAtMillis <= clock.now()) {
            return SendResult.Rejected("invalid_or_expired_packet")
        }
        val count = minOf(maxChunkBytes, MAX_CHUNK_BYTES, (total - packet.offset).toInt())
        val end = packet.offset + count
        // Snapshot only this ciphertext chunk; the host must not mutate queued payloads concurrently.
        val bytes = packet.encryptedPayload.copyOfRange(packet.offset.toInt(), end.toInt())
        val lease = acquireBinding() ?: return SendResult.Retry()
        val token = obtainToken(lease, endpoint, TransportTokenPurpose.UPLOAD)
        if (token is TokenOutcome.Invalid) return SendResult.Rejected("invalid_access_token")
        if (token !is TokenOutcome.Ready) return SendResult.Retry()
        val request = Request.Builder().url(endpoint)
            .cacheControl(NO_CACHE)
            .header("Authorization", "Bearer ${token.token.value}")
            .header("Idempotency-Key", packet.id)
            .header("X-FTW-Packet-Id", packet.id)
            .header("X-FTW-Event-Id", packet.eventId)
            .header("X-FTW-Packet-Kind", packet.kind.name)
            .header("X-FTW-Ciphertext-Offset", packet.offset.toString())
            .header("X-FTW-Ciphertext-Length", total.toString())
            .header("Accept", "application/json")
            .header("Pragma", "no-cache")
            .put(bytes.toRequestBody(OCTET_STREAM))
            .build()
        return try {
            requireAuthorized(lease)
            lease.client.newCall(request).execute().use { response ->
                requireAuthorized(lease)
                when (response.code) {
                    200, 201 -> {
                        val ack = readAck(response) ?: return@use SendResult.Rejected("invalid_durable_ack")
                        if (!validAck(ack, packet.id, total) || ack.offset != end) {
                            SendResult.Rejected("invalid_durable_ack")
                        } else SendResult.Accepted(ack.offset, ack.complete)
                    }
                    409 -> {
                        val ack = readAck(response) ?: return@use SendResult.Rejected("invalid_conflict_ack")
                        // Never accept an offset beyond bytes this send could have submitted.
                        if (!validAck(ack, packet.id, total) || ack.offset > end) {
                            SendResult.Rejected("invalid_conflict_ack")
                        } else if (ack.offset == packet.offset && !ack.complete) {
                            SendResult.Retry()
                        } else SendResult.Accepted(ack.offset, ack.complete)
                    }
                    408, 425, 429, 500, 502, 503, 504 -> SendResult.Retry(retryAfter(response))
                    in 500..599 -> if (response.code == 501 || response.code == 505) {
                        SendResult.Rejected("unsupported_server_protocol")
                    } else SendResult.Retry(retryAfter(response))
                    401 -> SendResult.Retry(retryAfter(response))
                    403 -> SendResult.Rejected("authorization_denied")
                    in 300..399 -> SendResult.Rejected("redirect_forbidden")
                    else -> SendResult.Rejected("http_${response.code}")
                }
            }
        } catch (_: SSLPeerUnverifiedException) {
            SendResult.Retry()
        } catch (_: SSLHandshakeException) {
            SendResult.Retry()
        } catch (_: SSLProtocolException) {
            SendResult.Retry()
        } catch (_: IOException) {
            SendResult.Retry()
        }
    }

    /** App-owned endpoint only. No credentials, redirects, cache, portal URL or public probe service. */
    fun probeEndpoint(network: Network): Boolean {
        requireIoThread()
        val lease = acquireBinding(forProbe = true, expectedNetwork = network) ?: return false
        val request = Request.Builder().url(endpoints.reachability)
            .cacheControl(NO_CACHE).header("Pragma", "no-cache")
            .method(reachabilityMethod.name, null).build()
        return try {
            requireAuthorized(lease)
            lease.probeClient.newCall(request).execute().use { response ->
                requireAuthorized(lease)
                response.code == 204
            }
        } catch (_: IOException) {
            false
        }
    }

    /** Gets a fresh token before handshake. Never reconnects internally; host owns retry/backoff. */
    fun openEvents(listener: EncryptedEventsListener = object : EncryptedEventsListener {}): EventConnection? {
        requireIoThread()
        val lease = acquireBinding() ?: return null
        val token = obtainToken(lease, endpoints.events, TransportTokenPurpose.EVENTS)
        if (token !is TokenOutcome.Ready) return null
        val connection = EventConnection(lease, listener, token.token.expiresAtMillis)
        if (!lease.addEvent(connection)) return null
        connection.scheduleExpiration()
        try {
            requireAuthorized(lease)
            val request = Request.Builder().url(endpoints.events)
                .cacheControl(NO_CACHE)
                .header("Authorization", "Bearer ${token.token.value}")
                .header("Pragma", "no-cache").build()
            connection.attach(lease.client.newWebSocket(request, connection.callback))
        } catch (_: IOException) {
            connection.abort("network_unavailable")
            return null
        } catch (_: RuntimeException) {
            connection.abort("connection_failed")
            return null
        }
        return connection
    }

    /**
     * Call immediately when default identity OR ANY authorization/validation gate changes.
     * Invalidates even a same-Network lease and forcibly closes sockets, HTTP calls and WebSockets.
     * The next operation acquires the provider's then-current approved default network.
     */
    fun onNetworkChanged() {
        val previous = synchronized(lifecycleLock) {
            listOfNotNull(binding, probeBinding).also {
                binding = null; probeBinding = null; it.forEach { lease -> lease.retired.set(true) }
            }
        }
        previous.forEach { it.shutdown("network_changed") }
    }

    /** Permanently closes this transport. Does not own/close tokenProvider or networkProvider. */
    override fun close() {
        val previous = synchronized(lifecycleLock) {
            closed = true
            listOfNotNull(binding, probeBinding).also {
                binding = null; probeBinding = null; it.forEach { lease -> lease.retired.set(true) }
            }
        }
        previous.forEach { it.shutdown("transport_closed") }
        expirationScope.cancel()
    }

    private fun approvedNetwork(forProbe: Boolean): Network? = try {
        (if (forProbe) probeNetworkProvider else networkProvider).currentAuthorizedNetwork()
    } catch (_: RuntimeException) {
        null
    }

    private fun acquireBinding(forProbe: Boolean = false, expectedNetwork: Network? = null): Binding? {
        var previous: Binding? = null
        val current = synchronized(lifecycleLock) {
            if (closed) return@synchronized null
            val approved = approvedNetwork(forProbe)
            val network = approved?.takeIf { expectedNetwork == null || expectedNetwork == it }
            val old = if (forProbe) probeBinding else binding
            if (network != null && old != null && !old.retired.get() && old.network == network) {
                old
            } else {
                previous = old
                old?.retired?.set(true)
                val replacement = network?.let { Binding(it, forProbe) }
                if (forProbe) probeBinding = replacement else binding = replacement
                replacement
            }
        }
        previous?.shutdown("network_changed")
        return current
    }

    private fun isAuthorized(lease: Binding): Boolean = synchronized(lifecycleLock) {
        val current = if (lease.forProbe) probeBinding else binding
        !closed && !lease.retired.get() && current === lease && approvedNetwork(lease.forProbe) == lease.network
    }

    private fun requireAuthorized(lease: Binding) {
        if (!isAuthorized(lease)) throw IOException("authorized_network_unavailable")
    }

    private sealed class TokenOutcome {
        class Ready(val token: ShortLivedAccessToken) : TokenOutcome()
        data object Missing : TokenOutcome()
        data object Invalid : TokenOutcome()
    }

    private fun obtainToken(lease: Binding, audience: HttpUrl, purpose: TransportTokenPurpose): TokenOutcome {
        if (!isAuthorized(lease)) return TokenOutcome.Missing
        val token = try {
            tokenProvider.freshToken(lease.network, audience, purpose)
        } catch (_: Exception) {
            return TokenOutcome.Missing
        } ?: return TokenOutcome.Missing
        if (!isAuthorized(lease)) return TokenOutcome.Missing
        val now = clock.now()
        // Bound issued-at as well as expiry; no stale or long-lived WebSocket credential accepted.
        if (token.value.length !in 1..4096 || !TOKEN.matches(token.value) ||
            token.issuedAtMillis < 0 || token.expiresAtMillis <= token.issuedAtMillis ||
            token.issuedAtMillis > now || now - token.issuedAtMillis > MAX_TOKEN_AGE_MILLIS ||
            token.expiresAtMillis - token.issuedAtMillis > MAX_TOKEN_LIFETIME_MILLIS ||
            token.expiresAtMillis - now < MIN_TOKEN_REMAINING_MILLIS) {
            return TokenOutcome.Invalid
        }
        return TokenOutcome.Ready(token)
    }

    internal inner class Binding(val network: Network, val forProbe: Boolean) {
        val retired = AtomicBoolean(false)
        private val sockets = Collections.newSetFromMap(WeakHashMap<Socket, Boolean>())
        private val events = mutableSetOf<EventConnection>()
        private val resourceLock = Any()
        private val boundSockets = object : SocketFactory() {
            private fun tracked(create: () -> Socket): Socket {
                requireAuthorized(this@Binding)
                val socket = create()
                synchronized(resourceLock) {
                    if (retired.get()) {
                        try { socket.close() } catch (_: IOException) { }
                        throw IOException("authorized_network_unavailable")
                    }
                    sockets.add(socket)
                }
                try {
                    requireAuthorized(this@Binding)
                } catch (error: IOException) {
                    try { socket.close() } catch (_: IOException) { }
                    throw error
                }
                return socket
            }
            override fun createSocket(): Socket = tracked { network.socketFactory.createSocket() }
            override fun createSocket(host: String, port: Int): Socket =
                createSocket(boundAddress(host), port)
            override fun createSocket(host: String, port: Int, local: InetAddress, localPort: Int): Socket =
                createSocket(boundAddress(host), port, local, localPort)
            override fun createSocket(host: InetAddress, port: Int): Socket =
                tracked { network.socketFactory.createSocket(host, port) }
            override fun createSocket(host: InetAddress, port: Int, local: InetAddress, localPort: Int): Socket =
                tracked { network.socketFactory.createSocket(host, port, local, localPort) }
            private fun boundAddress(host: String): InetAddress {
                requireAuthorized(this@Binding)
                val address = network.getAllByName(host).firstOrNull() ?: throw IOException("dns_failed")
                requireAuthorized(this@Binding)
                return address
            }
        }
        val client: OkHttpClient = OkHttpClient.Builder()
            .socketFactory(boundSockets)
            .dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> {
                    requireAuthorized(this@Binding)
                    val addresses = network.getAllByName(hostname).toList()
                    requireAuthorized(this@Binding)
                    return addresses
                }
            })
            .proxy(Proxy.NO_PROXY)
            .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
            .authenticator(Authenticator.NONE).proxyAuthenticator(Authenticator.NONE)
            .cookieJar(CookieJar.NO_COOKIES).cache(null)
            .connectionSpecs(listOf(ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
                .tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2).build()))
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(uploadTimeoutMillis, TimeUnit.MILLISECONDS)
            .writeTimeout(uploadTimeoutMillis, TimeUnit.MILLISECONDS)
            .callTimeout(uploadTimeoutMillis, TimeUnit.MILLISECONDS)
            .pingInterval(20, TimeUnit.SECONDS)
            .addInterceptor { chain -> requireAuthorized(this); chain.proceed(chain.request()) }
            .addNetworkInterceptor { chain -> requireAuthorized(this); chain.proceed(chain.request()) }
            .apply { this@SecureTransport.certificatePinner?.let { certificatePinner(it) } }
            .build()
        val probeClient: OkHttpClient = client.newBuilder()
            .connectTimeout(probeTimeoutMillis, TimeUnit.MILLISECONDS)
            .readTimeout(probeTimeoutMillis, TimeUnit.MILLISECONDS)
            .writeTimeout(probeTimeoutMillis, TimeUnit.MILLISECONDS)
            .callTimeout(probeTimeoutMillis, TimeUnit.MILLISECONDS).build()

        fun addEvent(connection: EventConnection): Boolean = synchronized(resourceLock) {
            if (retired.get() || events.size >= maxEventConnections) false
            else { events.add(connection); true }
        }
        fun removeEvent(connection: EventConnection) {
            synchronized(resourceLock) { events.remove(connection) }
        }
        fun shutdown(category: String) {
            retired.set(true)
            client.dispatcher.cancelAll()
            client.connectionPool.evictAll()
            val resources = synchronized(resourceLock) {
                val snapshot = sockets.toList() to events.toList()
                sockets.clear()
                events.clear()
                snapshot
            }
            resources.first.forEach { try { it.close() } catch (_: IOException) { } }
            resources.second.forEach { it.abort(category) }
        }
    }

    /** Thread-safe. Backpressure returns false: caller keeps encrypted data in its durable queue. */
    inner class EventConnection internal constructor(
        private val lease: Binding,
        private val listener: EncryptedEventsListener,
        private val expiresAtMillis: Long
    ) : Closeable {
        private val lock = Any()
        private var socket: WebSocket? = null
        private var opened = false
        private var finished = false
        private var pendingBytes = 0L
        private val pending = ArrayDeque<ByteString>()
        private var expirationJob: Job? = null

        internal fun scheduleExpiration() {
            // A finite monotonic delay also prevents a backwards wall-clock jump extending a session forever.
            val remaining = (expiresAtMillis - clock.now()).coerceIn(0L, MAX_TOKEN_LIFETIME_MILLIS)
            val job = expirationScope.launch { delay(remaining); abort("credential_expired") }
            synchronized(lock) {
                if (finished) job.cancel() else expirationJob = job
            }
        }

        private fun credentialCurrent(): Boolean {
            if (clock.now() >= expiresAtMillis) { abort("credential_expired"); return false }
            return true
        }

        internal fun attach(webSocket: WebSocket) {
            synchronized(lock) {
                if (finished) webSocket.cancel() else socket = webSocket
            }
        }

        /** Accepts ciphertext only; true means queued, NOT delivered or durably acknowledged. */
        fun sendCiphertext(ciphertext: ByteArray): Boolean {
            if (ciphertext.isEmpty() || ciphertext.size > maxEventBytes) return false
            if (!credentialCurrent()) return false
            if (!isAuthorized(lease)) { abort("network_unavailable"); return false }
            val bytes = ciphertext.toByteString()
            return synchronized(lock) {
                if (finished || clock.now() >= expiresAtMillis || !isAuthorized(lease)) return@synchronized false
                val ws = socket
                if (!opened || ws == null) {
                    if (pending.size >= maxConnectingEvents || pendingBytes + bytes.size > maxEventBacklogBytes) {
                        false
                    } else { pending.addLast(bytes); pendingBytes += bytes.size; true }
                } else if (ws.queueSize() + bytes.size > maxEventBacklogBytes) {
                    false
                } else ws.send(bytes)
            }
        }

        private fun notifyHost(block: () -> Unit) { try { block() } catch (_: RuntimeException) { } }

        internal val callback = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                if (!credentialCurrent()) { webSocket.cancel(); return }
                if (response.code != 101 || !isAuthorized(lease)) {
                    abort("unauthenticated_connection"); return
                }
                var flushFailed = false
                synchronized(lock) {
                    if (finished) { webSocket.cancel(); return }
                    socket = webSocket
                    opened = true
                    while (pending.isNotEmpty()) {
                        val bytes = pending.removeFirst()
                        pendingBytes -= bytes.size
                        if (clock.now() >= expiresAtMillis || !isAuthorized(lease) ||
                            webSocket.queueSize() + bytes.size > maxEventBacklogBytes ||
                            !webSocket.send(bytes)) { flushFailed = true; break }
                    }
                }
                if (flushFailed) abort("connection_failed") else notifyHost { listener.onOpen() }
            }
            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                if (!credentialCurrent()) return
                if (!isAuthorized(lease)) { abort("network_unavailable"); return }
                if (bytes.size == 0 || bytes.size > maxEventBytes) { abort("invalid_event_frame"); return }
                val deliver = synchronized(lock) { opened && !finished }
                if (deliver) notifyHost { listener.onCiphertext(bytes.toByteArray()) }
            }
            override fun onMessage(webSocket: WebSocket, text: String) {
                // Never forward or log server text. This channel's application protocol is binary-only.
                abort("plaintext_event_forbidden")
            }
            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                // Clear backlog on any loss. Do not echo or expose the server's free-text reason.
                finish(null)
                webSocket.cancel()
            }
            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) { finish(null) }
            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                finish(if (t is SSLPeerUnverifiedException || t is SSLHandshakeException || t is SSLProtocolException) {
                    "tls_failed"
                } else "connection_failed")
            }
        }

        private fun finish(category: String?) {
            val changed = synchronized(lock) {
                if (finished) false else {
                    finished = true; opened = false; pending.clear(); pendingBytes = 0; socket = null
                    expirationJob?.cancel(); expirationJob = null
                    true
                }
            }
            if (changed) {
                lease.removeEvent(this)
                if (category == null) notifyHost { listener.onClosed() }
                else notifyHost { listener.onFailure(category) }
            }
        }

        internal fun abort(category: String) {
            val ws = synchronized(lock) { socket }
            finish(category)
            ws?.cancel()
        }

        override fun close() {
            val ws = synchronized(lock) { socket }
            finish(null)
            // Abort rather than drain queued messages after the host has stopped the channel.
            ws?.cancel()
        }
    }

    internal data class Ack(val id: String, val offset: Long, val complete: Boolean, val durable: Boolean)

    internal fun validAck(ack: Ack, id: String, total: Long): Boolean =
        ack.id == id && ack.durable && ack.offset in 0..total && ack.complete == (ack.offset == total)

    /** Strict UTF-8, bounded body, exact field types, no duplicates/extra fields/trailing JSON. */
    internal fun readAck(response: Response): Ack? {
        val body = response.body ?: return null
        val media = body.contentType() ?: return null
        if (media.type != "application" || media.subtype != "json") return null
        val declaredCharset = media.parameter("charset")
        if (declaredCharset != null && !declaredCharset.equals("utf-8", ignoreCase = true)) return null
        if (body.contentLength() > MAX_ACK_BYTES) return null
        val input = body.byteStream()
        val output = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(1024)
        while (output.size() <= MAX_ACK_BYTES) {
            val remaining = MAX_ACK_BYTES + 1 - output.size()
            val count = input.read(buffer, 0, minOf(buffer.size, remaining))
            if (count == -1) break
            output.write(buffer, 0, count)
        }
        if (output.size() > MAX_ACK_BYTES) return null
        return try {
            val decoder = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            val text = decoder.decode(ByteBuffer.wrap(output.toByteArray())).toString()
            JsonReader(StringReader(text)).use { json ->
                json.isLenient = false
                if (json.peek() != JsonToken.BEGIN_OBJECT) return null
                json.beginObject()
                val seen = mutableSetOf<String>()
                var id: String? = null
                var offset: Long? = null
                var complete: Boolean? = null
                var durable: Boolean? = null
                while (json.hasNext()) {
                    val name = json.nextName()
                    if (!seen.add(name)) return null
                    when (name) {
                        "id" -> {
                            if (json.peek() != JsonToken.STRING) return null
                            id = json.nextString()
                        }
                        "offset" -> {
                            if (json.peek() != JsonToken.NUMBER) return null
                            val raw = json.nextString()
                            if (!OFFSET.matches(raw)) return null
                            offset = raw.toLongOrNull() ?: return null
                        }
                        "complete" -> {
                            if (json.peek() != JsonToken.BOOLEAN) return null
                            complete = json.nextBoolean()
                        }
                        "durable" -> {
                            if (json.peek() != JsonToken.BOOLEAN) return null
                            durable = json.nextBoolean()
                        }
                        else -> return null
                    }
                }
                json.endObject()
                if (json.peek() != JsonToken.END_DOCUMENT || seen.size != 4) return null
                Ack(id ?: return null, offset ?: return null, complete ?: return null, durable ?: return null)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun retryAfter(response: Response): Long? {
        val value = response.header("Retry-After")?.trim() ?: return null
        if (value.matches(Regex("[0-9]+"))) {
            val seconds = value.toLongOrNull() ?: return MAX_RETRY_AFTER_MILLIS
            return seconds.coerceAtMost(MAX_RETRY_AFTER_MILLIS / 1000) * 1000
        }
        return try {
            val date = ZonedDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli()
            if (date <= clock.now()) 0L else (date - clock.now()).coerceAtMost(MAX_RETRY_AFTER_MILLIS)
        } catch (_: Exception) {
            null
        }
    }

    private fun validId(id: String): Boolean = id.length in 1..128 && ID.matches(id)

    private fun requireIoThread() {
        check(Looper.myLooper() != Looper.getMainLooper()) { "SecureTransport requires an IO worker thread" }
    }

    companion object {
        const val MAX_CHUNK_BYTES = 64 * 1024
        private const val MAX_ACK_BYTES = 4096
        private const val MIN_TOKEN_REMAINING_MILLIS = 5_000L
        private const val MAX_TOKEN_AGE_MILLIS = 30_000L
        private const val MAX_TOKEN_LIFETIME_MILLIS = 300_000L
        private const val MAX_RETRY_AFTER_MILLIS = 86_400_000L
        private val ID = Regex("[A-Za-z0-9._:-]+")
        private val OFFSET = Regex("0|[1-9][0-9]*")
        private val TOKEN = Regex("[A-Za-z0-9._~+/=-]+")
        private val OCTET_STREAM = "application/octet-stream".toMediaType()
        private val NO_CACHE = CacheControl.Builder().noCache().noStore().build()
    }
}
