package com.ftw.connectivity.android

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.*
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.SystemClock
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import com.ftw.connectivity.core.ConnectivitySnapshot
import java.util.concurrent.atomic.AtomicLong

fun interface EndpointProbe { fun reachable(network: Network): Boolean }
data class ConnectionStatus(val snapshot: ConnectivitySnapshot = ConnectivitySnapshot(), val ssid: String? = null, val rssiDbm: Int? = null, val message: String = "No default network")
data class AuthorizedPortal(val network: Network, val ssid: String)

/** Uses only the OS-selected default; never bindProcessToNetwork or request an internet route. */
class ConnectionMonitor(
    private val context: Context,
    private val authorization: NetworkAuthorizationStore,
    private val probe: EndpointProbe,
    /** Cancel uploads/WSS whenever the route or authorization changes. */
    private val onRouteInvalidated: () -> Unit = {}
) : AutoCloseable {
    private val cm = context.getSystemService(ConnectivityManager::class.java)
    private val wifi = context.getSystemService(WifiManager::class.java)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val state = MutableStateFlow(ConnectionStatus())
    val status: StateFlow<ConnectionStatus> = state
    private val portalState = MutableStateFlow<AuthorizedPortal?>(null)
    val authorizedPortal: StateFlow<AuthorizedPortal?> = portalState
    private val wifiCandidates = java.util.concurrent.ConcurrentHashMap<Network, NetworkCapabilities>()
    @Volatile private var network: Network? = null
    @Volatile private var capabilities: NetworkCapabilities? = null
    @Volatile private var blocked = false
    private val generation = AtomicLong()
    private var stableSince = 0L
    private var lastProbeAt = 0L
    private var probeJob: Job? = null
    private var pollingJob: Job? = null
    private var registered = false
    // Provider rechecks consent synchronously. Cancellation runs outside the authorization store lock.
    private val changes = authorization.onChange { scope.launch { invalidate(); portalState.value = null; refresh(); refreshPortals() } }
    private val dispatcher = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(n: Network) {
            synchronized(this@ConnectionMonitor) { invalidate(); network = n; capabilities = null; blocked = false; stableSince = SystemClock.elapsedRealtime(); state.value = ConnectionStatus(message = "Waiting for network capabilities") }
        }
        override fun onCapabilitiesChanged(n: Network, caps: NetworkCapabilities) { if (n == network) { capabilities = caps; refresh() } }
        override fun onLost(n: Network) { synchronized(this@ConnectionMonitor) { if (n == network) { invalidate(); network = null; capabilities = null; state.value = ConnectionStatus() } } }
        override fun onBlockedStatusChanged(n: Network, isBlocked: Boolean) { if (n == network) { blocked = isBlocked; if (blocked) invalidate(); refresh() } }
    }
    private val callback: ConnectivityManager.NetworkCallback = if (Build.VERSION.SDK_INT >= 31) object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
        override fun onAvailable(n: Network) = dispatcher.onAvailable(n)
        override fun onCapabilitiesChanged(n: Network, caps: NetworkCapabilities) = dispatcher.onCapabilitiesChanged(n, caps)
        override fun onLost(n: Network) = dispatcher.onLost(n)
        override fun onBlockedStatusChanged(n: Network, blocked: Boolean) = dispatcher.onBlockedStatusChanged(n, blocked)
    } else dispatcher
    private val portalDispatcher = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(n: Network, caps: NetworkCapabilities) { wifiCandidates[n] = caps; refreshPortals() }
        override fun onLost(n: Network) { wifiCandidates.remove(n); refreshPortals() }
    }
    private val portalCallback: ConnectivityManager.NetworkCallback = if (Build.VERSION.SDK_INT >= 31) object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
        override fun onCapabilitiesChanged(n: Network, caps: NetworkCapabilities) = portalDispatcher.onCapabilitiesChanged(n, caps)
        override fun onLost(n: Network) = portalDispatcher.onLost(n)
    } else portalDispatcher
    @Synchronized fun start() {
        if (registered) return
        cm.registerDefaultNetworkCallback(callback)
        cm.registerNetworkCallback(NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(), portalCallback)
        registered = true
        pollingJob = scope.launch { while (isActive) { delay(5_000); refresh(); refreshPortals() } }
    }
    @Synchronized private fun invalidate() { generation.incrementAndGet(); lastProbeAt = 0; probeJob?.cancel(); state.value = state.value.copy(snapshot = state.value.snapshot.copy(endpointReachable = false)); onRouteInvalidated() }
    private data class Identity(val ssid: String?, val bssid: String?, val security: Set<WifiSecurity>, val rssi: Int?)
    @Suppress("DEPRECATION") private fun identify(n: Network, caps: NetworkCapabilities): Identity {
        if (context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED || !WifiPermissions.locationEnabled(context)) return Identity(null, null, emptySet(), null)
        val info = if (Build.VERSION.SDK_INT >= 31) caps.transportInfo as? WifiInfo else if (cm.activeNetwork == n) wifi.connectionInfo else null
        val ssid = info?.ssid?.removeSurrounding("\"")?.takeUnless { it == WifiManager.UNKNOWN_SSID || it.isBlank() }
        val bssid = info?.bssid?.takeUnless { it == "02:00:00:00:00:00" }
        val security = if (Build.VERSION.SDK_INT >= 31 && info != null) setOf(when (info.currentSecurityType) {
            WifiInfo.SECURITY_TYPE_OPEN -> WifiSecurity.OPEN
            WifiInfo.SECURITY_TYPE_OWE -> WifiSecurity.OWE
            WifiInfo.SECURITY_TYPE_PSK -> WifiSecurity.WPA2
            WifiInfo.SECURITY_TYPE_SAE -> WifiSecurity.WPA3
            WifiInfo.SECURITY_TYPE_EAP, WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE, WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT -> WifiSecurity.ENTERPRISE
            else -> WifiSecurity.UNKNOWN
        }) else {
            // On API 29/30 require a fresh matching scan, not an SSID-only guess.
            try { wifi.scanResults.firstOrNull { it.BSSID == bssid && it.SSID == ssid && SystemClock.elapsedRealtime() - it.timestamp / 1000 in 0..120_000 }?.let { WifiPermissions.security(it.capabilities) } ?: emptySet() }
            catch (_: SecurityException) { emptySet() }
        }
        return Identity(ssid, bssid, security, info?.rssi?.takeIf { it in -126..-1 })
    }
    @Synchronized private fun refresh() {
        val n = network ?: return; val caps = capabilities ?: return
        if (cm.activeNetwork != n) return
        val id = identify(n, caps)
        val allowed = !blocked && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && authorization.isAuthorized(id.ssid, id.bssid, id.security)
        val portal = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        val now = SystemClock.elapsedRealtime()
        val was = state.value.snapshot
        val reachable = was.endpointReachable && lastProbeAt > 0 && now - lastProbeAt < 30_000 && allowed && validated && !portal
        val reliable = id.rssi != null && id.rssi >= -70 && now - stableSince >= 30_000 && caps.linkUpstreamBandwidthKbps >= 1_000 && reachable
        val snapshot = ConnectivitySnapshot(allowed, validated, reachable, portal, !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED), reliable, n.toString())
        if (was.authorized && !allowed || was.internetValidated && !validated || portal && !was.captivePortal) invalidate()
        state.value = ConnectionStatus(snapshot, id.ssid, id.rssi, when { !allowed -> "Unknown or unidentified network: events queued"; portal -> "Captive portal: owner sign-in required"; !validated -> "Connected without validated internet"; reachable -> "Authorized FTW endpoint reachable"; else -> "Verifying FTW endpoint over TLS" })
        if (allowed && validated && !portal && (lastProbeAt == 0L || now - lastProbeAt >= 25_000) && probeJob?.isActive != true) {
            val token = generation.get()
            probeJob = scope.launch {
                val result = try { probe.reachable(n) } catch (_: Exception) { false }
                synchronized(this@ConnectionMonitor) {
                    if (token != generation.get() || n != network || approvedNetwork() != n) return@synchronized
                    lastProbeAt = SystemClock.elapsedRealtime()
                    state.value = state.value.copy(snapshot = state.value.snapshot.copy(endpointReachable = result), message = if (result) "Authorized FTW endpoint reachable" else "FTW endpoint unreachable; retrying")
                }
            }
        }
    }
    /** Rechecks consent and the active route on each connection, including after revocation. */
    fun approvedNetwork(): Network? {
        val n = network ?: return null; val caps = capabilities ?: return null
        if (blocked || cm.activeNetwork != n || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return null
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) || caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)) return null
        val id = identify(n, caps)
        return n.takeIf { authorization.isAuthorized(id.ssid, id.bssid, id.security) }
    }
    fun deliveryNetwork(): Network? = approvedNetwork()?.takeIf { state.value.snapshot.endpointReachable && SystemClock.elapsedRealtime() - lastProbeAt < 30_000 }
    private fun refreshPortals() {
        portalState.value = wifiCandidates.entries.firstNotNullOfOrNull { (n, caps) ->
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)) null else {
                val id = identify(n, caps)
                if (authorization.isAuthorized(id.ssid, id.bssid, id.security)) AuthorizedPortal(n, requireNotNull(id.ssid)) else null
            }
        }
    }
    /** No hidden APIs or fabricated portal tokens. Owner uses Android's sign-in notification. */
    fun openCaptivePortal() {
        refreshPortals(); if (portalState.value == null) return
        context.startActivity(android.content.Intent(android.provider.Settings.ACTION_WIFI_SETTINGS).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
        android.widget.Toast.makeText(context, "Select the authorized Wi-Fi and use Android's Sign in notification", android.widget.Toast.LENGTH_LONG).show()
    }
    override fun close() {
        changes.close(); synchronized(this) { if (registered) { cm.unregisterNetworkCallback(callback); cm.unregisterNetworkCallback(portalCallback) }; registered = false; invalidate(); network = null; capabilities = null; wifiCandidates.clear(); portalState.value = null; state.value = ConnectionStatus() }; scope.cancel()
    }
}
