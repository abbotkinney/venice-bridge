package com.ftw.connectivity.android

import android.Manifest
import android.content.*
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.wifi.*
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.util.concurrent.CopyOnWriteArrayList
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

enum class WifiSecurity { OPEN, OWE, WPA2, WPA3, ENTERPRISE, UNKNOWN }
data class VisibleWifi(val ssid: String, val bssid: String?, val security: Set<WifiSecurity>, val rssiDbm: Int?, val authorized: Boolean, val observedAtElapsedMillis: Long)
data class ScanState(val networks: List<VisibleWifi> = emptyList(), val fresh: Boolean = false, val message: String = "Discovery disabled")

/** Credentials must come from the owner; NEVER infer approval from a scan or saved OS network. */
data class AuthorizedWifi(val ssid: String, val security: WifiSecurity, val bssid: String? = null, internal val passphrase: String? = null, val internetCapable: Boolean = true, val metered: Boolean = true) {
    override fun toString(): String = "AuthorizedWifi(ssid=<private>, security=$security, credentials=<redacted>)"
    init {
        require(ssid.toByteArray(Charsets.UTF_8).size in 1..32 && !ssid.contains('\u0000'))
        require(security != WifiSecurity.UNKNOWN)
        require(bssid == null || Regex("(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}").matches(bssid))
        when (security) {
            WifiSecurity.WPA2 -> require(passphrase != null && passphrase.length in 8..63 && passphrase.all { it.code in 32..126 })
            WifiSecurity.WPA3 -> require(passphrase != null && passphrase.toByteArray().size in 8..63)
            else -> require(passphrase == null)
        }
    }
}

class NetworkAuthorizationStore(context: Context, internalTestKey: SecretKey? = null) {
    private val file = AtomicFile(File(context.noBackupFilesDir, "ftw-authorized-wifi.v1"))
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    private val key: SecretKey = internalTestKey ?: run {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey("ftw-network-config-v1", null) as? SecretKey) ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder("ftw-network-config-v1", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build())
        }.generateKey()
    }
    private var profiles = mutableListOf<AuthorizedWifi>()
    @Volatile var discoveryEnabled: Boolean = false; private set
    init { load() }
    @Synchronized fun all(): List<AuthorizedWifi> = profiles.toList()
    @Synchronized fun isAuthorized(ssid: String?, bssid: String?, security: Set<WifiSecurity>): Boolean = ssid != null && profiles.any {
        it.internetCapable && it.ssid == ssid && it.security in security && (it.bssid == null || it.bssid.equals(bssid, true))
    }
    /** Invoke only from an explicit owner action. Enterprise credentials are provisioned in OS Settings. */
    @Synchronized fun authorize(profile: AuthorizedWifi) {
        val next = profiles.filterNot { it.ssid == profile.ssid && it.security == profile.security && it.bssid == profile.bssid }.toMutableList().apply { add(profile) }
        require(next.size <= 64) { "Authorized network limit reached" }
        save(next, discoveryEnabled); profiles = next; listeners.forEach { it() }
    }
    @Synchronized fun revoke(profile: AuthorizedWifi) {
        val next = profiles.filterNot { it.ssid == profile.ssid && it.security == profile.security && it.bssid == profile.bssid }.toMutableList()
        save(next, discoveryEnabled); profiles = next; listeners.forEach { it() }
    }
    @Synchronized fun setDiscovery(enabled: Boolean) {
        save(profiles, enabled); discoveryEnabled = enabled; listeners.forEach { it() }
    }
    fun onChange(listener: () -> Unit): AutoCloseable { listeners.add(listener); return AutoCloseable { listeners.remove(listener) } }
    private fun load() {
        if (!file.baseFile.exists() && !File(file.baseFile.path + ".bak").exists()) return
        // Corrupt/unavailable keystore data fails initialization rather than silently granting access.
        require(file.baseFile.length() <= 128 * 1024)
        require(File(file.baseFile.path + ".bak").length() <= 128 * 1024)
        val encoded = file.readFully(); require(encoded.size in 29..128 * 1024)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, encoded.copyOfRange(0, 12))); updateAAD("FTW-NETWORK-CONFIG-1".toByteArray()) }
        val root = JSONObject(String(cipher.doFinal(encoded.copyOfRange(12, encoded.size)), Charsets.UTF_8))
        require(root.getInt("version") == 1)
        discoveryEnabled = root.getBoolean("discovery")
        val a = root.getJSONArray("profiles"); require(a.length() <= 64)
        profiles = (0 until a.length()).map { i -> a.getJSONObject(i).let { AuthorizedWifi(it.getString("ssid"), WifiSecurity.valueOf(it.getString("security")), it.optString("bssid").takeIf(String::isNotEmpty), it.optString("passphrase").takeIf(String::isNotEmpty), it.getBoolean("internet"), it.getBoolean("metered")) } }.toMutableList()
    }
    private fun save(next: List<AuthorizedWifi>, discovery: Boolean) {
        val a = JSONArray(); next.forEach { a.put(JSONObject().put("ssid", it.ssid).put("security", it.security.name).put("bssid", it.bssid ?: "").put("passphrase", it.passphrase ?: "").put("internet", it.internetCapable).put("metered", it.metered)) }
        val root = JSONObject().put("version", 1).put("discovery", discovery).put("profiles", a)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key); updateAAD("FTW-NETWORK-CONFIG-1".toByteArray()) }
        val bytes = cipher.iv + cipher.doFinal(root.toString().toByteArray())
        val out = file.startWrite(); try { out.write(bytes); file.finishWrite(out) } catch (e: Exception) { file.failWrite(out); throw e }
    }
}

object WifiPermissions {
    fun missingScan(context: Context): List<String> = listOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_WIFI_STATE, Manifest.permission.CHANGE_WIFI_STATE).filter { context.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
    fun locationEnabled(context: Context): Boolean = context.getSystemService(LocationManager::class.java)?.isLocationEnabled == true
    fun security(capabilities: String): Set<WifiSecurity> = buildSet {
        val c = capabilities.uppercase()
        if ("EAP" in c) add(WifiSecurity.ENTERPRISE)
        if ("SAE" in c) add(WifiSecurity.WPA3)
        if ("PSK" in c) add(WifiSecurity.WPA2)
        if ("OWE" in c) add(WifiSecurity.OWE)
        if ("WEP" in c) add(WifiSecurity.UNKNOWN)
        if (isEmpty()) add(if ("RSN" in c || "WPA" in c) WifiSecurity.UNKNOWN else WifiSecurity.OPEN)
    }
}

class WifiDiscovery(private val context: Context, private val authorization: NetworkAuthorizationStore) : AutoCloseable {
    private val wifi = context.getSystemService(WifiManager::class.java)
    private val state = MutableStateFlow(ScanState())
    val scans: StateFlow<ScanState> = state
    private var registered = false
    private val changes = authorization.onChange { if (!authorization.discoveryEnabled) stop() else start() }
    private val receiver = object : BroadcastReceiver() { override fun onReceive(c: Context, i: Intent) { if (authorization.discoveryEnabled) readResults(i.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, false)) } }
    @Synchronized fun start() {
        if (!authorization.discoveryEnabled || registered) return
        if (WifiPermissions.missingScan(context).isNotEmpty() || !WifiPermissions.locationEnabled(context)) { state.value = ScanState(message = "Grant fine location and enable Location to discover Wi-Fi"); return }
        if (Build.VERSION.SDK_INT >= 33) context.registerReceiver(receiver, IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION), Context.RECEIVER_EXPORTED)
        else context.registerReceiver(receiver, IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION))
        registered = true; readResults(false)
    }
    /** User-initiated scan; background discovery is passive to respect system throttling. */
    fun requestScan(): Boolean {
        if (!authorization.discoveryEnabled) return false
        start(); if (!registered) return false
        return try { wifi.startScan().also { if (!it) state.value = state.value.copy(fresh = false, message = "Scan throttled or unavailable; showing cached results") } }
        catch (_: SecurityException) { state.value = ScanState(message = "Wi-Fi permission revoked"); false }
    }
    @Suppress("DEPRECATION") private fun readResults(fresh: Boolean) {
        if (!authorization.discoveryEnabled) return
        try {
            val results = wifi.scanResults.map { r -> val security = WifiPermissions.security(r.capabilities)
                VisibleWifi(r.SSID, r.BSSID, security, r.level, authorization.isAuthorized(r.SSID, r.BSSID, security), r.timestamp / 1000)
            }.sortedByDescending { it.rssiDbm }
            state.value = ScanState(results, fresh, if (fresh) "Scan complete" else "Cached scan results")
        } catch (_: SecurityException) { state.value = ScanState(message = "Wi-Fi permission revoked") }
    }
    @Synchronized fun stop() { if (registered) { context.unregisterReceiver(receiver); registered = false }; state.value = ScanState() }
    override fun close() { changes.close(); stop() }
}

/** Suggestions grant OS permission to select a network, not permission to force a connection. */
class ApprovedWifiSuggestions(private val context: Context, private val authorization: NetworkAuthorizationStore) : AutoCloseable {
    data class Status(val code: Int? = null, val message: String = "Not submitted", val failureReason: Int? = null)
    private val wifi = context.getSystemService(WifiManager::class.java)
    private val mutableStatus = MutableStateFlow(Status())
    val status: StateFlow<Status> = mutableStatus
    private var submitted = emptyList<WifiNetworkSuggestion>()
    private val handler = android.os.Handler(android.os.Looper.getMainLooper())
    private var delayMillis = 60_000L
    private var closed = false
    private val retry = Runnable { refresh() }
    private val changes = authorization.onChange { handler.post { refresh() } }
    private val failureListener = if (Build.VERSION.SDK_INT >= 30) WifiManager.SuggestionConnectionStatusListener { _, reason -> mutableStatus.value = mutableStatus.value.copy(message = "OS reported an approved-network connection failure", failureReason = reason) } else null
    init { if (Build.VERSION.SDK_INT >= 30) failureListener?.let { listener -> runCatching { wifi.addSuggestionConnectionStatusListener(context.mainExecutor, listener) } } }
    private var reconciled = false
    @Synchronized fun refresh() {
        if (closed) return
        handler.removeCallbacks(retry)
        try {
            if (!reconciled) {
                if (Build.VERSION.SDK_INT >= 30) submitted = wifi.networkSuggestions else {
                    // API 29 cannot enumerate owned suggestions. Reconcile once after process start.
                    val code = wifi.removeNetworkSuggestions(emptyList())
                    if (code != WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS) { schedule(code); return }
                }
                reconciled = true
            }
            val next = authorization.all().filter { it.internetCapable && it.security != WifiSecurity.ENTERPRISE }.map { p ->
                WifiNetworkSuggestion.Builder().setSsid(p.ssid).setIsMetered(p.metered).apply {
                    p.bssid?.let { setBssid(android.net.MacAddress.fromString(it)) }
                    when (p.security) {
                        WifiSecurity.WPA2 -> setWpa2Passphrase(requireNotNull(p.passphrase))
                        WifiSecurity.WPA3 -> setWpa3Passphrase(requireNotNull(p.passphrase))
                        WifiSecurity.OWE -> setIsEnhancedOpen(true)
                        else -> Unit
                    }
                }.build()
            }
            // Removal never revokes owner-established OS profiles; only this app's suggestions.
            val removed = submitted.filter { it !in next }
            if (removed.isNotEmpty()) {
                val r = wifi.removeNetworkSuggestions(removed)
                if (r != WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS) { schedule(r); return }
                submitted = submitted.filterNot { it in removed }
            }
            val added = next.filter { it !in submitted }
            if (added.isEmpty()) { mutableStatus.value = Status(WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS, "OS manages approved-network retries and selection"); return }
            val code = wifi.addNetworkSuggestions(added)
            if (code == WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS || code == WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_ADD_DUPLICATE) { submitted = next; delayMillis = 60_000; mutableStatus.value = Status(code, "Suggestions submitted; OS/user approval may still be required") }
            else schedule(code)
        } catch (_: SecurityException) { mutableStatus.value = Status(message = "Wi-Fi control permission denied; enable it in system settings") }
        catch (_: IllegalArgumentException) { mutableStatus.value = Status(message = "Network configuration unsupported on this device") }
    }
    private fun schedule(code: Int) {
        mutableStatus.value = Status(code, if (code == WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_APP_DISALLOWED) "Owner must approve Wi-Fi control in system settings" else "Suggestion submission failed; bounded retry scheduled")
        if (code != WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_APP_DISALLOWED) { handler.postDelayed(retry, delayMillis); delayMillis = (delayMillis * 2).coerceAtMost(30 * 60_000) }
    }
    override fun close() { closed = true; changes.close(); handler.removeCallbacks(retry); if (Build.VERSION.SDK_INT >= 30) failureListener?.let { listener -> runCatching { wifi.removeSuggestionConnectionStatusListener(listener) } } }
}
