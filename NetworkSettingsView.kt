package com.ftw.connectivity.android

import android.app.AlertDialog
import android.content.Context
import android.text.InputType
import android.widget.*
import kotlinx.coroutines.*

/** Embed in the owner's Activity. Runtime permission prompts are owned by that Activity. */
class NetworkSettingsView(
    context: Context,
    private val authorization: NetworkAuthorizationStore,
    private val discovery: WifiDiscovery,
    private val suggestions: ApprovedWifiSuggestions,
    private val monitor: ConnectionMonitor,
    private val requestPermissions: () -> Unit
) : LinearLayout(context), AutoCloseable {
    private var scope: CoroutineScope? = null
    private val results = TextView(context)
    private val connection = TextView(context)
    private val suggestionsStatus = TextView(context)
    private val toggle = Switch(context).apply { text = "Discover nearby Wi-Fi (optional)"; isChecked = authorization.discoveryEnabled }
    private val portal = Button(context).apply { text = "Sign in to authorized captive portal"; setOnClickListener { monitor.openCaptivePortal() } }
    init {
        orientation = VERTICAL
        addView(TextView(context).apply { text = "FTW connectivity\nOnly networks you explicitly approve can carry FTW traffic. Android chooses connections. Disabling discovery does not revoke approved networks." })
        addView(toggle)
        toggle.setOnCheckedChangeListener { _, enabled ->
            authorization.setDiscovery(enabled)
            if (enabled && (WifiPermissions.missingScan(context).isNotEmpty() || !WifiPermissions.locationEnabled(context))) requestPermissions()
        }
        addView(Button(context).apply { text = "Refresh nearby networks"; setOnClickListener { if (!discovery.requestScan() && authorization.discoveryEnabled && (WifiPermissions.missingScan(context).isNotEmpty() || !WifiPermissions.locationEnabled(context))) requestPermissions() } })
        addView(Button(context).apply { text = "Add an authorized network"; setOnClickListener { addNetwork() } })
        addView(Button(context).apply { text = "Revoke network authorization"; setOnClickListener { revokeNetwork() } })
        addView(connection); addView(portal); addView(suggestionsStatus)
        addView(ScrollView(context).apply { addView(results) }, LayoutParams(LayoutParams.MATCH_PARENT, 0, 1f))
    }
    override fun onAttachedToWindow() {
        super.onAttachedToWindow(); scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
        discovery.start(); suggestions.refresh(); monitor.start()
        scope?.launch { discovery.scans.collect { scans -> results.text = scans.message + "\n\n" + scans.networks.take(100).joinToString("\n\n") { "${if (it.authorized) "AUTHORIZED" else "UNKNOWN — no connection permission"}\nSSID: ${it.ssid.ifEmpty { "Hidden/unavailable" }}\nSecurity: ${it.security.joinToString()}\nSignal: ${it.rssiDbm?.let { v -> "$v dBm" } ?: "Unavailable"}" } } }
        scope?.launch { monitor.status.collect { state -> connection.text = "${state.message}\n${state.ssid ?: "SSID unavailable"} • ${if (state.snapshot.metered) "metered/unknown cost" else "unmetered"}" } }
        scope?.launch { monitor.authorizedPortal.collect { candidate -> portal.isEnabled = candidate != null; portal.text = candidate?.let { "Open Android Wi-Fi sign-in: ${it.ssid}" } ?: "No authorized captive portal detected" } }
        scope?.launch { suggestions.status.collect { suggestionsStatus.text = it.message } }
    }
    override fun onDetachedFromWindow() { scope?.cancel(); scope = null; super.onDetachedFromWindow() }
    private fun addNetwork() {
        val form = LinearLayout(context).apply { orientation = VERTICAL; setPadding(24, 8, 24, 8) }
        val ssid = EditText(context).apply { hint = "Exact SSID"; inputType = InputType.TYPE_CLASS_TEXT }
        val security = Spinner(context).apply { adapter = ArrayAdapter(context, android.R.layout.simple_spinner_dropdown_item, arrayOf("WPA2", "WPA3", "OWE", "OPEN", "ENTERPRISE")) }
        val password = EditText(context).apply { hint = "Owner-provided password (WPA2/WPA3 only)"; inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD }
        val bssid = EditText(context).apply { hint = "Optional BSSID pin (AA:BB:CC:DD:EE:FF)" }
        val meter = CheckBox(context).apply { text = "Metered or expensive connection"; isChecked = true }
        val consent = CheckBox(context).apply { text = "I have permission from the network operator to use this network for FTW internet traffic" }
        form.addView(ssid); form.addView(security); form.addView(password); form.addView(bssid); form.addView(meter); form.addView(consent)
        form.addView(TextView(context).apply { text = "Enterprise credentials must first be configured in Android Settings. Open Wi-Fi still requires explicit permission. Captive portals must be signed into manually. FTW never tries to bypass passwords or portals." })
        val dialog = AlertDialog.Builder(context).setTitle("Authorize a network").setView(form).setNegativeButton("Cancel", null).setPositiveButton("Authorize", null).create()
        dialog.setOnShowListener { dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            if (!consent.isChecked) { Toast.makeText(context, "Explicit network authorization is required", Toast.LENGTH_LONG).show(); return@setOnClickListener }
            try {
                val s = WifiSecurity.valueOf(security.selectedItem.toString())
                authorization.authorize(AuthorizedWifi(ssid.text.toString(), s, bssid.text.toString().trim().takeIf(String::isNotEmpty), if (s == WifiSecurity.WPA2 || s == WifiSecurity.WPA3) password.text.toString() else null, metered = meter.isChecked))
                password.text.clear(); suggestions.refresh(); dialog.dismiss()
            } catch (_: IllegalArgumentException) { Toast.makeText(context, "Check SSID, BSSID, and password format", Toast.LENGTH_LONG).show() }
        } }; dialog.show()
    }
    private fun revokeNetwork() {
        val profiles = authorization.all()
        AlertDialog.Builder(context).setTitle("Revoke authorization").setItems(profiles.map { "${it.ssid} / ${it.security}" }.toTypedArray()) { _, i ->
            authorization.revoke(profiles[i]); suggestions.refresh()
        }.setNegativeButton("Cancel", null).show()
    }
    override fun close() { scope?.cancel(); scope = null }
}
