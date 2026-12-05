# Android platform constraints

FTW supplies approved network suggestions on Android 10 and later. The owner must approve the app's Wi-Fi control where Android requires it. Android ultimately selects the access point. A user disconnect cannot be defeated by removing/re-adding suggestions. This implementation leaves successful suggestions installed so Android can retry them; it retries transient *submission* failures with a capped delay and does not force reconnects. Enterprise networks must be configured securely in OS Settings and then explicitly authorized in FTW. [1]

Wi-Fi scan APIs require fine location permission and enabled Location even on Android 13 and later. This library therefore does not cap `ACCESS_FINE_LOCATION` at API 32. Wi-Fi Aware additionally requires `NEARBY_WIFI_DEVICES` on API 33 and later. The host must request permissions through a visible owner flow and must honor denial. Scan results may be stale or redacted. Discovery defaults off; background scanning is passive and explicit refresh handles scan throttling rather than changing OS settings. Turning discovery off unregisters scanning and clears visible results; it does not silently revoke existing approved network suggestions. [2] [3]

`NET_CAPABILITY_INTERNET` alone does not establish connectivity. FTW requires system validation and a fresh, network-bound, non-redirecting HTTPS check of its own endpoint before sending. Captive portal detection listens to candidate Wi-Fi networks as well as the default route. After an owner tap, FTW opens Android Wi-Fi settings and directs the owner to the system Sign in notification. It does not call hidden portal APIs, fabricate authentication tokens, or automate sign-in. Unknown/redacted SSIDs, revoked permissions, VPN routes, and unmatched security types fail closed. On Android 10/11, security identification requires a fresh matching Wi-Fi scan; a non-default candidate whose identity cannot be exposed is left unidentified. On newer versions the location-inclusive network callback exposes `WifiInfo` where permission permits. [2] [4]

Wi-Fi Aware is an optional local peer transport, not an internet provider. Feature support and current availability are separate checks; availability loss invalidates sessions. Discovery peer handles are temporary routing handles rather than authenticated identities. [3]

SSID, security mode, and optional BSSID identify owner-approved Wi-Fi profiles but do not cryptographically identify access points; BSSIDs can be spoofed. WPA authentication, authenticated TLS endpoints, and recipient encryption remain essential. Never interpret a profile match as authorization for an arbitrary relay. A Wi-Fi access point transports encrypted traffic; an application-layer intermediary requires a separate authenticated opt-in relay relationship.

## References

[1]: https://developer.android.com/develop/connectivity/wifi/wifi-suggest "Wi-Fi suggestion API for internet connectivity"
[2]: https://developer.android.com/develop/connectivity/wifi/wifi-scan "Wi-Fi scanning overview"
[3]: https://developer.android.com/develop/connectivity/wifi/wifi-aware "Wi-Fi Aware overview"
[4]: https://developer.android.com/develop/connectivity/network-ops/reading-network-state "Read network state"
