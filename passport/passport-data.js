/* Static bundled prototype data. No network requests or live telemetry. */
window.VENICE_PASSPORT_DATA=Object.freeze({
 version:"0.2-prototype",mode:"illustrative",
 statusVocabulary:["Verified","Designed","Experimental","Planned","Unavailable"],
 capabilities:[
 {id:"ultralight",name:"Ultralight by design",icon:"⌁",status:"Designed",summary:"Bounded messages, queues and workloads; modest hardware is a design target.",limitation:"Actual RAM, CPU, storage and installed-size measurements are not yet published for a complete deployed node."},
 {id:"offline-first",name:"Offline-first",icon:"◌",status:"Designed",summary:"Local services and bundled Passport assets are intended to remain useful without internet.",limitation:"This prototype has no durable browser cache or live Bridge sync adapter yet."},
 {id:"transport-first",name:"Transport-first",icon:"⇄",status:"Designed",summary:"Identity, authorization and service semantics are independent of the underlying link.",limitation:"The complete multi-transport interoperability matrix has not been hardware-verified."},
 {id:"modular",name:"Modular services",icon:"▦",status:"Designed",summary:"Radio, music, messaging, voice and local AI remain separate service capabilities.",limitation:"Each service must be independently integrated and tested before being advertised as available."},
 {id:"decentralized",name:"Community autonomy",icon:"◎",status:"Designed",summary:"Local communities are intended to operate without a mandatory central service.",limitation:"Cross-community trust and federation behaviour remain subject to protocol integration."},
 {id:"secure",name:"Authenticated security",icon:"⬡",status:"Experimental",summary:"The repository contains cryptographic identity and authenticated-session work.",limitation:"Replay protection evidence exposed an outstanding duplicate-handshake gap; do not treat the full session security profile as production-complete."},
 {id:"store-carry-forward",name:"Store · carry · forward",icon:"↗",status:"Experimental",summary:"Local queues and opportunistic delivery are part of the implementation direction.",limitation:"End-to-end custody, expiry, and multi-hop delivery guarantees require further integration and testing."},
 {id:"radio-playout",name:"Local radio playout",icon:"♫",status:"Verified",summary:"A CI test exercised Caddy → Icecast → Chromium audio playback using a generated test tone.",limitation:"This verifies the test playback path, not live radio deployment or the complete Piper → Liquidsoap DJ chain.",evidence:"GitHub Actions run 47806276547"}],
 transports:[
 {id:"wifi-lan",name:"Wi-Fi / LAN",status:"Experimental",role:"Local network transport",contribution:"Local discovery, radio playback and higher-bandwidth services on a shared LAN.",limits:"Mesh discovery/session integration remains separate from the tested radio web path.",metrics:"Live link rate, latency and packet loss: not measured by this prototype."},
 {id:"ethernet",name:"Ethernet",status:"Planned",role:"Wired transport",contribution:"Stable local links between nodes and Harbours.",limits:"No Passport transport adapter or live measurements are connected yet.",metrics:"Link speed and latency: not measured."},
 {id:"ble",name:"Bluetooth LE",status:"Planned",role:"Proximity / low-power link",contribution:"Potential discovery, nearby exchange and low-bandwidth control.",limits:"Not suitable for assuming Wi-Fi-class throughput or continuous audio streaming.",metrics:"Range and energy use depend on hardware and environment; not measured."},
 {id:"lora",name:"LoRa / Meshtastic",status:"Experimental",role:"Low-bandwidth long-range transport",contribution:"Potential sparse messaging, beacons and store-carry-forward coordination.",limits:"Not an audio-streaming transport. Radio configuration, duty-cycle rules and hardware compatibility matter.",metrics:"Range, throughput, airtime and energy use: not measured here."},
 {id:"internet",name:"Internet / gateway",status:"Designed",role:"Optional external path",contribution:"Can connect otherwise separate communities or provide remote services when available.",limits:"Not a prerequisite for local Bridge operation; external connectivity does not imply trust.",metrics:"No public gateway or route is connected to this prototype."}],
 specifications:[
 {label:"Runtime footprint",value:"Not measured",source:"No full-node RAM / CPU benchmark attached"},
 {label:"Passport asset size",value:"Bundled local files",source:"Measure release bundle before publishing a numeric size"},
 {label:"Network latency",value:"Not measured",source:"Requires live endpoint and timestamped probes"},
 {label:"Transport throughput",value:"Not measured",source:"Must be measured per active link"},
 {label:"Offline queue limits",value:"Implementation-specific",source:"Do not infer capacity from protocol intent"},
 {label:"Security posture",value:"Experimental",source:"Session replay hardening remains outstanding"}],
 provenance:"Prototype registry only. Capability status describes the stated evidence scope, not a live node. No transport metrics, location, identity, credentials or private topology are collected."
});
