# FTW migration manifest

The files below were copied from the read-only `main` branch into this migration branch. The source implementation remains at the repository root for compatibility and is not deleted or renamed by this change.

| Baseline source | Migration destination | Role |
|---|---|---|
| `Contracts.kt` | `ftw/core/Contracts.kt` | Packet, connectivity, store, and transport contracts |
| `FilePacketStore.kt` | `ftw/core/FilePacketStore.kt` | Durable queue and delivery tombstones |
| `PacketCrypto.kt` | `ftw/core/PacketCrypto.kt` | AES-GCM envelope sealing and verification |
| `PriorityScheduler.kt` | `ftw/core/PriorityScheduler.kt` | Priority, retry, dependency, and expiry scheduling |
| `RelayProtocol.kt` | `ftw/core/RelayProtocol.kt` | Opaque relay, custody, signed hops, and quota |
| `AwareController.kt` | `ftw/android/AwareController.kt` | Wi-Fi Aware discovery and secure peer data path |
| `ConnectionMonitor.kt` | `ftw/android/ConnectionMonitor.kt` | Approved-network and connectivity policy |
| `FtwConnectivityEngine.kt` | `ftw/android/FtwConnectivityEngine.kt` | FTW lifecycle and WorkManager integration |
| `MetadataBatcher.kt` | `ftw/android/MetadataBatcher.kt` | Bounded metadata batching before encryption |
| `NetworkSettingsView.kt` | `ftw/android/NetworkSettingsView.kt` | Explicit owner network authorization UI |
| `SecureTransport.kt` | `ftw/android/SecureTransport.kt` | HTTPS/WSS transport and durable ACK handling |
| `WifiNetworks.kt` | `ftw/android/WifiNetworks.kt` | Protected Wi-Fi profile storage |
| `AwareAvailabilityTest.kt` | `ftw/tests/AwareAvailabilityTest.kt` | Aware lifecycle and fail-closed tests |
| `PolicyAndBatchingTest.kt` | `ftw/tests/PolicyAndBatchingTest.kt` | Policy, storage, and batching tests |
| `SecureTransportPolicyTest.kt` | `ftw/tests/SecureTransportPolicyTest.kt` | Transport parsing and route-gate tests |

The original protocol and security documents were copied into `ftw/docs/`. The original Gradle metadata was copied into `ftw/gradle/` for integration review only; it is not currently a second active Gradle project.

Generated or binary artifacts were intentionally excluded from the new folder. This includes the AAR, JAR, ZIP archive, build logs, lint logs, and thread dumps. Keys, tokens, endpoints, credentials, and environment files were also excluded.

## Source-of-truth rule

Until a reviewed module build is introduced, root-level FTW files and `ftw/` are intentionally duplicate snapshots. Changes to either copy must be accompanied by a compatibility review; the copies must not silently diverge.
