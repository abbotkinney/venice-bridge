# FTW Opportunistic Connectivity — Repository Inventory

**Status:** Read-only inventory; no source changes or file moves  
**Inspected branch:** `rebuild/venice-workspace-1.0`  
**Inventory basis:** GitHub recursive tree and selected source/document/log reads  
**Branch tree:** 147 entries total (135 blobs); tree SHA `fdfda072db4b0bf1f6012743eccc7a25b53fa589fe90c87c975eb389d4f6c17a`

## Executive finding

The FTW opportunistic-connectivity work is present in this branch, but it is not laid out as a conventional Gradle multi-module project. The branch contains 15 Kotlin source/test files at repository root, several implementation/design documents, build logs, a ZIP archive, and related artifacts.

The ZIP `ftw-connectivity-module.zip` is present (544,088 bytes; blob SHA `49b05744659abedd4187a5855d41fdea1aabe6d68c552fb43570833b5cc9e0e4`). Its contents have **not yet been independently enumerated**. Therefore the user's remembered ~42-file package count remains plausible but unverified. Do not equate the 22 matching top-level/repository-tree entries with the ZIP's internal file count.

## Confirmed repository files

### Kotlin implementation and tests (15 files)

| File | Initial classification |
|---|---|
| `AwareController.kt` | Android Wi-Fi Aware peer discovery/session transport |
| `AwareAvailabilityTest.kt` | Wi-Fi Aware availability tests |
| `ConnectionMonitor.kt` | Android approved-network and reachability monitoring |
| `Contracts.kt` | Core connectivity contracts/types |
| `FilePacketStore.kt` | Durable encrypted packet queue/store |
| `FtwConnectivityEngine.kt` | Android subsystem composition/lifecycle entry point |
| `MetadataBatcher.kt` | Metadata/event batching |
| `NetworkSettingsView.kt` | Owner-facing network settings UI |
| `PacketCrypto.kt` | Packet encryption/signature primitives |
| `PolicyAndBatchingTest.kt` | Core policy and batching tests |
| `PriorityScheduler.kt` | Priority and delivery scheduling |
| `RelayProtocol.kt` | Opaque relay, custody, quota and hop protocol |
| `SecureTransport.kt` | Android HTTPS/WSS transport |
| `SecureTransportPolicyTest.kt` | Secure transport policy tests |
| `WifiNetworks.kt` | Wi-Fi discovery, authorization and OS suggestion integration |

All 15 are currently at repository root, not in the documented `core/src/...` and `android/src/...` module paths.

### Documentation (6 entries; one duplicate-content pair)

| File | Initial classification |
|---|---|
| `FTW Ring — Module 7_ Opportunistic Connectivity Engine.md` | Main module overview, host wiring, queue/relay constraints |
| `FTW opportunistic connectivity_ JVM core.md` | JVM core design and scheduling/crypto integration guide |
| `FTW Android secure transport.md` | Android transport and authorization integration guide |
| `FTW connectivity testing.md` | Test strategy and device acceptance scenarios |
| `Optional Wi-Fi Aware_ FTW Ring.md` | Wi-Fi Aware integration guide |
| `aware.md` | Same blob as the Optional Wi-Fi Aware document; duplicate path, not an independent document |

The two Wi-Fi Aware document paths have identical blob SHA `04b0a679f4121ab1141f082074cf8064eef804754035b293f32ae65f24658b96`.

### Supporting artifacts (6 entries)

| File | Size | Initial classification |
|---|---:|---|
| `ftw-connectivity-module.zip` | 544,088 B | Packaged module; internal manifest still to inspect |
| `FTW_Ring_Viewer (1).pdf` | 73,737 B | Viewer/design reference; content not inspected in this pass |
| `ftw-build.log` | 3,085 B | Build log showing Kotlin compile failure in SecureTransport.kt |
| `ftw-android-tests.log` | 2,856 B | Later log showing compile, AAR assembly and test task completion; summary does not show test count/result details |
| `ftw-lint.log` | 2,277 B | Lint log; requires review before interpreting status |
| `ftw-gradle-thread-dump.txt` | 199,378 B | Diagnostic dump; not source code |

### Related data artifact (1 entry)

- `packets_1028937881_1796328547242.csv` — 16,611 bytes. Treat as test/sample data until provenance, fields, and privacy implications are reviewed. Do not publish packet contents in documentation.

**Count reconciliation:** 15 Kotlin files + 6 documentation paths + 6 supporting artifacts + 1 data artifact = 28 classified paths. The branch search surfaced 22 strongly FTW/opportunistic-matching entries because this classification also includes related files such as `ConnectionMonitor.kt`, `Contracts.kt`, `MetadataBatcher.kt`, `NetworkSettingsView.kt`, and `WifiNetworks.kt` that do not match the narrower filename filter. The full recursive tree contains 135 files overall. ZIP contents are separate and not included in these counts.

## Architecture inferred from the source and documents

The package is designed as a **host-integrated Android library**, not a standalone user-facing application or a deployed network service.

- **Core/JVM layer:** contracts, packet metadata/crypto, durable queue, priority scheduling, relay protocol, batching.
- **Android layer:** Wi-Fi discovery and authorization, OS-approved Wi-Fi suggestions, connection monitoring, secure network-bound HTTPS/WSS, optional Wi-Fi Aware.
- **Host responsibilities:** endpoint configuration, authenticated token provisioning, recipient/device key provisioning, identity enrollment/revocation, camera/event producers, backend service and durable final acknowledgements.
- **Optional relay:** explicitly opted-in peers and destinations, authenticated custody, bounded hops/TTL/quota/battery policy. Relay custody is not final recipient delivery.
- **No connectivity magic:** no approved usable route means encrypted events remain queued until expiry/rejection; Wi-Fi Aware is local peer connectivity, not Internet access.

The module documentation explicitly identifies the backend, credential provisioning, recipient-key provisioning, and real FTW app integration as host-provided or outstanding. Do not describe the subsystem as a deployed cooperative network.

## Build/test evidence review

The committed logs conflict and must be treated as historical artifacts, not current CI evidence:

1. `ftw-build.log` ends with `SecureTransport.kt:379` compile errors: OkHttp `Dns` is an interface and cannot be constructed as a lambda in the logged code.
2. `ftw-android-tests.log` later shows `:android:compileDebugKotlin`, `:android:assembleDebug`, and `:android:testDebugUnitTest` tasks completing. The captured excerpt does not include a test summary or exact test count.
3. Neither log proves that the current Git branch builds. No new Gradle command, CI run, device test, or backend integration test was run during this read-only repository inspection.

## Structural discrepancy and proposed destination

The documents describe a Gradle project with `:core` and `:android` modules, Kotlin 2.0.21, Java 17, Android Gradle Plugin 8.7.3, and Gradle wrapper 8.9. The inspected branch tree has root-level Kotlin files and a root `build.gradle.kts`, `settings.gradle.kts`, and `gradle-wrapper.properties`, but no `core/` or `android/` source trees and no visible `gradlew` wrapper script. This is a packaging/layout mismatch that must be reconciled before integration.

Proposed target (not yet created):

```text
apps/ftw-ring/
  README.md
  android/
    src/main/kotlin/com/ftw/connectivity/android/
      AwareController.kt
      ConnectionMonitor.kt
      FtwConnectivityEngine.kt
      NetworkSettingsView.kt
      SecureTransport.kt
      WifiNetworks.kt
    src/test/kotlin/com/ftw/connectivity/android/
      AwareAvailabilityTest.kt
      SecureTransportPolicyTest.kt
  core/
    src/main/kotlin/com/ftw/connectivity/core/
      Contracts.kt
      FilePacketStore.kt
      MetadataBatcher.kt
      PacketCrypto.kt
      PriorityScheduler.kt
      RelayProtocol.kt
    src/test/kotlin/com/ftw/connectivity/core/
      PolicyAndBatchingTest.kt
  docs/
    module-overview.md
    jvm-core.md
    android-secure-transport.md
    wifi-aware.md
    testing-and-device-acceptance.md
  testdata/
    packets-sample.csv        # only after provenance/privacy review
  reference/
    FTW_Ring_Viewer.pdf       # only if still relevant
  build-evidence/
    historical-logs/          # clearly labelled, never treated as current CI
  archive/
    ftw-connectivity-module.zip  # preserve original package and hash
```

This is a proposal only. Do not move, rename, delete, or rewrite source files until archive inventory, duplicate comparison, build layout, and ownership are reviewed.

## Duplicate and provenance findings

- `aware.md` and `Optional Wi-Fi Aware_ FTW Ring.md` are exact duplicates by blob SHA. Preserve both until references and intended canonical name are checked.
- The ZIP is a separate binary artifact; its SHA and byte size are recorded above. Extract its complete file list and compare each path/content hash with repository files before treating it as redundant.
- The CSV, PDF, logs, and thread dump are supporting artifacts, not production source.
- Keep the original archive unchanged as provenance until the reconciliation is signed off.

## Required next gates

1. **Archive manifest:** enumerate every ZIP entry (path, uncompressed size, SHA-256), including hidden/build/config files; compare with repository blobs and identify the remembered ~42-file package.
2. **Source reconciliation:** compare every archive source file with the loose root-level copy; identify missing files, exact duplicates, and divergent copies.
3. **Build-layout verification:** reconcile Gradle settings/build scripts, wrapper files, module source roots, package declarations, dependencies, and the two historical logs.
4. **Security review:** inspect key provisioning boundaries, token lifecycle, endpoint pinning, network binding, queue-at-rest protection, relay custody/replay/quotas, consent/revocation and logging.
5. **Test evidence:** obtain a fresh build/test run only in an authorized build environment; separate unit tests from hardware, multi-device, backend and captive-portal acceptance.
6. **Migration proposal:** prepare a source-to-destination manifest and preserve blob hashes; request review before any moves or source edits.

## Scope and change record

- Branch inspected: `rebuild/venice-workspace-1.0`.
- No source files changed.
- No files moved, renamed, or deleted.
- No tests/builds/CI/device checks were executed.
- This report records repository evidence and open verification work; it does not certify production readiness.
