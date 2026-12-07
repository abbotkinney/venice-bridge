# BeachBoard event prompts and Venice Voice DTN audit

**Status:** Read-only recovery audit and implementation boundary  
**Audit base:** `rebuild/venice-workspace-1.0` at `39269f937a061f5448ff692651d361cb146a75628255d6dfc744c7bd0d2cedf6`  
**Related isolated work:** PR #9 PoP 0.2.2 distinct-issuer branch is intentionally not included in this audit branch.  
**Scope:** Recover the event-prompt / ledger decision boundary and independently assess the current voice-note DTN path.  
**Non-goals:** No BeachBoard wire-format change, no ledger schema change, no live-call/WebRTC work, no FROST or asynchronous consensus, no deployment.

## 1. Executive findings

1. BeachBoard is a public community/discovery layer, not the ledger and not the generic encrypted envelope.
2. The active `board.rs` implementation has four immutable event kinds: Post, Vote, Reply, Resolve. Its scope is explicitly frozen in `docs/architecture/beachboard-scope-freeze.md`.
3. `ledger_policy.rs` already denies ordinary Board posts/replies/votes, direct/group messages, RSVPs, presence, call metadata/media, SOS content and location. It allowlists `EventAdministrativeDecision`, but that does not mean the current `PrudenceEngine::record_local_action` can append that event: the engine currently maps only custody and final-delivery receipt kinds to ActionKind values.
4. No event-prompt engine or event-prompt decision code was found in the audited active source tree or the inspected integration-candidate / FTW compatibility branch trees. The exact historical prompt trigger cannot be claimed as recovered.
5. `T_VNOTE` is registered as a directed, stored frame with a 24-hour retention policy and an advisory 1,024-byte payload limit. This is a reserved transport type, not a functioning voice-note feature.
6. The active Mesh runtime does not yet implement recipient-only delivery for directed frames. `Mesh::on_frame` stores and places every accepted frame on the application delivery queue at every relay node, then relays it to other peers. `Mesh` has no configured local destination identity against which to filter `dst`.
7. `T_ACK` is registered as a directed stored frame, but no voice-note acknowledgement/delivery-receipt application path is wired. There is no active voice-note codec, chunk manifest, reassembly, playback handler, or end-to-end encrypted VNOTE adapter in the audited module graph. The separately supplied `voice.rs` artifact is not declared by active `lib.rs` and is not part of this build.

## 2. BeachBoard and event-prompt boundary

### Frozen BeachBoard contract

Keep `board.rs` unchanged during this work. It currently provides:
- `Post { category, created, handle, title, body }`
- `Vote { target, actor, value }`
- `Reply { target, created, handle, body }`
- `Resolve { target, status }`

Posts are public broadcast gossip. The authenticated feed verifies enrolled Ed25519 authorship; this is not encryption and must not be described as private messaging.

The existing design documentation describes gossip as eventual-consistency replication, with immutable event IDs, late-arriving parent handling, and local feed projection. Do not add RSVP, event attendance, private messaging, or voice signaling to the BeachBoard wire enum.

### Recovered ledger decision rule

The current policy implements the core rule: ordinary social activity is not a ledger event. The ledger is reserved for attributable, policy-relevant decisions or evidence.

| User/community action | Ledger treatment |
|---|---|
| Board post, reply, vote | Deny |
| Event prompt shown or dismissed | Deny / local UI state |
| RSVP or attendance | Deny |
| Presence or discovery hint | Deny |
| Direct/group message or voice note | Deny |
| Event administrative decision | Allowlisted, but requires a concrete action mapping and authorization before it can be appended |
| Moderation decision/appeal | Allowlisted, with authorization and evidence checks |
| Custody/final-delivery receipt | Allowlisted, with the existing supported Prudence action mappings |

### Event prompts: safe recovered design, not recovered historical code

Because no prompt engine was found, treat the following as the implementation contract to use when rebuilding it—not as a claim about the exact original implementation:

1. A local BeachBoard feed projection may identify a post as potentially relevant to an event/community activity (for example a meetup, music event, request for help, or organized gathering).
2. The client may offer a contextual prompt. Prompt generation, display, dismissal, and RSVP remain local/application data and do not write to Proof of Prudence.
3. The prompt must not silently convert a public post into an event, imply organizer approval, or create a ledger record.
4. Only a separately authorized, explicit administrative decision (for example an organizer's published event decision or a moderation action) may be considered for the ledger.
5. Before an event administrative decision can be recorded, define its canonical action type, authorizing role, subject hash, minimal evidence requirements, replay/idempotency behavior, and retention policy. Add the action mapping to PrudenceEngine in a separately reviewed change. Do not weaken the default deny policy.
6. Do not put post text, RSVP lists, attendance, participant location, or social graphs into the ledger.

This preserves the remembered product behavior—help people find each other and act on community information—without turning the ledger into a transcript of community life.

## 3. Venice Voice voice-note DTN audit

### What exists

- `types.rs`: `T_VNOTE = 8`, directed, stored, one-day retention, 1,024-byte advisory maximum.
- `types.rs`: `T_ACK = 2`, directed, stored, one-day retention, 16-byte advisory maximum.
- `mesh.rs`: frame header supports a 32-bit destination for directed types; INV/REQ sync and persistent Store support store-and-forward.
- `store.rs`: durable writes use temporary files followed by rename; stored frames expire by wall-clock retention.
- `envelope_framing.rs` and `pop_api_secure_envelope.rs`: separate security/envelope code exists, but no active adapter binds it to a VNOTE application payload.
- A separate `voice.rs` artifact was supplied during recovery, but it is not in the active Rust module graph. Its codec design must be reviewed and tested independently before integration.

### Blocking gaps

**A. Recipient privacy and application delivery**

Directed frames currently carry `dst`, but Mesh does not know its own local node/destination ID. On receipt, all non-control frames are placed in `delivered` on every node. Relays also store and forward them. Therefore:
- relay nodes must see only end-to-end ciphertext, never voice plaintext or recipient secrets;
- a future local-delivery adapter must compare the destination against a configured local identity before exposing a frame to the recipient application;
- relays may retain/forward ciphertext as DTN custody, but must not surface it as a playable incoming voice note;
- destination identity must be bound to Passport/enrollment and to the authenticated envelope, not inferred from an unauthenticated routing field.

Do not add an arbitrary local-ID field or change the wire header without a protocol review. The current 32-bit mesh destination and the 16-byte NodeId / Passport identity need an explicit, stable mapping.

**B. Voice payload sizing**

The 1,024-byte VNOTE limit is not a complete audio-message design. The application needs a versioned bounded chunk format (or a separately specified larger payload mechanism), including:
- message ID and recipient binding;
- codec identifier and codec parameters;
- bounded duration, sample rate and channel count;
- chunk index/count or equivalent authenticated manifest;
- per-chunk authenticated encryption and integrity;
- total byte/duration limits and expiry;
- deterministic duplicate handling and reassembly limits;
- explicit handling of missing, reordered, duplicated and corrupt chunks.

Do not raise the transport limit blindly. A codec that emits more than one frame must be chunked or otherwise framed under a reviewed limit.

**C. Delivery and acknowledgements**

The current `T_ACK` registry entry is not a voice-note receipt protocol. Define distinct states:
- queued locally;
- relayed / custody persisted (only when a relay can truthfully attest durable storage);
- delivered to the intended recipient application;
- optionally played, only if the recipient explicitly permits read/play receipts.

An ACK must be authenticated and bound to the original message ID, sender, recipient and state. A relay custody receipt must never be misrepresented as final delivery. No automatic play receipt should leak listening behavior.

**D. Persistence and recovery**

Test process restart, expired messages, duplicate INV/REQ, late peer arrival, partial chunk sets, corrupt chunks, quota exhaustion, and deletion/revocation. Store retention is currently a transport default, not a user-configurable voice-note retention policy.

**E. No live-call coupling**

Voice notes are the first Venice Voice milestone. Keep them separate from WebRTC signaling/media and TURN. A store-and-forward note must work with no simultaneous connection. Live calls remain a later independent feature.

## 4. Required verification before calling voice notes functional

1. Codec unit tests: encode/decode, malformed input, duration/size limits, truncation, corrupted chunk, wrong codec version.
2. Crypto tests: wrong recipient, altered manifest/chunk, replayed message, nonce uniqueness, key rotation/revocation.
3. DTN topology tests: sender offline after enqueue; relay custody; recipient offline; peers reconnect in different orders; duplicate and out-of-order sync; recipient-only application delivery.
4. Persistence tests: restart sender/relay/recipient; expiry; quota; interrupted write; no partial message playback.
5. Receipt tests: custody vs final delivery distinction; forged ACK rejected; replayed ACK idempotent.
6. Device test: two Android devices on a local network, then a disconnected/offline interval, then reconnection and playback. Report exact app/build and device versions.

Until these pass, describe VNOTE as a reserved frame type / prototype path, not as a working Venice Voice feature.

## 5. Recommended implementation sequence

1. Keep BeachBoard protocol frozen. Add a separate event-prompt client module only after its trigger and user experience are approved; keep its output outside the ledger by default.
2. Specify the VNOTE application manifest and recipient identity mapping without changing the existing mesh frame format.
3. Audit the supplied voice codec artifact and add isolated codec tests.
4. Implement recipient-only app delivery and encrypted DTN chunking in a separate branch after the local destination identity contract is agreed.
5. Implement authenticated custody and final-delivery acknowledgements as separate states.
6. Run deterministic multi-node tests, then two-Android-device tests.
7. Only then connect the completed voice-note path to the Venice Voice UI.

## 6. Explicit non-actions

This audit does not:
- modify `board.rs`, `types.rs`, `mesh.rs`, or ledger policy;
- create a new ledger event kind;
- wire the supplied `voice.rs`;
- implement live calls or WebRTC;
- merge PR #9 or any other branch;
- deploy services, start a soak, or delete branches.
