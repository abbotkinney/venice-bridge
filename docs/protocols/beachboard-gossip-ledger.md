# BeachBoard and gossip event architecture

Status: implemented Rust application module and protocol contract; broader product integration remains bounded and review-controlled.

## Layer boundaries

- Mesh frame header: stable 56-bit event/frame ID, source, TTL, optional destination.
- Mesh transport: deduplication, relay, store-and-forward, INV/REQ synchronization, expiry.
- Application payload: BeachBoard post, vote, reply, resolution, or other domain event.
- Membership: enrollment, public-key binding, permissions, revocation.
- Proof of Prudence ledger: signed, auditable claims and corroborated receipts. It is not the transport log.

BeachBoard is an application carried by broadcast frame type `T_BOARD`. It is not the mesh envelope and does not own membership or transport.

## Gossip's useful "message tasks"

Gossip is more than a way to deliver chat text. It can cheaply distribute small facts that let peers do useful work locally:

1. **Inventory / request:** peers exchange compact frame IDs; missing payloads are requested only when needed.
2. **Feed replication:** posts and replies propagate without a central server. A nearby peer can serve as a data mule for an offline island.
3. **Vote propagation:** a vote is a small independent event. Each device can update its local count as soon as it hears the event.
4. **Resolution propagation:** a resolved/withdrawn/expired marker can update every replica without rewriting the original post.
5. **Presence and capability hints:** short-lived announcements can tell peers what services or media they can currently provide.
6. **Receipts and acknowledgements:** small events can report custody, final delivery, or sync completion when the relevant application needs evidence.

These are eventual-consistency operations. A nearby peer may update almost immediately, but gossip cannot guarantee instant global visibility while devices are disconnected.

## Event identity and immutable facts

Every independently gossipable application event gets its own unique mesh frame ID. A post's ID is the ID of its creation event. A vote, reply, or resolution has a different event ID and carries the target post ID in its payload.

Do not mutate a stored frame under an existing ID. The current Store intentionally keeps the first frame for an ID, and Mesh deduplicates by ID. Distinct event IDs make retries idempotent and preserve history.

Suggested logical event kinds (payload-level values; not mesh frame types):

- POST: creates a post; target is absent.
- VOTE: records a vote action against a post; actor identity/handle and vote direction are payload fields.
- REPLY: creates a reply with a parent post ID.
- RESOLVE: records a state transition such as resolved or withdrawn.
- MODERATION: records a moderation decision/reason reference, with authorization checked against membership policy.

A vote should be keyed by (post_id, actor_id) at aggregation time so duplicate retransmissions do not count twice. If the product wants one vote per rotating pseudonymous handle, document the privacy and Sybil limitations; a rotating handle alone is not a strong one-person-one-vote identity.

## Feed materialization

The feed is a projection over immutable events, not the source of truth:

- collect unexpired T_BOARD events;
- deduplicate by event ID (mesh already does this at transport ingress);
- index POST events by post ID;
- attach REPLY events by parent ID;
- aggregate VOTE events by (post ID, actor identity) under the chosen vote policy;
- apply RESOLVE/MODERATION state without deleting the original post;
- sort newest by creation timestamp with deterministic event-ID tie-break.

If an event arrives before its parent, retain it as an orphan/pending child and attach it when the parent arrives. Do not discard it.

## Proof of Prudence ledger boundary

The ledger should record signed claims that have evidentiary value, not every packet:

- membership enrollment, key binding, revocation, and trust changes;
- custody-persisted or final-delivery claims when a witness receipt is available;
- moderation decisions and appeals when attributable and policy-relevant;
- optional post authorship or resolution claims where accountability is required.

Routine forwarding, INV/REQ chatter, feed reads, and every ordinary upvote should remain outside the ledger by default. They can be represented in bounded telemetry counters. A signed ledger post proves who made a claim; independent signed receipts/corroboration are needed to substantiate it.

The existing Proof of Prudence implementation already models signed posts, enrolled authors, evidence receipts, trusted corroboration, and point awards. The active `board.rs` module integrates through identity and membership APIs while keeping ledger internals outside the payload codec; broader product integration remains a future contract decision.

## Frame registry

`types.rs` is the central wire-stable registry. `T_BOARD = 9` is broadcast, stored, and has a 24-hour retention policy. `max_payload` is currently advisory only; the application decoder must enforce hard limits.

Unknown frame types are relayed but not stored. Reserved IDs must not be reassigned once deployed.

## Reliability and security requirements before shipping

- Strictly bound payload bytes, strings, collection counts, and decode work.
- Reject malformed varints and invalid field keys; safely skip supported unknown protobuf wire types.
- Authenticate authorship at the application layer where required; mesh source IDs are routing identifiers, not proof of identity.
- Use stable, enrolled node identity for signed events; do not treat random frame-ID source bits as identity.
- Define event expiry, replay handling, vote replacement/retraction, moderation authority, and conflict policy.
- HTML/UI must escape post content and protect state-changing routes against CSRF/unauthorized writes.
- Do not promise global immediacy: gossip provides low-latency local propagation plus eventual sync across disconnected peers.

## Future hardening and integration sequence

1. Keep and test the central type registry.
2. Define a versioned BeachBoard event enum and strict compact codec.
3. Implement immutable POST/VOTE/REPLY/RESOLVE frames with unique event IDs.
4. Add a deterministic feed projection over stored T_BOARD frames.
5. Add gossip integration tests for duplicate delivery, out-of-order parent arrival, late joiners, vote deduplication, and resolution.
6. Add optional ledger adapters for selected signed/corroborated events.
