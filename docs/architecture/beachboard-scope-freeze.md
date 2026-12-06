# BeachBoard scope freeze

**Status:** Frozen for the current transport/deployment milestone.

BeachBoard remains the public/community bulletin board. Its current event kinds remain Post, Vote, Reply, and Resolve. The compact versioned binary codec, T_BOARD broadcast frame type, immutable event model, gossip/store-and-forward behavior, feed projection, and compatibility readers are held stable.

## Out of scope

- Direct/private messaging and end-to-end encryption
- Group/band membership and group key management
- Event RSVP or attendance tracking
- SOS delivery and escalation
- Voice signaling or media
- WireGuard or Tor implementation inside BeachBoard
- New ledger writes for ordinary posts, replies, votes, or social activity

These belong to separate application, security, or transport modules.

## Security ownership

BeachBoard does not implement encryption. The separate security/cryptography layer owns key agreement, authenticated encryption, nonce/replay protection, key rotation, and encrypted-message envelopes. Existing signatures authenticate authorship; they do not encrypt public board content.

## Change control

No feature changes to board.rs are part of this milestone. A compilation or data-integrity bug may be proposed separately with tests and an explicit review note. Wire-format changes require a versioned protocol decision and migration tests.

This freeze does not certify production readiness or assert that the workspace currently compiles. CI must establish that independently.
