//! BeachBoard application events carried by broadcast T_BOARD frames.
//! Each action is an immutable frame with its own mesh event ID.

use crate::identity::{verify_event, DeviceIdentity, IdentityModuleError};
use crate::mesh::{build, parse, Mesh, TTL, T_BOARD};
use crate::MembershipRegistry;
use std::collections::{BTreeMap, BTreeSet};

const VERSION: u8 = 1;
const MAX_TITLE: usize = 120;
const MAX_BODY: usize = 800;
const MAX_EVENTS_SCAN: usize = 20_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoardEvent {
    Post {
        category: u8,
        created: i64,
        handle: u32,
        title: String,
        body: String,
    },
    Vote {
        target: u64,
        actor: [u8; 16],
        value: i8,
    },
    Reply {
        target: u64,
        created: i64,
        handle: u32,
        body: String,
    },
    Resolve {
        target: u64,
        status: u8,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoardRecord {
    pub event_id: u64,
    pub event: BoardEvent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoardError {
    TooLarge,
    InvalidVersion,
    InvalidKind,
    Truncated,
    InvalidUtf8,
    InvalidValue,
    InvalidFrame,
    Identity(IdentityModuleError),
}
impl std::fmt::Display for BoardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for BoardError {}

impl From<IdentityModuleError> for BoardError {
    fn from(value: IdentityModuleError) -> Self {
        Self::Identity(value)
    }
}

fn put_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn put_u64(out: &mut Vec<u8>, n: u64) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn put_i64(out: &mut Vec<u8>, n: i64) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn take<'a>(b: &'a [u8], p: &mut usize, n: usize) -> Result<&'a [u8], BoardError> {
    let end = p.checked_add(n).ok_or(BoardError::Truncated)?;
    let v = b.get(*p..end).ok_or(BoardError::Truncated)?;
    *p = end;
    Ok(v)
}
fn read_u32(b: &[u8], p: &mut usize) -> Result<u32, BoardError> {
    Ok(u32::from_be_bytes(
        take(b, p, 4)?
            .try_into()
            .map_err(|_| BoardError::Truncated)?,
    ))
}
fn read_u64(b: &[u8], p: &mut usize) -> Result<u64, BoardError> {
    Ok(u64::from_be_bytes(
        take(b, p, 8)?
            .try_into()
            .map_err(|_| BoardError::Truncated)?,
    ))
}
fn read_i64(b: &[u8], p: &mut usize) -> Result<i64, BoardError> {
    Ok(i64::from_be_bytes(
        take(b, p, 8)?
            .try_into()
            .map_err(|_| BoardError::Truncated)?,
    ))
}
fn put_string(out: &mut Vec<u8>, s: &str, max: usize) -> Result<(), BoardError> {
    let bytes = s.as_bytes();
    if bytes.len() > max || bytes.len() > u16::MAX as usize {
        return Err(BoardError::TooLarge);
    }
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}
fn read_string(b: &[u8], p: &mut usize, max: usize) -> Result<String, BoardError> {
    let n = u16::from_be_bytes(
        take(b, p, 2)?
            .try_into()
            .map_err(|_| BoardError::Truncated)?,
    ) as usize;
    if n > max {
        return Err(BoardError::TooLarge);
    }
    String::from_utf8(take(b, p, n)?.to_vec()).map_err(|_| BoardError::InvalidUtf8)
}

pub fn encode(event: &BoardEvent) -> Result<Vec<u8>, BoardError> {
    let mut out = vec![VERSION];
    match event {
        BoardEvent::Post {
            category,
            created,
            handle,
            title,
            body,
        } => {
            if *category > 3 {
                return Err(BoardError::InvalidValue);
            }
            out.push(0);
            out.push(*category);
            put_i64(&mut out, *created);
            put_u32(&mut out, *handle);
            put_string(&mut out, title, MAX_TITLE)?;
            put_string(&mut out, body, MAX_BODY)?;
        }
        BoardEvent::Vote {
            target,
            actor,
            value,
        } => {
            if !matches!(*value, -1 | 1) {
                return Err(BoardError::InvalidValue);
            }
            out.push(1);
            put_u64(&mut out, *target);
            out.extend_from_slice(actor);
            out.push(*value as u8);
        }
        BoardEvent::Reply {
            target,
            created,
            handle,
            body,
        } => {
            out.push(2);
            put_u64(&mut out, *target);
            put_i64(&mut out, *created);
            put_u32(&mut out, *handle);
            put_string(&mut out, body, MAX_BODY)?;
        }
        BoardEvent::Resolve { target, status } => {
            if *status > 2 {
                return Err(BoardError::InvalidValue);
            }
            out.push(3);
            put_u64(&mut out, *target);
            out.push(*status);
        }
    }
    if out.len() > 1024 {
        return Err(BoardError::TooLarge);
    }
    Ok(out)
}

pub fn decode(bytes: &[u8]) -> Result<BoardEvent, BoardError> {
    if bytes.len() > 1024 {
        return Err(BoardError::TooLarge);
    }
    let mut p = 0;
    if take(bytes, &mut p, 1)?[0] != VERSION {
        return Err(BoardError::InvalidVersion);
    }
    let kind = take(bytes, &mut p, 1)?[0];
    let event = match kind {
        0 => {
            let category = take(bytes, &mut p, 1)?[0];
            if category > 3 {
                return Err(BoardError::InvalidValue);
            }
            BoardEvent::Post {
                category,
                created: read_i64(bytes, &mut p)?,
                handle: read_u32(bytes, &mut p)?,
                title: read_string(bytes, &mut p, MAX_TITLE)?,
                body: read_string(bytes, &mut p, MAX_BODY)?,
            }
        }
        1 => {
            let target = read_u64(bytes, &mut p)?;
            let actor = take(bytes, &mut p, 16)?
                .try_into()
                .map_err(|_| BoardError::Truncated)?;
            let value = take(bytes, &mut p, 1)?[0] as i8;
            if !matches!(value, -1 | 1) {
                return Err(BoardError::InvalidValue);
            }
            BoardEvent::Vote {
                target,
                actor,
                value,
            }
        }
        2 => BoardEvent::Reply {
            target: read_u64(bytes, &mut p)?,
            created: read_i64(bytes, &mut p)?,
            handle: read_u32(bytes, &mut p)?,
            body: read_string(bytes, &mut p, MAX_BODY)?,
        },
        3 => {
            let target = read_u64(bytes, &mut p)?;
            let status = take(bytes, &mut p, 1)?[0];
            if status > 2 {
                return Err(BoardError::InvalidValue);
            }
            BoardEvent::Resolve { target, status }
        }
        _ => return Err(BoardError::InvalidKind),
    };
    if p != bytes.len() {
        return Err(BoardError::InvalidValue);
    }
    Ok(event)
}

/// Originates one immutable BeachBoard event. Caller supplies a unique 56-bit frame ID.
pub fn publish(mesh: &mut Mesh, event_id: u64, event: &BoardEvent) -> Result<(), BoardError> {
    if event_id == 0 || event_id >= (1u64 << 56) {
        return Err(BoardError::InvalidValue);
    }
    let payload = encode(event)?;
    let frame = build(T_BOARD, 0, TTL, event_id, 0, &payload);
    mesh.send_local(&frame);
    Ok(())
}

/// Authenticated BeachBoard wire marker. Legacy v1 frames remain readable by
/// the compatibility feed, but are never accepted by the authenticated feed.
const AUTH_MARKER: u8 = 0xa1;
const BOARD_SCOPE: &[u8] = b"beachboard";

/// Publish an authenticated BeachBoard event. The signer NodeId is bound to
/// the enrolled Ed25519 public key when peers build an authenticated feed.
/// This does not encrypt the event: T_BOARD remains public gossip.
pub fn publish_authenticated(
    mesh: &mut Mesh,
    event_id: u64,
    event: &BoardEvent,
    identity: &DeviceIdentity,
) -> Result<(), BoardError> {
    if event_id == 0 || event_id >= (1u64 << 56) {
        return Err(BoardError::InvalidValue);
    }
    let payload = encode(event)?;
    let signature = identity.sign_event(BOARD_SCOPE, event_id, &payload)?;
    let mut envelope = Vec::with_capacity(1 + 16 + 64 + payload.len());
    envelope.push(AUTH_MARKER);
    envelope.extend_from_slice(&identity.node_id());
    envelope.extend_from_slice(&signature);
    envelope.extend_from_slice(&payload);
    if envelope.len() > 1024 {
        return Err(BoardError::TooLarge);
    }
    let frame = build(T_BOARD, 0, TTL, event_id, 0, &envelope);
    mesh.send_local(&frame);
    Ok(())
}

/// Build a feed using only events whose Ed25519 signature verifies against an
/// enrolled key. The signed author's NodeId replaces the legacy caller-supplied
/// vote actor. Unauthenticated legacy events are omitted.
pub fn authenticated_feed(mesh: &Mesh, members: &MembershipRegistry) -> Feed {
    let mut verified = Mesh::default();
    for id in mesh.stored_ids(MAX_EVENTS_SCAN) {
        let Some(frame) = mesh.stored_frame(id) else {
            continue;
        };
        let Some(parsed) = parse(&frame) else {
            continue;
        };
        if parsed.ftype != T_BOARD || parsed.payload.len() < 81 {
            continue;
        }
        if parsed.payload[0] != AUTH_MARKER {
            continue;
        }
        let mut author = [0u8; 16];
        author.copy_from_slice(&parsed.payload[1..17]);
        let Some(enrollment) = members.get(&author) else {
            continue;
        };
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&parsed.payload[17..81]);
        let event_bytes = &parsed.payload[81..];
        if verify_event(
            &enrollment.public_key,
            BOARD_SCOPE,
            author,
            id,
            event_bytes,
            &signature,
        )
        .is_err()
        {
            continue;
        }
        let Ok(mut event) = decode(event_bytes) else {
            continue;
        };
        if let BoardEvent::Vote { actor, .. } = &mut event {
            *actor = author;
        }
        let Ok(clean_payload) = encode(&event) else {
            continue;
        };
        let clean_frame = build(T_BOARD, 0, TTL, id, 0, &clean_payload);
        verified.send_local(&clean_frame);
    }
    Feed::from_mesh(&verified)
}

/// A deterministic local projection. Orphan replies are retained in pending_replies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Feed {
    pub posts: Vec<BoardRecord>,
    pub pending_replies: Vec<BoardRecord>,
    pub replies: BTreeMap<u64, Vec<BoardRecord>>,
    pub votes: BTreeMap<u64, i32>,
    pub resolutions: BTreeMap<u64, u8>,
}
impl Feed {
    pub fn from_mesh(mesh: &Mesh) -> Self {
        let mut records = Vec::new();
        for id in mesh.stored_ids(MAX_EVENTS_SCAN) {
            if let Some(frame) = mesh.stored_frame(id) {
                if let Some(parsed) = parse(&frame) {
                    if parsed.ftype == T_BOARD {
                        if let Ok(event) = decode(parsed.payload) {
                            records.push(BoardRecord {
                                event_id: id,
                                event,
                            });
                        }
                    }
                }
            }
        }
        records.sort_by_key(|r| r.event_id);
        let post_ids: BTreeSet<u64> = records
            .iter()
            .filter_map(|r| matches!(&r.event, BoardEvent::Post { .. }).then_some(r.event_id))
            .collect();
        let mut feed = Feed::default();
        let mut seen_votes = BTreeSet::new();
        for record in records {
            match record.event.clone() {
                BoardEvent::Post { .. } => feed.posts.push(record),
                BoardEvent::Vote {
                    target,
                    actor,
                    value,
                } if post_ids.contains(&target) => {
                    if seen_votes.insert((target, actor)) {
                        *feed.votes.entry(target).or_insert(0) += value as i32;
                    }
                }
                BoardEvent::Reply { target, .. } => {
                    if post_ids.contains(&target) {
                        feed.replies.entry(target).or_default().push(record);
                    } else {
                        feed.pending_replies.push(record);
                    }
                }
                BoardEvent::Resolve { target, status } if post_ids.contains(&target) => {
                    feed.resolutions.insert(target, status);
                }
                _ => {}
            }
        }
        feed.posts.sort_by(|a, b| {
            let ta = match &a.event {
                BoardEvent::Post { created, .. } => *created,
                _ => 0,
            };
            let tb = match &b.event {
                BoardEvent::Post { created, .. } => *created,
                _ => 0,
            };
            tb.cmp(&ta).then_with(|| b.event_id.cmp(&a.event_id))
        });
        feed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::Mesh;

    #[test]
    fn authenticated_feed_rejects_legacy_and_spoofed_vote_actor() {
        use crate::identity::DeviceIdentity;
        use crate::{Enrollment, MembershipRegistry};
        use ed25519_dalek::SigningKey;

        let identity = DeviceIdentity::from_signing_key(SigningKey::from_bytes(&[17; 32]));
        let mut members = MembershipRegistry::default();
        members
            .enroll(Enrollment::from_public_key(identity.public_key()))
            .unwrap();
        let mut mesh = Mesh::default();
        publish_authenticated(
            &mut mesh,
            10,
            &BoardEvent::Post {
                category: 0,
                created: 1,
                handle: 1,
                title: "post".into(),
                body: "body".into(),
            },
            &identity,
        )
        .unwrap();
        publish_authenticated(
            &mut mesh,
            11,
            &BoardEvent::Vote {
                target: 10,
                actor: [0xee; 16],
                value: 1,
            },
            &identity,
        )
        .unwrap();
        publish(
            &mut mesh,
            12,
            &BoardEvent::Vote {
                target: 10,
                actor: [0x44; 16],
                value: 1,
            },
        )
        .unwrap();
        let feed = authenticated_feed(&mesh, &members);
        assert_eq!(feed.posts.len(), 1);
        assert_eq!(feed.votes.get(&10), Some(&1));
    }

    #[test]
    fn authenticated_feed_omits_events_from_unenrolled_keys() {
        use crate::identity::DeviceIdentity;
        use ed25519_dalek::SigningKey;
        let identity = DeviceIdentity::from_signing_key(SigningKey::from_bytes(&[21; 32]));
        let mut mesh = Mesh::default();
        publish_authenticated(
            &mut mesh,
            21,
            &BoardEvent::Post {
                category: 0,
                created: 1,
                handle: 1,
                title: "post".into(),
                body: "not enrolled".into(),
            },
            &identity,
        )
        .unwrap();
        assert!(authenticated_feed(&mesh, &MembershipRegistry::default())
            .posts
            .is_empty());
    }

    #[test]
    fn codec_roundtrips_all_event_kinds() {
        let events = vec![
            BoardEvent::Post {
                category: 1,
                created: 42,
                handle: 7,
                title: "Free wheels".into(),
                body: "Venice".into(),
            },
            BoardEvent::Vote {
                target: 10,
                actor: [3; 16],
                value: 1,
            },
            BoardEvent::Reply {
                target: 10,
                created: 43,
                handle: 8,
                body: "Interested".into(),
            },
            BoardEvent::Resolve {
                target: 10,
                status: 1,
            },
        ];
        for e in events {
            assert_eq!(decode(&encode(&e).unwrap()).unwrap(), e);
        }
    }
    #[test]
    fn malformed_and_oversized_payloads_rejected() {
        assert_eq!(decode(&[1, 0]), Err(BoardError::Truncated));
        assert_eq!(decode(&[1, 9]), Err(BoardError::InvalidKind));
        assert_eq!(
            encode(&BoardEvent::Post {
                category: 0,
                created: 0,
                handle: 0,
                title: "x".repeat(121),
                body: String::new()
            }),
            Err(BoardError::TooLarge)
        );
    }
    #[test]
    fn distinct_events_gossip_and_materialize_feed() {
        let mut a = Mesh::default();
        let mut b = Mesh::default();
        a.peer_up(2);
        b.peer_up(1);
        let post = BoardEvent::Post {
            category: 0,
            created: 100,
            handle: 4,
            title: "Free wheels".into(),
            body: "Pick up".into(),
        };
        publish(&mut a, 100, &post).unwrap();
        let frame = a.stored_frame(100).unwrap();
        b.on_frame(1, &frame);
        let vote = BoardEvent::Vote {
            target: 100,
            actor: [8; 16],
            value: 1,
        };
        publish(&mut a, 101, &vote).unwrap();
        let frame = a.stored_frame(101).unwrap();
        b.on_frame(1, &frame);
        let reply = BoardEvent::Reply {
            target: 100,
            created: 101,
            handle: 9,
            body: "Still there?".into(),
        };
        publish(&mut a, 102, &reply).unwrap();
        let frame = a.stored_frame(102).unwrap();
        b.on_frame(1, &frame);
        let feed = Feed::from_mesh(&b);
        assert_eq!(feed.posts.len(), 1);
        assert_eq!(feed.votes.get(&100), Some(&1));
        assert_eq!(feed.replies.get(&100).unwrap().len(), 1);
    }
    #[test]
    fn orphan_reply_is_not_discarded() {
        let mut mesh = Mesh::default();
        publish(
            &mut mesh,
            2,
            &BoardEvent::Reply {
                target: 1,
                created: 1,
                handle: 2,
                body: "early".into(),
            },
        )
        .unwrap();
        assert_eq!(Feed::from_mesh(&mesh).pending_replies.len(), 1);
        publish(
            &mut mesh,
            1,
            &BoardEvent::Post {
                category: 0,
                created: 0,
                handle: 1,
                title: "p".into(),
                body: "b".into(),
            },
        )
        .unwrap();
        let feed = Feed::from_mesh(&mesh);
        assert_eq!(feed.replies.get(&1).unwrap().len(), 1);
        assert!(feed.pending_replies.is_empty());
    }
    #[test]
    fn duplicate_vote_event_is_deduped_by_mesh_id_and_actor() {
        let mut mesh = Mesh::default();
        publish(
            &mut mesh,
            1,
            &BoardEvent::Post {
                category: 0,
                created: 1,
                handle: 1,
                title: "p".into(),
                body: "b".into(),
            },
        )
        .unwrap();
        publish(
            &mut mesh,
            2,
            &BoardEvent::Vote {
                target: 1,
                actor: [9; 16],
                value: 1,
            },
        )
        .unwrap();
        publish(
            &mut mesh,
            3,
            &BoardEvent::Vote {
                target: 1,
                actor: [9; 16],
                value: 1,
            },
        )
        .unwrap();
        assert_eq!(Feed::from_mesh(&mesh).votes.get(&1), Some(&1));
    }
}
