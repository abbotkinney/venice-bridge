//! Store-and-forward envelopes: single-gateway encryption plus
//! Reed-Solomon framing for LoRa.
//!
//! ```toml
//! x25519-dalek = { version = "2", features = ["static_secrets"] }
//! hkdf = "0.12"
//! chacha20poly1305 = "0.10"
//! reed-solomon-erasure = "6"
//! rand_core = { version = "0.6", features = ["getrandom"] }
//! ```
//!
//! Layers, outermost first:
//!
//! 1. Radio shards (14-byte header + slice). Any `k` of `k + m` shards
//!    rebuild the envelope. Forged shards are filtered out (see
//!    `reconstruct_envelope`).
//! 2. Framed envelope: `[u32 length | sealed | SHA-256(sealed) | padding]`.
//!    Relays can check the SHA-256 without being able to decrypt.
//! 3. Sealed envelope (49 bytes of overhead): one gateway's X25519 key,
//!    ephemeral X25519 + HKDF-SHA256 + ChaCha20-Poly1305.
//!
//! Gateway encryption keys are separate X25519 keys, published in a
//! `GatewayEncryptionKey` signed by the gateway's enrolled Ed25519 key.

use crate::{MembershipRegistry, NodeId};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use hkdf::Hkdf;
use rand_core::OsRng;
use reed_solomon_erasure::galois_8::ReedSolomon;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    // Gateway keys
    GatewayNotEnrolled,
    GatewayNotTrusted,
    InvalidKeySignature,
    StaleGatewayKey { current: u32, received: u32 },
    InvalidGatewayKey,
    // Sealing
    EncryptionFailed,
    DecryptionFailed,
    UnsupportedVersion(u8),
    // Framing
    InvalidShardParameters,
    PayloadTooLarge { max: usize, actual: usize },
    InvalidHeader,
    NotEnoughShards { have: usize, need: usize },
    NoValidSubset,
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GatewayNotEnrolled => write!(f, "gateway is not enrolled"),
            Self::GatewayNotTrusted => write!(f, "gateway is not in the trusted tier"),
            Self::InvalidKeySignature => write!(f, "gateway key signature is invalid"),
            Self::StaleGatewayKey { current, received } => {
                write!(f, "gateway key epoch {received} is not after {current}")
            }
            Self::InvalidGatewayKey => write!(f, "gateway X25519 key is invalid"),
            Self::EncryptionFailed => write!(f, "encryption failed"),
            Self::DecryptionFailed => write!(f, "decryption failed"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported envelope version {v}"),
            Self::InvalidShardParameters => write!(f, "invalid shard parameters"),
            Self::PayloadTooLarge { max, actual } => {
                write!(f, "envelope is {actual} bytes; maximum is {max}")
            }
            Self::InvalidHeader => write!(f, "invalid shard header"),
            Self::NotEnoughShards { have, need } => {
                write!(f, "{have} distinct shards; {need} needed")
            }
            Self::NoValidSubset => write!(f, "no subset of shards passed the integrity check"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

// ===================================================================
// Gateway encryption keys
// ===================================================================

const ENC_KEY_DOMAIN: &[u8] = b"VENICE/POP/ENC-KEY/v1\0";

/// A gateway's X25519 encryption key, signed by its enrolled Ed25519 key.
/// Rotate by issuing a new one with a higher `key_epoch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayEncryptionKey {
    pub gateway: NodeId,
    pub key_epoch: u32,
    pub x25519_public: [u8; 32],
    pub signature: [u8; 64],
}

impl GatewayEncryptionKey {
    fn signed_bytes(gateway: &NodeId, key_epoch: u32, x25519_public: &[u8; 32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENC_KEY_DOMAIN.len() + 16 + 4 + 32);
        out.extend_from_slice(ENC_KEY_DOMAIN);
        out.extend_from_slice(gateway);
        out.extend_from_slice(&key_epoch.to_be_bytes());
        out.extend_from_slice(x25519_public);
        out
    }

    /// Run on the gateway.
    pub fn issue(
        gateway: NodeId,
        key_epoch: u32,
        secret: &StaticSecret,
        identity_key: &SigningKey,
    ) -> Self {
        let x25519_public = PublicKey::from(secret).to_bytes();
        let signature = identity_key
            .sign(&Self::signed_bytes(&gateway, key_epoch, &x25519_public))
            .to_bytes();
        Self {
            gateway,
            key_epoch,
            x25519_public,
            signature,
        }
    }

    /// The gateway must be enrolled, currently trusted, and have signed this key.
    pub fn verify(&self, membership: &MembershipRegistry) -> Result<(), EnvelopeError> {
        let enrollment = membership
            .get(&self.gateway)
            .ok_or(EnvelopeError::GatewayNotEnrolled)?;
        if !membership.is_trusted(&self.gateway) {
            return Err(EnvelopeError::GatewayNotTrusted);
        }
        let key = enrollment
            .validate()
            .map_err(|_| EnvelopeError::InvalidKeySignature)?;
        key.verify(
            &Self::signed_bytes(&self.gateway, self.key_epoch, &self.x25519_public),
            &Signature::from_bytes(&self.signature),
        )
        .map_err(|_| EnvelopeError::InvalidKeySignature)
    }
}

/// The current encryption key for each gateway, as known to a sender.
#[derive(Debug, Clone, Default)]
pub struct GatewayKeyring {
    keys: BTreeMap<NodeId, GatewayEncryptionKey>,
}

impl GatewayKeyring {
    pub fn accept(
        &mut self,
        key: GatewayEncryptionKey,
        membership: &MembershipRegistry,
    ) -> Result<(), EnvelopeError> {
        key.verify(membership)?;
        if let Some(existing) = self.keys.get(&key.gateway) {
            if *existing == key {
                return Ok(());
            }
            if key.key_epoch <= existing.key_epoch {
                return Err(EnvelopeError::StaleGatewayKey {
                    current: existing.key_epoch,
                    received: key.key_epoch,
                });
            }
        }
        self.keys.insert(key.gateway, key);
        Ok(())
    }

    /// The gateway's key, only while the gateway is still trusted. A gateway
    /// demoted by a later checkpoint stops receiving new envelopes.
    pub fn key_for(
        &self,
        gateway: &NodeId,
        membership: &MembershipRegistry,
    ) -> Result<&GatewayEncryptionKey, EnvelopeError> {
        if !membership.is_trusted(gateway) {
            return Err(EnvelopeError::GatewayNotTrusted);
        }
        self.keys.get(gateway).ok_or(EnvelopeError::GatewayNotEnrolled)
    }

    /// Iterate over the currently accepted public gateway keys.
    ///
    /// This exposes only signed public-key records; gateway private secrets
    /// are never stored in or returned by the keyring.
    pub fn all_keys(&self) -> impl Iterator<Item = &GatewayEncryptionKey> {
        self.keys.values()
    }
}

// ===================================================================
// Sealing to one gateway
// ===================================================================

const SEAL_DOMAIN: &[u8] = b"VENICE/POP/SEAL/v1\0";
pub const SEAL_VERSION: u8 = 1;
/// version (1) + ephemeral public key (32) + Poly1305 tag (16).
pub const SEAL_OVERHEAD: usize = 1 + 32 + 16;

/// Every envelope uses a fresh ephemeral key, so every derived AEAD key is
/// used exactly once and a fixed nonce is safe. Not sending a nonce saves
/// 12 bytes on air.
const SINGLE_USE_NONCE: [u8; 12] = [0; 12];

fn derive_key(shared: &[u8; 32], ephemeral_public: &[u8; 32], gateway_public: &[u8; 32]) -> [u8; 32] {
    let mut info = Vec::with_capacity(SEAL_DOMAIN.len() + 64);
    info.extend_from_slice(SEAL_DOMAIN);
    info.extend_from_slice(ephemeral_public);
    info.extend_from_slice(gateway_public);
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(None, shared)
        .expand(&info, &mut key)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}

/// Encrypt `plaintext` so only `gateway` can read it.
///
/// `aad` is authenticated but not encrypted. Put the routing header in it,
/// including the destination gateway's NodeId, so a relay cannot re-address
/// the envelope without the gateway noticing.
pub fn seal_to_gateway(
    plaintext: &[u8],
    aad: &[u8],
    gateway: &GatewayEncryptionKey,
) -> Result<Vec<u8>, EnvelopeError> {
    let ephemeral = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_public = PublicKey::from(&ephemeral).to_bytes();
    let shared = ephemeral.diffie_hellman(&PublicKey::from(gateway.x25519_public));
    if !shared.was_contributory() {
        return Err(EnvelopeError::InvalidGatewayKey);
    }
    let key = derive_key(shared.as_bytes(), &ephemeral_public, &gateway.x25519_public);
    let cipher =
        ChaCha20Poly1305::new_from_slice(&key).map_err(|_| EnvelopeError::EncryptionFailed)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&SINGLE_USE_NONCE),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| EnvelopeError::EncryptionFailed)?;
    let mut out = Vec::with_capacity(1 + 32 + ciphertext.len());
    out.push(SEAL_VERSION);
    out.extend_from_slice(&ephemeral_public);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Run on the gateway with its X25519 secret.
pub fn open_at_gateway(
    sealed: &[u8],
    aad: &[u8],
    gateway_secret: &StaticSecret,
) -> Result<Vec<u8>, EnvelopeError> {
    if sealed.len() < SEAL_OVERHEAD {
        return Err(EnvelopeError::DecryptionFailed);
    }
    if sealed[0] != SEAL_VERSION {
        return Err(EnvelopeError::UnsupportedVersion(sealed[0]));
    }
    let ephemeral_public: [u8; 32] = sealed[1..33].try_into().expect("length checked");
    let shared = gateway_secret.diffie_hellman(&PublicKey::from(ephemeral_public));
    if !shared.was_contributory() {
        return Err(EnvelopeError::DecryptionFailed);
    }
    let gateway_public = PublicKey::from(gateway_secret).to_bytes();
    let key = derive_key(shared.as_bytes(), &ephemeral_public, &gateway_public);
    let cipher =
        ChaCha20Poly1305::new_from_slice(&key).map_err(|_| EnvelopeError::DecryptionFailed)?;
    cipher
        .decrypt(
            Nonce::from_slice(&SINGLE_USE_NONCE),
            Payload {
                msg: &sealed[33..],
                aad,
            },
        )
        .map_err(|_| EnvelopeError::DecryptionFailed)
}

// ===================================================================
// Radio shards
// ===================================================================

pub const SHARD_MAGIC: [u8; 2] = *b"VE";
pub const SHARD_VERSION: u8 = 1;
/// magic (2) + version (1) + index (1) + data shards (1) + total shards (1)
/// + envelope tag (8).
pub const SHARD_HEADER_LEN: usize = 14;
/// Largest raw LoRa payload is 255 bytes.
pub const MAX_SHARD_LEN: usize = 255 - SHARD_HEADER_LEN;
/// US915 SF8 (~125-byte payload): 122-byte frames.
pub const SF8_SHARD_LEN: usize = 108;
/// US915 SF7 (~222-byte payload): 218-byte frames.
pub const SF7_SHARD_LEN: usize = 204;
/// length prefix (4) + SHA-256 (32).
const FRAME_OVERHEAD: usize = 4 + 32;

/// Shard size for a given radio payload limit, after any outer mesh header.
pub fn shard_len_for(radio_payload_limit: usize, outer_header_len: usize) -> Option<usize> {
    radio_payload_limit
        .checked_sub(outer_header_len + SHARD_HEADER_LEN)
        .filter(|len| (1..=MAX_SHARD_LEN).contains(len))
}

/// Largest sealed envelope that fits in `data_shards` shards of `shard_len`.
pub fn max_envelope_len(data_shards: u8, shard_len: usize) -> usize {
    (data_shards as usize * shard_len).saturating_sub(FRAME_OVERHEAD)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadioShard {
    /// First 8 bytes of SHA-256(sealed envelope). Groups shards on receipt.
    pub tag: [u8; 8],
    pub index: u8,
    pub data_shards: u8,
    pub total_shards: u8,
    pub data: Vec<u8>,
}

fn params_valid(data_shards: u8, total_shards: u8, shard_len: usize) -> bool {
    data_shards >= 1 && total_shards > data_shards && (1..=MAX_SHARD_LEN).contains(&shard_len)
}

impl RadioShard {
    pub fn encode_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SHARD_HEADER_LEN + self.data.len());
        out.extend_from_slice(&SHARD_MAGIC);
        out.push(SHARD_VERSION);
        out.push(self.index);
        out.push(self.data_shards);
        out.push(self.total_shards);
        out.extend_from_slice(&self.tag);
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode_wire(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        if bytes.len() <= SHARD_HEADER_LEN || bytes[0..2] != SHARD_MAGIC {
            return Err(EnvelopeError::InvalidHeader);
        }
        if bytes[2] != SHARD_VERSION {
            return Err(EnvelopeError::UnsupportedVersion(bytes[2]));
        }
        let shard = Self {
            index: bytes[3],
            data_shards: bytes[4],
            total_shards: bytes[5],
            tag: bytes[6..14].try_into().expect("length checked"),
            data: bytes[SHARD_HEADER_LEN..].to_vec(),
        };
        if !params_valid(shard.data_shards, shard.total_shards, shard.data.len())
            || shard.index >= shard.total_shards
        {
            return Err(EnvelopeError::InvalidShardParameters);
        }
        Ok(shard)
    }
}

/// Split a sealed envelope into `data_shards + parity_shards` radio shards.
/// Any `data_shards` of them rebuild it.
pub fn shard_envelope(
    sealed: &[u8],
    data_shards: u8,
    parity_shards: u8,
    shard_len: usize,
) -> Result<Vec<RadioShard>, EnvelopeError> {
    let total = data_shards
        .checked_add(parity_shards)
        .ok_or(EnvelopeError::InvalidShardParameters)?;
    if !params_valid(data_shards, total, shard_len) {
        return Err(EnvelopeError::InvalidShardParameters);
    }
    let max = max_envelope_len(data_shards, shard_len);
    if sealed.len() > max {
        return Err(EnvelopeError::PayloadTooLarge {
            max,
            actual: sealed.len(),
        });
    }

    let digest = sha256(sealed);
    let k = data_shards as usize;
    let mut framed = Vec::with_capacity(k * shard_len);
    framed.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
    framed.extend_from_slice(sealed);
    framed.extend_from_slice(&digest);
    framed.resize(k * shard_len, 0);

    let mut shards: Vec<Vec<u8>> = framed.chunks_exact(shard_len).map(<[u8]>::to_vec).collect();
    shards.resize(total as usize, vec![0; shard_len]);
    ReedSolomon::new(k, parity_shards as usize)
        .and_then(|rs| rs.encode(&mut shards))
        .map_err(|_| EnvelopeError::InvalidShardParameters)?;

    let tag: [u8; 8] = digest[..8].try_into().expect("8 bytes");
    Ok(shards
        .into_iter()
        .enumerate()
        .map(|(index, data)| RadioShard {
            tag,
            index: index as u8,
            data_shards,
            total_shards: total,
            data,
        })
        .collect())
}

/// Different versions of the same index kept per envelope (a forger can
/// send its own shard for an index the honest sender also sent).
pub const MAX_CANDIDATES_PER_INDEX: usize = 2;
/// Different (k, n, length) groupings tried per envelope, largest first.
pub const MAX_PARAM_GROUPS: usize = 3;
/// Upper bound on Reed-Solomon decodes per parameter group per call, so a
/// flood of forged shards cannot make a relay spin.
pub const MAX_DECODE_ATTEMPTS: usize = 512;

type Params = (u8, u8, usize);

/// Rebuild the sealed envelope with tag `tag` from whatever shards arrived.
///
/// Forged shards are handled without trusting any single shard:
/// - Shards are grouped by their claimed (k, n, length). Groups are tried in
///   order of how many distinct indices they cover, so the honest sender's
///   parameters win unless a forger out-sends it.
/// - Within a group, k-subsets of shards (one per index) are decoded until
///   one passes the SHA-256 check and matches the tag. With k = 4, m = 2 and
///   one poisoned shard, that is at most 15 decodes.
pub fn reconstruct_envelope(tag: [u8; 8], shards: &[RadioShard]) -> Result<Vec<u8>, EnvelopeError> {
    let mut groups: BTreeMap<Params, BTreeMap<u8, Vec<&[u8]>>> = BTreeMap::new();
    for shard in shards {
        if shard.tag != tag
            || !params_valid(shard.data_shards, shard.total_shards, shard.data.len())
            || shard.index >= shard.total_shards
        {
            continue;
        }
        let candidates = groups
            .entry((shard.data_shards, shard.total_shards, shard.data.len()))
            .or_default()
            .entry(shard.index)
            .or_default();
        if candidates.len() < MAX_CANDIDATES_PER_INDEX
            && !candidates.iter().any(|c| *c == shard.data.as_slice())
        {
            candidates.push(&shard.data);
        }
    }

    // For the error message: the best coverage of any group.
    let best_coverage = groups
        .iter()
        .map(|((k, _, _), by_index)| (by_index.len(), *k as usize))
        .max()
        .unwrap_or((0, 1));

    // Only groups that could decode, most distinct indices first; ties
    // broken by params for determinism.
    let mut ordered: Vec<(Params, BTreeMap<u8, Vec<&[u8]>>)> = groups
        .into_iter()
        .filter(|((k, _, _), by_index)| by_index.len() >= *k as usize)
        .collect();
    if ordered.is_empty() {
        return Err(EnvelopeError::NotEnoughShards {
            have: best_coverage.0,
            need: best_coverage.1,
        });
    }
    ordered.sort_by(|(pa, a), (pb, b)| b.len().cmp(&a.len()).then(pa.cmp(pb)));

    for ((k, total, len), by_index) in ordered.into_iter().take(MAX_PARAM_GROUPS) {
        let need = k as usize;
        // Per group, so a flood of forged shards in one group cannot use up
        // the budget before the honest group is tried.
        let mut attempts = 0usize;
        let rs = match ReedSolomon::new(need, (total - k) as usize) {
            Ok(rs) => rs,
            Err(_) => continue,
        };
        let candidates: Vec<(u8, &[u8])> = by_index
            .iter()
            .flat_map(|(index, list)| list.iter().map(move |data| (*index, *data)))
            .collect();

        let mut pick: Vec<usize> = (0..need).collect();
        loop {
            let distinct = pick
                .windows(2)
                .all(|w| candidates[w[0]].0 != candidates[w[1]].0);
            if distinct {
                attempts += 1;
                if let Some(sealed) = try_decode(&rs, tag, need, total, len, &candidates, &pick) {
                    return Ok(sealed);
                }
                if attempts >= MAX_DECODE_ATTEMPTS {
                    break;
                }
            }
            if !next_combination(&mut pick, candidates.len()) {
                break;
            }
        }
    }
    Err(EnvelopeError::NoValidSubset)
}

/// Candidates are ordered by index, so in a sorted pick equal indices sit
/// next to each other; the caller's `windows(2)` check relies on that.
fn try_decode(
    rs: &ReedSolomon,
    tag: [u8; 8],
    k: usize,
    total: u8,
    len: usize,
    candidates: &[(u8, &[u8])],
    pick: &[usize],
) -> Option<Vec<u8>> {
    let mut slots: Vec<Option<Vec<u8>>> = vec![None; total as usize];
    for &i in pick {
        let (index, data) = candidates[i];
        slots[index as usize] = Some(data.to_vec());
    }
    rs.reconstruct_data(&mut slots).ok()?;

    let mut framed = Vec::with_capacity(k * len);
    for slot in slots.iter().take(k) {
        framed.extend_from_slice(slot.as_ref()?);
    }
    let sealed_len = u32::from_be_bytes(framed.get(..4)?.try_into().ok()?) as usize;
    let end = 4usize.checked_add(sealed_len)?.checked_add(32)?;
    if end > framed.len() {
        return None;
    }
    let sealed = &framed[4..4 + sealed_len];
    let digest = sha256(sealed);
    if digest[..] != framed[4 + sealed_len..end] || digest[..8] != tag {
        return None;
    }
    Some(sealed.to_vec())
}

/// Advance `pick` (sorted indices into 0..n) to the next k-combination.
fn next_combination(pick: &mut [usize], n: usize) -> bool {
    let k = pick.len();
    for i in (0..k).rev() {
        if pick[i] < n - k + i {
            pick[i] += 1;
            for j in i + 1..k {
                pick[j] = pick[j - 1] + 1;
            }
            return true;
        }
    }
    false
}

/// Buffers shards per envelope with fixed memory limits, and returns each
/// envelope once enough good shards have arrived.
#[derive(Debug)]
pub struct Reassembler {
    pending: BTreeMap<[u8; 8], Vec<RadioShard>>,
    order: VecDeque<[u8; 8]>,
    done: VecDeque<[u8; 8]>,
    max_envelopes: usize,
    max_shards_per_envelope: usize,
}

impl Reassembler {
    pub fn new(max_envelopes: usize, max_shards_per_envelope: usize) -> Self {
        Self {
            pending: BTreeMap::new(),
            order: VecDeque::new(),
            done: VecDeque::new(),
            max_envelopes,
            max_shards_per_envelope,
        }
    }

    /// Add a shard. Returns `Some(sealed)` the first time its envelope can
    /// be rebuilt; later shards for that envelope are ignored.
    pub fn insert(&mut self, shard: RadioShard) -> Option<Vec<u8>> {
        let tag = shard.tag;
        if self.done.contains(&tag) {
            return None;
        }
        if !self.pending.contains_key(&tag) {
            if self.order.len() >= self.max_envelopes {
                if let Some(oldest) = self.order.pop_front() {
                    self.pending.remove(&oldest);
                }
            }
            self.order.push_back(tag);
        }
        let buffered = self.pending.entry(tag).or_default();
        if buffered.len() >= self.max_shards_per_envelope {
            return None;
        }
        buffered.push(shard);
        // Returns NotEnoughShards cheaply until some group has k indices.
        let sealed = reconstruct_envelope(tag, buffered).ok()?;
        self.pending.remove(&tag);
        self.order.retain(|t| *t != tag);
        self.done.push_back(tag);
        if self.done.len() > self.max_envelopes {
            self.done.pop_front();
        }
        Some(sealed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Enrollment;

    struct Net {
        membership: MembershipRegistry,
        gateway_id: NodeId,
        gateway_identity: SigningKey,
        gateway_secret: StaticSecret,
    }

    fn net() -> Net {
        let identity = SigningKey::from_bytes(&[60; 32]);
        let enrollment = Enrollment::from_public_key(identity.verifying_key().to_bytes());
        let mut membership = MembershipRegistry::default();
        membership.enroll(enrollment).unwrap();
        membership.mark_trusted(enrollment.node_id).unwrap();
        Net {
            membership,
            gateway_id: enrollment.node_id,
            gateway_identity: identity,
            gateway_secret: StaticSecret::from([61; 32]),
        }
    }

    impl Net {
        fn key(&self, epoch: u32) -> GatewayEncryptionKey {
            GatewayEncryptionKey::issue(
                self.gateway_id,
                epoch,
                &self.gateway_secret,
                &self.gateway_identity,
            )
        }
    }

    // ---- Gateway keys ----

    #[test]
    fn gateway_key_must_be_signed_by_a_trusted_gateway() {
        let n = net();
        let mut ring = GatewayKeyring::default();
        ring.accept(n.key(1), &n.membership).unwrap();

        let mut forged = n.key(2);
        forged.x25519_public = [9; 32];
        assert_eq!(
            ring.accept(forged, &n.membership),
            Err(EnvelopeError::InvalidKeySignature)
        );

        let mut demoted = n.membership.clone();
        demoted.revoke_trusted(&n.gateway_id);
        assert_eq!(
            ring.accept(n.key(3), &demoted),
            Err(EnvelopeError::GatewayNotTrusted)
        );
        assert_eq!(
            ring.key_for(&n.gateway_id, &demoted),
            Err(EnvelopeError::GatewayNotTrusted)
        );
    }

    #[test]
    fn gateway_key_rotation_only_moves_forward() {
        let n = net();
        let mut ring = GatewayKeyring::default();
        ring.accept(n.key(2), &n.membership).unwrap();
        ring.accept(n.key(2), &n.membership).unwrap(); // same key again is fine
        assert_eq!(
            ring.accept(n.key(1), &n.membership),
            Err(EnvelopeError::StaleGatewayKey {
                current: 2,
                received: 1
            })
        );
        ring.accept(n.key(3), &n.membership).unwrap();
        assert_eq!(ring.key_for(&n.gateway_id, &n.membership).unwrap().key_epoch, 3);

        let public_keys: Vec<_> = ring.all_keys().collect();
        assert_eq!(public_keys.len(), 1);
        assert_eq!(public_keys[0].gateway, n.gateway_id);
        assert_eq!(public_keys[0].key_epoch, 3);
    }

    // ---- Sealing ----

    #[test]
    fn seal_round_trip_with_49_bytes_overhead() {
        let n = net();
        let msg = b"water level 2.4m at relay 7";
        let sealed = seal_to_gateway(msg, b"route:gw1", &n.key(1)).unwrap();
        assert_eq!(sealed.len(), msg.len() + SEAL_OVERHEAD);
        assert_eq!(SEAL_OVERHEAD, 49);
        assert_eq!(
            open_at_gateway(&sealed, b"route:gw1", &n.gateway_secret).unwrap(),
            msg
        );
    }

    #[test]
    fn seal_rejects_tampering_wrong_aad_and_wrong_gateway() {
        let n = net();
        let sealed = seal_to_gateway(b"hello", b"route:gw1", &n.key(1)).unwrap();
        assert_eq!(
            open_at_gateway(&sealed, b"route:gw2", &n.gateway_secret),
            Err(EnvelopeError::DecryptionFailed)
        );
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            open_at_gateway(&tampered, b"route:gw1", &n.gateway_secret),
            Err(EnvelopeError::DecryptionFailed)
        );
        assert_eq!(
            open_at_gateway(&sealed, b"route:gw1", &StaticSecret::from([62; 32])),
            Err(EnvelopeError::DecryptionFailed)
        );
        let mut v2 = sealed;
        v2[0] = 2;
        assert_eq!(
            open_at_gateway(&v2, b"route:gw1", &n.gateway_secret),
            Err(EnvelopeError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn two_seals_of_the_same_message_differ() {
        let n = net();
        let a = seal_to_gateway(b"same", b"", &n.key(1)).unwrap();
        let b = seal_to_gateway(b"same", b"", &n.key(1)).unwrap();
        assert_ne!(a, b, "fresh ephemeral key per envelope");
    }

    // ---- Framing ----

    fn sealed_bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 + 3) as u8).collect()
    }

    #[test]
    fn sf8_shards_fit_in_122_bytes() {
        let shards = shard_envelope(&sealed_bytes(300), 4, 2, SF8_SHARD_LEN).unwrap();
        assert_eq!(shards.len(), 6);
        for s in &shards {
            let wire = s.encode_wire();
            assert_eq!(wire.len(), 122);
            assert_eq!(RadioShard::decode_wire(&wire).unwrap(), *s);
        }
        assert_eq!(shard_len_for(125, 3), Some(SF8_SHARD_LEN));
        assert_eq!(shard_len_for(222, 4), Some(SF7_SHARD_LEN));
    }

    #[test]
    fn any_k_of_n_shards_rebuild_the_envelope() {
        let sealed = sealed_bytes(377);
        let shards = shard_envelope(&sealed, 4, 2, SF8_SHARD_LEN).unwrap();
        let tag = shards[0].tag;
        for a in 0..6 {
            for b in a + 1..6 {
                let kept: Vec<_> = shards
                    .iter()
                    .filter(|s| s.index != a && s.index != b)
                    .cloned()
                    .collect();
                assert_eq!(reconstruct_envelope(tag, &kept).unwrap(), sealed, "lost {a},{b}");
            }
        }
    }

    #[test]
    fn length_prefix_keeps_trailing_zeros_and_rejects_oversize() {
        let mut sealed = sealed_bytes(50);
        sealed.extend_from_slice(&[0, 0, 0]);
        let shards = shard_envelope(&sealed, 2, 1, SF8_SHARD_LEN).unwrap();
        assert_eq!(reconstruct_envelope(shards[0].tag, &shards).unwrap(), sealed);

        let max = max_envelope_len(2, SF8_SHARD_LEN);
        assert_eq!(
            shard_envelope(&sealed_bytes(max + 1), 2, 1, SF8_SHARD_LEN),
            Err(EnvelopeError::PayloadTooLarge {
                max,
                actual: max + 1
            })
        );
        assert_eq!(
            shard_envelope(&sealed, 2, 0, SF8_SHARD_LEN),
            Err(EnvelopeError::InvalidShardParameters)
        );
        assert_eq!(
            shard_envelope(&sealed, 2, 1, 0),
            Err(EnvelopeError::InvalidShardParameters)
        );
    }

    #[test]
    fn poisoned_shard_is_routed_around() {
        let sealed = sealed_bytes(380);
        let shards = shard_envelope(&sealed, 4, 2, SF8_SHARD_LEN).unwrap();
        let tag = shards[0].tag;
        let mut poison = shards[1].clone();
        poison.data = vec![0xAA; SF8_SHARD_LEN];
        // Poison arrives first and takes index 1's slot; the real index 1 is lost.
        let mut received = vec![poison];
        received.extend(shards.iter().filter(|s| s.index != 1).cloned());
        assert_eq!(reconstruct_envelope(tag, &received).unwrap(), sealed);
    }

    #[test]
    fn poison_at_the_same_index_as_a_real_shard_is_tolerated() {
        let sealed = sealed_bytes(380);
        let shards = shard_envelope(&sealed, 4, 2, SF8_SHARD_LEN).unwrap();
        let tag = shards[0].tag;
        let mut received = Vec::new();
        for index in [0u8, 2] {
            let mut p = shards[index as usize].clone();
            p.data = vec![index; SF8_SHARD_LEN];
            received.push(p);
        }
        received.extend(shards.iter().cloned());
        assert_eq!(reconstruct_envelope(tag, &received).unwrap(), sealed);
    }

    #[test]
    fn forged_first_shard_with_other_params_is_ignored() {
        let sealed = sealed_bytes(170);
        let shards = shard_envelope(&sealed, 2, 2, SF8_SHARD_LEN).unwrap();
        let tag = shards[0].tag;
        let forged = RadioShard {
            tag,
            index: 0,
            data_shards: 1,
            total_shards: 2,
            data: vec![1; 50],
        };
        let mut received = vec![forged];
        received.extend(shards.iter().skip(1).cloned());
        assert_eq!(reconstruct_envelope(tag, &received).unwrap(), sealed);
    }

    #[test]
    fn too_few_or_all_junk_shards_fail_cleanly() {
        let sealed = sealed_bytes(380);
        let shards = shard_envelope(&sealed, 4, 2, SF8_SHARD_LEN).unwrap();
        let tag = shards[0].tag;
        assert_eq!(
            reconstruct_envelope(tag, &shards[..3]),
            Err(EnvelopeError::NotEnoughShards { have: 3, need: 4 })
        );
        let junk: Vec<_> = shards
            .iter()
            .map(|s| RadioShard {
                data: vec![s.index; SF8_SHARD_LEN],
                ..s.clone()
            })
            .collect();
        assert_eq!(reconstruct_envelope(tag, &junk), Err(EnvelopeError::NoValidSubset));
    }

    #[test]
    fn decode_wire_rejects_bad_headers() {
        let shard = shard_envelope(&sealed_bytes(10), 1, 1, 60).unwrap().remove(0);
        let wire = shard.encode_wire();
        let mut bad = wire.clone();
        bad[0] = b'X';
        assert_eq!(RadioShard::decode_wire(&bad), Err(EnvelopeError::InvalidHeader));
        let mut bad = wire.clone();
        bad[3] = 9; // index past total
        assert_eq!(
            RadioShard::decode_wire(&bad),
            Err(EnvelopeError::InvalidShardParameters)
        );
        assert_eq!(
            RadioShard::decode_wire(&wire[..SHARD_HEADER_LEN]),
            Err(EnvelopeError::InvalidHeader)
        );
    }

    #[test]
    fn reassembler_returns_each_envelope_once_despite_poison() {
        let sealed = sealed_bytes(300);
        let shards = shard_envelope(&sealed, 4, 2, SF8_SHARD_LEN).unwrap();
        let mut r = Reassembler::new(8, 16);
        let mut poison = shards[0].clone();
        poison.data = vec![0x55; SF8_SHARD_LEN];
        assert_eq!(r.insert(poison), None);
        let mut out = Vec::new();
        for s in shards.iter().skip(1) {
            if let Some(e) = r.insert(s.clone()) {
                out.push(e);
            }
        }
        assert_eq!(out, vec![sealed]);
        assert_eq!(r.insert(shards[0].clone()), None, "already delivered");
    }

    #[test]
    fn reassembler_memory_is_bounded() {
        let mut r = Reassembler::new(2, 3);
        for n in 0..5u8 {
            let shards = shard_envelope(&sealed_bytes(100 + n as usize), 4, 2, SF8_SHARD_LEN).unwrap();
            r.insert(shards[0].clone());
        }
        assert_eq!(r.pending.len(), 2);
    }

    // ---- End to end ----

    #[test]
    fn seal_shard_lose_two_reassemble_open() {
        let n = net();
        let key = n.key(1);
        let msg = vec![b'x'; 250];
        let sealed = seal_to_gateway(&msg, b"route:gw1", &key).unwrap();
        let shards = shard_envelope(&sealed, 4, 2, SF8_SHARD_LEN).unwrap();
        let mut r = Reassembler::new(8, 16);
        let mut delivered = None;
        for s in shards.into_iter().filter(|s| s.index != 0 && s.index != 3) {
            let wire = s.encode_wire();
            if let Some(e) = r.insert(RadioShard::decode_wire(&wire).unwrap()) {
                delivered = Some(e);
            }
        }
        let opened = open_at_gateway(&delivered.unwrap(), b"route:gw1", &n.gateway_secret).unwrap();
        assert_eq!(opened, msg);
    }
}
