//! Mutual-authenticated ephemeral X25519 service sessions.
use crate::{node_id_from_ed25519_public_key, Enrollment, MembershipRegistry, NodeId};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::fmt;
use x25519_dalek::{PublicKey, StaticSecret};

const H: &[u8]=b"VENICE/SERVICE-SESSION/HELLO/v1\0";
const R: &[u8]=b"VENICE/SERVICE-SESSION/REPLY/v1\0";
const F: &[u8]=b"VENICE/SERVICE-SESSION/FINISH/v1\0";
const K: &[u8]=b"VENICE/SERVICE-SESSION/KEYS/v1\0";
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum SessionError{UnexpectedPeer,NotEnrolled,InvalidEnrollment,InvalidSignature,InvalidKey,InvalidState,Replay,ReplayCapacity}
impl fmt::Display for SessionError{fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{write!(f,"{self:?}")}}
impl std::error::Error for SessionError{}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct SessionHello{pub initiator:NodeId,pub expected_responder:NodeId,pub ephemeral_public:[u8;32],pub nonce:[u8;32],pub signature:[u8;64]}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct SessionReply{pub responder:NodeId,pub initiator:NodeId,pub initiator_nonce:[u8;32],pub responder_nonce:[u8;32],pub ephemeral_public:[u8;32],pub signature:[u8;64]}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct SessionFinish{pub initiator:NodeId,pub session_id:[u8;32],pub signature:[u8;64]}
/// Keep session key material in memory only; never serialize or log it.
pub struct SessionKeys{sid:[u8;32],i2r:[u8;32],r2i:[u8;32],initiator:bool}
impl SessionKeys{
 pub fn session_id(&self)->&[u8;32]{&self.sid}
 pub fn send_key(&self)->&[u8;32]{if self.initiator{&self.i2r}else{&self.r2i}}
 pub fn receive_key(&self)->&[u8;32]{if self.initiator{&self.r2i}else{&self.i2r}}
}
pub struct InitiatorPending{hello:SessionHello,secret:StaticSecret}
pub struct ResponderPending{hello:SessionHello,reply:SessionReply,secret:StaticSecret}

/// Bounded in-memory replay guard for responder handshake hellos.
/// The runtime must serialize calls to `respond` and persist replay state if
/// replay across process restart is in scope.
pub struct HandshakeReplayGuard {
    seen: std::collections::BTreeMap<(NodeId, [u8; 32]), u64>,
    ttl_ms: u64,
    capacity: usize,
}
impl Default for HandshakeReplayGuard {
    fn default() -> Self {
        Self { seen: std::collections::BTreeMap::new(), ttl_ms: 120_000, capacity: 4096 }
    }
}
impl HandshakeReplayGuard {
    pub fn with_limits(ttl_ms: u64, capacity: usize) -> Self {
        Self { seen: std::collections::BTreeMap::new(), ttl_ms: ttl_ms.max(1), capacity: capacity.max(1) }
    }
    fn accept_once(&mut self, initiator: NodeId, nonce: [u8; 32], now_ms: u64) -> Result<(), SessionError> {
        self.seen.retain(|_, expires| *expires > now_ms);
        let key = (initiator, nonce);
        if self.seen.contains_key(&key) { return Err(SessionError::Replay); }
        if self.seen.len() >= self.capacity { return Err(SessionError::ReplayCapacity); }
        self.seen.insert(key, now_ms.saturating_add(self.ttl_ms));
        Ok(())
    }
}
fn id(k:&SigningKey)->NodeId{node_id_from_ed25519_public_key(&k.verifying_key().to_bytes())}
fn hello_bytes(a:&NodeId,b:&NodeId,e:&[u8;32],n:&[u8;32])->Vec<u8>{let mut v=H.to_vec();v.extend_from_slice(a);v.extend_from_slice(b);v.extend_from_slice(e);v.extend_from_slice(n);v}
fn reply_bytes(h:&SessionHello,b:&NodeId,n:&[u8;32],e:&[u8;32])->Vec<u8>{let mut v=hello_bytes(&h.initiator,&h.expected_responder,&h.ephemeral_public,&h.nonce);v.extend_from_slice(R);v.extend_from_slice(b);v.extend_from_slice(&h.initiator);v.extend_from_slice(&h.nonce);v.extend_from_slice(n);v.extend_from_slice(e);v}
fn transcript(h:&SessionHello,r:&SessionReply)->Vec<u8>{let mut v=hello_bytes(&h.initiator,&h.expected_responder,&h.ephemeral_public,&h.nonce);v.extend_from_slice(&h.signature);v.extend_from_slice(&reply_bytes(h,&r.responder,&r.responder_nonce,&r.ephemeral_public));v.extend_from_slice(&r.signature);v}
fn verify(e:&Enrollment,b:&[u8],s:&[u8;64])->Result<(),SessionError>{let k:VerifyingKey=e.validate().map_err(|_|SessionError::InvalidEnrollment)?;k.verify(b,&Signature::from_bytes(s)).map_err(|_|SessionError::InvalidSignature)}
fn derive(shared:&[u8;32],h:&SessionHello,r:&SessionReply,initiator:bool)->Result<SessionKeys,SessionError>{
 let hash:[u8;32]=Sha256::digest(transcript(h,r)).into();let mut info=K.to_vec();info.extend_from_slice(&hash);
 let hk=Hkdf::<Sha256>::new(Some(&hash),shared);let mut m=[0u8;96];hk.expand(&info,&mut m).map_err(|_|SessionError::InvalidKey)?;
 let(mut sid,mut i2r,mut r2i)=([0;32],[0;32],[0;32]);sid.copy_from_slice(&m[..32]);i2r.copy_from_slice(&m[32..64]);r2i.copy_from_slice(&m[64..]);m.fill(0);
 Ok(SessionKeys{sid,i2r,r2i,initiator})
}
/// Begin with a specific peer identity learned from discovery.
pub fn initiate(identity:&SigningKey,expected:NodeId)->(InitiatorPending,SessionHello){
 let a=id(identity);let secret=StaticSecret::random_from_rng(OsRng);let eph=PublicKey::from(&secret).to_bytes();let mut nonce=[0;32];OsRng.fill_bytes(&mut nonce);
 let bytes=hello_bytes(&a,&expected,&eph,&nonce);let h=SessionHello{initiator:a,expected_responder:expected,ephemeral_public:eph,nonce,signature:identity.sign(&bytes).to_bytes()};
 (InitiatorPending{hello:h.clone(),secret},h)
}
/// Verify the initiator's enrolled identity before returning a signed challenge.
pub fn respond(identity:&SigningKey,members:&MembershipRegistry,replay:&mut HandshakeReplayGuard,now_ms:u64,h:&SessionHello)->Result<(ResponderPending,SessionReply),SessionError>{
 let b=id(identity);if h.expected_responder!=b{return Err(SessionError::UnexpectedPeer)}
 let e=members.get(&h.initiator).ok_or(SessionError::NotEnrolled)?;verify(e,&hello_bytes(&h.initiator,&h.expected_responder,&h.ephemeral_public,&h.nonce),&h.signature)?;
 replay.accept_once(h.initiator,h.nonce,now_ms)?;
 let secret=StaticSecret::random_from_rng(OsRng);let eph=PublicKey::from(&secret).to_bytes();let mut nonce=[0;32];OsRng.fill_bytes(&mut nonce);
 let bytes=reply_bytes(h,&b,&nonce,&eph);let r=SessionReply{responder:b,initiator:h.initiator,initiator_nonce:h.nonce,responder_nonce:nonce,ephemeral_public:eph,signature:identity.sign(&bytes).to_bytes()};
 Ok((ResponderPending{hello:h.clone(),reply:r.clone(),secret},r))
}
impl InitiatorPending{
 /// Verify responder enrollment, derive directional keys, and sign final confirmation.
 pub fn finish(self,identity:&SigningKey,members:&MembershipRegistry,r:&SessionReply)->Result<(SessionKeys,SessionFinish),SessionError>{
  if id(identity)!=self.hello.initiator||r.initiator!=self.hello.initiator||r.responder!=self.hello.expected_responder||r.initiator_nonce!=self.hello.nonce{return Err(SessionError::InvalidState)}
  let e=members.get(&r.responder).ok_or(SessionError::NotEnrolled)?;verify(e,&reply_bytes(&self.hello,&r.responder,&r.responder_nonce,&r.ephemeral_public),&r.signature)?;
  let shared=self.secret.diffie_hellman(&PublicKey::from(r.ephemeral_public));if !shared.was_contributory(){return Err(SessionError::InvalidKey)}
  let keys=derive(shared.as_bytes(),&self.hello,r,true)?;let mut bytes=F.to_vec();bytes.extend_from_slice(&transcript(&self.hello,r));bytes.extend_from_slice(&keys.sid);
  let finish=SessionFinish{initiator:self.hello.initiator,session_id:keys.sid,signature:identity.sign(&bytes).to_bytes()};Ok((keys,finish))
 }
}
impl ResponderPending{
 /// Accept only a valid transcript confirmation from the enrolled initiator.
 pub fn complete(self,members:&MembershipRegistry,f:&SessionFinish)->Result<SessionKeys,SessionError>{
  if f.initiator!=self.hello.initiator{return Err(SessionError::InvalidState)}
  let e=members.get(&f.initiator).ok_or(SessionError::NotEnrolled)?;let shared=self.secret.diffie_hellman(&PublicKey::from(self.hello.ephemeral_public));
  if !shared.was_contributory(){return Err(SessionError::InvalidKey)}
  let keys=derive(shared.as_bytes(),&self.hello,&self.reply,false)?;if f.session_id!=keys.sid{return Err(SessionError::InvalidState)}
  let mut bytes=F.to_vec();bytes.extend_from_slice(&transcript(&self.hello,&self.reply));bytes.extend_from_slice(&keys.sid);verify(e,&bytes,&f.signature)?;Ok(keys)
 }
}
#[cfg(test)] mod tests {
    use super::*;

    fn fixture() -> (SigningKey, SigningKey, MembershipRegistry) {
        let a = SigningKey::from_bytes(&[21; 32]);
        let b = SigningKey::from_bytes(&[22; 32]);
        let mut members = MembershipRegistry::default();
        members.enroll(Enrollment::from_public_key(a.verifying_key().to_bytes())).unwrap();
        members.enroll(Enrollment::from_public_key(b.verifying_key().to_bytes())).unwrap();
        (a, b, members)
    }

    #[test]
    fn mutual_handshake_derives_matching_directional_keys() {
        let (a, b, members) = fixture();
        let (pending, hello) = initiate(&a, id(&b));
        let mut replay = HandshakeReplayGuard::default();
        let (responder, reply) = respond(&b, &members, &mut replay, 1, &hello).unwrap();
        let (initiator_keys, finish) = pending.finish(&a, &members, &reply).unwrap();
        let responder_keys = responder.complete(&members, &finish).unwrap();
        assert_eq!(initiator_keys.session_id(), responder_keys.session_id());
        assert_eq!(initiator_keys.send_key(), responder_keys.receive_key());
        assert_eq!(initiator_keys.receive_key(), responder_keys.send_key());
    }

    #[test]
    fn rejects_unknown_initiator() {
        let (a, b, _) = fixture();
        let (_, hello) = initiate(&a, id(&b));
        assert_eq!(
            respond(&b, &MembershipRegistry::default(), &mut HandshakeReplayGuard::default(), 1, &hello).err(),
            Some(SessionError::NotEnrolled)
        );
    }

    #[test]
    fn rejects_wrong_responder() {
        let (a, b, _) = fixture();
        let (_, hello) = initiate(&a, id(&a));
        assert_eq!(
            respond(&b, &MembershipRegistry::default(), &mut HandshakeReplayGuard::default(), 1, &hello).err(),
            Some(SessionError::UnexpectedPeer)
        );
    }

    #[test]
    fn rejects_tampered_reply() {
        let (a, b, members) = fixture();
        let (pending, hello) = initiate(&a, id(&b));
        let (_, mut reply) = respond(&b, &members, &mut HandshakeReplayGuard::default(), 1, &hello).unwrap();
        reply.ephemeral_public[0] ^= 1;
        assert_eq!(pending.finish(&a, &members, &reply).err(), Some(SessionError::InvalidSignature));
    }

    #[test]
    fn rejects_finish_from_wrong_identity() {
        let (a, b, members) = fixture();
        let (pending, hello) = initiate(&a, id(&b));
        let (responder, reply) = respond(&b, &members, &mut HandshakeReplayGuard::default(), 1, &hello).unwrap();
        let (_, mut finish) = pending.finish(&a, &members, &reply).unwrap();
        finish.initiator = id(&b);
        assert_eq!(responder.complete(&members, &finish).err(), Some(SessionError::InvalidState));
    }

    #[test]
    fn rejects_hello_signature_created_under_wrong_domain() {
        let (a, b, members) = fixture();
        let (_, mut hello) = initiate(&a, id(&b));
        let mut wrong_domain = hello_bytes(&hello.initiator, &hello.expected_responder, &hello.ephemeral_public, &hello.nonce);
        wrong_domain[0] ^= 1;
        hello.signature = a.sign(&wrong_domain).to_bytes();
        assert_eq!(
            respond(&b, &members, &mut HandshakeReplayGuard::default(), 1, &hello).err(),
            Some(SessionError::InvalidSignature)
        );
    }

    #[test]
    fn duplicate_handshake_hello_is_rejected() {
        let (a, b, members) = fixture();
        let (_, hello) = initiate(&a, id(&b));
        let mut replay = HandshakeReplayGuard::default();
        assert!(respond(&b, &members, &mut replay, 1, &hello).is_ok());
        assert_eq!(respond(&b, &members, &mut replay, 2, &hello).err(), Some(SessionError::Replay));
    }

    #[test]
    fn replay_guard_expires_old_nonces_and_is_bounded() {
        let mut guard = HandshakeReplayGuard::with_limits(10, 1);
        assert!(guard.accept_once([1; 16], [2; 32], 0).is_ok());
        assert_eq!(guard.accept_once([1; 16], [2; 32], 1), Err(SessionError::Replay));
        assert_eq!(guard.accept_once([3; 16], [4; 32], 2), Err(SessionError::ReplayCapacity));
        assert!(guard.accept_once([3; 16], [4; 32], 10).is_ok());
    }
}
