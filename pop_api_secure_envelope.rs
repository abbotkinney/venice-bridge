//! End-to-end authenticated encryption for PoP API messages.
//! The PoP API codec is framing only. This independent envelope provides
//! recipient confidentiality, sender identity authentication, and integrity.
use crate::{Enrollment, MembershipRegistry, NodeId};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

const DOMAIN: &[u8] = b"VENICE/POP/API-E2E/v1\0";
const NONCE: [u8; 12] = [0; 12];
pub const VERSION: u8 = 1;
pub const FIXED_OVERHEAD: usize = 85 + 16 + 64;
pub const MAX_PLAINTEXT: usize = 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error { InvalidKey, InvalidKeyCertificate, RecipientMismatch, SenderNotEnrolled, InvalidSignature, InvalidEnvelope, DecryptionFailed, TooLarge, Replay, ReplayStoreUnavailable }
impl fmt::Display for Error { fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result { write!(f,"{self:?}") } }
impl std::error::Error for Error {}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct CertifiedKey { pub node_id:NodeId, pub epoch:u32, pub public:[u8;32], pub signature:[u8;64] }
impl CertifiedKey {
 fn bytes(node:&NodeId,epoch:u32,public:&[u8;32])->Vec<u8>{
  let mut v=Vec::with_capacity(DOMAIN.len()+52);v.extend_from_slice(DOMAIN);v.extend_from_slice(b"KEY");
  v.extend_from_slice(node);v.extend_from_slice(&epoch.to_le_bytes());v.extend_from_slice(public);v
 }
 pub fn issue(node_id:NodeId,epoch:u32,public:[u8;32],identity:&SigningKey)->Result<Self,Error>{
  let derived=crate::node_id_from_ed25519_public_key(&identity.verifying_key().to_bytes());
  if derived!=node_id{return Err(Error::InvalidKeyCertificate)}
  let signature=identity.sign(&Self::bytes(&node_id,epoch,&public)).to_bytes();
  Ok(Self{node_id,epoch,public,signature})
 }
 pub fn verify(&self,enrollment:&Enrollment)->Result<(),Error>{
  if enrollment.node_id!=self.node_id{return Err(Error::InvalidKeyCertificate)}
  let key=enrollment.validate().map_err(|_|Error::InvalidKeyCertificate)?;
  key.verify(&Self::bytes(&self.node_id,self.epoch,&self.public),&Signature::from_bytes(&self.signature))
   .map_err(|_|Error::InvalidKeyCertificate)
 }
}

/// Store this private key in Android Keystore / OS secure storage, never in config.
pub struct DeviceKey { secret:StaticSecret, pub certificate:CertifiedKey }
impl DeviceKey {
 pub fn generate(identity:&SigningKey,epoch:u32)->Result<Self,Error>{
  let secret=StaticSecret::random_from_rng(OsRng);
  let public=PublicKey::from(&secret).to_bytes();
  let node=crate::node_id_from_ed25519_public_key(&identity.verifying_key().to_bytes());
  Ok(Self{secret,certificate:CertifiedKey::issue(node,epoch,public,identity)?})
 }
}

fn aad(sender:&NodeId,receiver:&NodeId,id:&[u8;16],ephemeral:&[u8;32],len:u32)->Vec<u8>{
 let mut v=Vec::with_capacity(DOMAIN.len()+1+16+16+16+32+4);
 v.extend_from_slice(DOMAIN);v.push(VERSION);v.extend_from_slice(sender);v.extend_from_slice(receiver);
 v.extend_from_slice(id);v.extend_from_slice(ephemeral);v.extend_from_slice(&len.to_le_bytes());v
}
fn derive(shared:&[u8;32],ephemeral:&[u8;32],recipient:&[u8;32],sender:&NodeId,receiver:&NodeId,id:&[u8;16])->[u8;32]{
 let mut info=Vec::with_capacity(DOMAIN.len()+96);info.extend_from_slice(DOMAIN);info.extend_from_slice(ephemeral);
 info.extend_from_slice(recipient);info.extend_from_slice(sender);info.extend_from_slice(receiver);info.extend_from_slice(id);
 let mut key=[0u8;32];Hkdf::<Sha256>::new(None,shared).expand(&info,&mut key).expect("fixed HKDF output");key
}

/// Wire: version | sender NodeId | recipient NodeId | random message ID |
/// ephemeral X25519 key | ciphertext length u32 LE | ciphertext+tag | signature.
pub fn seal(plaintext:&[u8],sender:&SigningKey,recipient:&CertifiedKey,recipient_enrollment:&Enrollment)->Result<Vec<u8>,Error>{
 if plaintext.len()>MAX_PLAINTEXT{return Err(Error::TooLarge)}
 recipient.verify(recipient_enrollment)?;
 let sender_id=crate::node_id_from_ed25519_public_key(&sender.verifying_key().to_bytes());
 let receiver=recipient.node_id;
 let ephemeral=EphemeralSecret::random_from_rng(OsRng);
 let ephemeral_public=PublicKey::from(&ephemeral).to_bytes();
 let shared=ephemeral.diffie_hellman(&PublicKey::from(recipient.public));
 if !shared.was_contributory(){return Err(Error::InvalidKey)}
 let mut id=[0u8;16];OsRng.fill_bytes(&mut id);
 let clen=u32::try_from(plaintext.len().checked_add(16).ok_or(Error::TooLarge)?).map_err(|_|Error::TooLarge)?;
 let associated=aad(&sender_id,&receiver,&id,&ephemeral_public,clen);
 let key=derive(shared.as_bytes(),&ephemeral_public,&recipient.public,&sender_id,&receiver,&id);
 let cipher=ChaCha20Poly1305::new_from_slice(&key).map_err(|_|Error::InvalidEnvelope)?;
 let ciphertext=cipher.encrypt(Nonce::from_slice(&NONCE),Payload{msg:plaintext,aad:&associated}).map_err(|_|Error::InvalidEnvelope)?;
 let mut signed=associated;signed.extend_from_slice(&ciphertext);
 let signature=sender.sign(&signed).to_bytes();
 let mut out=Vec::with_capacity(85+ciphertext.len()+64);
 out.push(VERSION);out.extend_from_slice(&sender_id);out.extend_from_slice(&receiver);out.extend_from_slice(&id);
 out.extend_from_slice(&ephemeral_public);out.extend_from_slice(&clen.to_le_bytes());out.extend_from_slice(&ciphertext);out.extend_from_slice(&signature);
 Ok(out)
}

/// Verify the enrolled sender signature before decrypting.
pub fn open(envelope:&[u8],recipient:&DeviceKey,membership:&MembershipRegistry)->Result<(NodeId,[u8;16],Vec<u8>),Error>{
 if envelope.len()<FIXED_OVERHEAD||envelope[0]!=VERSION{return Err(Error::InvalidEnvelope)}
 let sender:NodeId=envelope[1..17].try_into().map_err(|_|Error::InvalidEnvelope)?;
 let receiver:NodeId=envelope[17..33].try_into().map_err(|_|Error::InvalidEnvelope)?;
 let id:[u8;16]=envelope[33..49].try_into().map_err(|_|Error::InvalidEnvelope)?;
 let ephemeral:[u8;32]=envelope[49..81].try_into().map_err(|_|Error::InvalidEnvelope)?;
 let n=u32::from_le_bytes(envelope[81..85].try_into().map_err(|_|Error::InvalidEnvelope)?) as usize;
 if n<16||n>MAX_PLAINTEXT+16||85usize.checked_add(n).and_then(|v|v.checked_add(64))!=Some(envelope.len()){return Err(Error::InvalidEnvelope)}
 if receiver!=recipient.certificate.node_id{return Err(Error::RecipientMismatch)}
 let enrollment=membership.get(&sender).ok_or(Error::SenderNotEnrolled)?;
 let verifying=enrollment.validate().map_err(|_|Error::SenderNotEnrolled)?;
 let associated=aad(&sender,&receiver,&id,&ephemeral,u32::try_from(n).map_err(|_|Error::InvalidEnvelope)?);
 let mut signed=associated.clone();signed.extend_from_slice(&envelope[85..85+n]);
 let sigbytes:[u8;64]=envelope[85+n..].try_into().map_err(|_|Error::InvalidEnvelope)?;
 verifying.verify(&signed,&Signature::from_bytes(&sigbytes)).map_err(|_|Error::InvalidSignature)?;
 let shared=recipient.secret.diffie_hellman(&PublicKey::from(ephemeral));
 if !shared.was_contributory(){return Err(Error::DecryptionFailed)}
 let key=derive(shared.as_bytes(),&ephemeral,&recipient.certificate.public,&sender,&receiver,&id);
 let cipher=ChaCha20Poly1305::new_from_slice(&key).map_err(|_|Error::DecryptionFailed)?;
 let plaintext=cipher.decrypt(Nonce::from_slice(&NONCE),Payload{msg:&envelope[85..85+n],aad:&associated}).map_err(|_|Error::DecryptionFailed)?;
 Ok((sender,id,plaintext))
}

/// Authenticated membership/key-snapshot policy. Implementations must be
/// backed by a verified membership snapshot, never a discovery/locator list.
/// Epoch equality prevents silently accepting stale recipient encryption keys.
pub trait AuthenticatedKeyDirectory {
 fn current_encryption_key(&self,node: &NodeId)->Option<CertifiedKey>;
 fn is_revoked(&self,node: &NodeId)->bool;
 fn is_epoch_current(&self,node: &NodeId,epoch:u32)->bool;
}

/// Seal only to the recipient key currently authorized by the authenticated
/// membership/key directory. The directory must validate its snapshot before
/// exposing entries.
pub fn seal_authorized<D:AuthenticatedKeyDirectory>(
 plaintext:&[u8],sender:&SigningKey,recipient:&CertifiedKey,
 recipient_enrollment:&Enrollment,directory:&D
)->Result<Vec<u8>,Error>{
 if directory.is_revoked(&recipient.node_id)
  || !directory.is_epoch_current(&recipient.node_id,recipient.epoch)
  || directory.current_encryption_key(&recipient.node_id).as_ref()!=Some(recipient)
 { return Err(Error::InvalidKeyCertificate); }
 seal(plaintext,sender,recipient,recipient_enrollment)
}

/// Open only when both sender membership and recipient key epoch are current.
/// Use this entry point for application traffic; open is the lower-level
/// cryptographic primitive and does not enforce revocation/epoch policy.
pub fn open_authorized<D:AuthenticatedKeyDirectory>(
 envelope:&[u8],recipient:&DeviceKey,membership:&MembershipRegistry,directory:&D
)->Result<(NodeId,[u8;16],Vec<u8>),Error>{
 if directory.is_revoked(&recipient.certificate.node_id)
  || !directory.is_epoch_current(&recipient.certificate.node_id,recipient.certificate.epoch)
  || directory.current_encryption_key(&recipient.certificate.node_id).as_ref()!=Some(&recipient.certificate)
 { return Err(Error::InvalidKeyCertificate); }
 let opened=open(envelope,recipient,membership)?;
 if directory.is_revoked(&opened.0) { return Err(Error::SenderNotEnrolled); }
 Ok(opened)
}

/// Implementations must atomically claim (sender, message_id) and persist the
/// claim. Return Ok(false) for a duplicate; fail closed if durable storage fails.
pub trait ReplayStore {
 fn claim_once(&mut self,sender:NodeId,message_id:[u8;16])->Result<bool,Error>;
}

/// Verify, decrypt, and atomically claim a message before the caller performs
/// non-idempotent application effects. A durable ReplayStore is required in
/// production; this function does not itself make the application transaction atomic.
pub fn open_once<S:ReplayStore>(envelope:&[u8],recipient:&DeviceKey,membership:&MembershipRegistry,store:&mut S)->Result<(NodeId,[u8;16],Vec<u8>),Error>{
 let opened=open(envelope,recipient,membership)?;
 if !store.claim_once(opened.0,opened.1)? { return Err(Error::Replay); }
 Ok(opened)
}

/// Application transaction contract. Implementations MUST commit the replay
/// claim and application effect in one durable transaction. If either fails,
/// neither may become visible. Use this for non-idempotent commands.
pub trait MessageTransaction {
 fn commit_once(&mut self,sender:NodeId,message_id:[u8;16],plaintext:&[u8])->Result<(),Error>;
}

/// Authenticated, current-key, replay-safe processing with a transactional
/// application commit. The transaction implementation owns the atomic effect.
pub fn open_and_commit<D:AuthenticatedKeyDirectory,T:MessageTransaction>(
 envelope:&[u8],recipient:&DeviceKey,membership:&MembershipRegistry,
 directory:&D,transaction:&mut T
)->Result<(),Error>{
 let (sender,id,plaintext)=open_authorized(envelope,recipient,membership,directory)?;
 transaction.commit_once(sender,id,&plaintext)
}

/// Bounded in-memory test/development guard only; eviction means old IDs can
/// eventually be accepted again. Never use this as production replay storage.
pub struct ReplayGuard { cap:usize, seen:BTreeSet<(NodeId,[u8;16])>, order:VecDeque<(NodeId,[u8;16])> }
impl ReplayGuard {
 pub fn new(capacity:usize)->Self{Self{cap:capacity.max(1),seen:BTreeSet::new(),order:VecDeque::new()}}
 pub fn accept_once(&mut self,sender:NodeId,id:[u8;16])->Result<(),Error>{
  let key=(sender,id);
  if self.seen.contains(&key){return Err(Error::Replay)}
  self.seen.insert(key);self.order.push_back(key);
  while self.order.len()>self.cap{if let Some(old)=self.order.pop_front(){self.seen.remove(&old);}}
  Ok(())
 }
}
impl ReplayStore for ReplayGuard {
 fn claim_once(&mut self,sender:NodeId,id:[u8;16])->Result<bool,Error>{
  match self.accept_once(sender,id){Ok(())=>Ok(true),Err(Error::Replay)=>Ok(false),Err(e)=>Err(e)}
 }
}

/// Filesystem-backed replay store. A create_new file claim is atomic across
/// processes; a successful claim is fsynced before it is reported accepted.
/// Keep this directory private to the device identity and include it in backup
/// policy. For application-level exactly-once effects, commit the claim and
/// effect in one transactional database instead.
pub struct FileReplayStore { dir: PathBuf }
impl FileReplayStore {
 pub fn open(dir:&Path)->Result<Self,Error>{
  fs::create_dir_all(dir).map_err(|_|Error::ReplayStoreUnavailable)?;
  Ok(Self{dir:dir.to_path_buf()})
 }
 fn claim_path(&self,sender:NodeId,id:[u8;16])->PathBuf{
  let mut name=String::with_capacity(64);
  for b in sender { use std::fmt::Write as FmtWrite; let _=write!(&mut name,"{b:02x}"); }
  name.push('_');
  for b in id { use std::fmt::Write as FmtWrite; let _=write!(&mut name,"{b:02x}"); }
  self.dir.join(name)
 }
}
impl ReplayStore for FileReplayStore {
 fn claim_once(&mut self,sender:NodeId,id:[u8;16])->Result<bool,Error>{
  let path=self.claim_path(sender,id);
  let mut file=match OpenOptions::new().write(true).create_new(true).open(&path){
   Ok(file)=>file,
   Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>return Ok(false),
   Err(_)=>return Err(Error::ReplayStoreUnavailable),
  };
  if file.write_all(b"VENICE-REPLAY-v1").and_then(|_|file.sync_all()).is_err(){
   let _=fs::remove_file(&path);
   return Err(Error::ReplayStoreUnavailable);
  }
  // Persist the directory entry where the platform supports directory fsync.
  if let Ok(dir)=OpenOptions::new().read(true).open(&self.dir){if dir.sync_all().is_err(){return Err(Error::ReplayStoreUnavailable);}}
  Ok(true)
 }
}

#[cfg(test)]
mod tests {
 use super::*;
 use ed25519_dalek::SigningKey;
 #[test] fn key_certificate_cannot_be_issued_for_another_identity(){
  let a=SigningKey::from_bytes(&[8;32]);let b=SigningKey::from_bytes(&[9;32]);
  let node=crate::node_id_from_ed25519_public_key(&b.verifying_key().to_bytes());
  assert_eq!(CertifiedKey::issue(node,1,[7;32],&a),Err(Error::InvalidKeyCertificate));
 }
 #[test] fn file_replay_store_survives_restart_and_scopes_sender(){
  let dir=std::env::temp_dir().join(format!("venice_replay_{}",std::process::id()));
  let _=std::fs::remove_dir_all(&dir);
  let sender=[1u8;16];let other=[2u8;16];let id=[3u8;16];
  let mut store=FileReplayStore::open(&dir).unwrap();
  assert!(store.claim_once(sender,id).unwrap());
  assert!(!store.claim_once(sender,id).unwrap());
  assert!(store.claim_once(other,id).unwrap());
  drop(store);
  let mut reopened=FileReplayStore::open(&dir).unwrap();
  assert!(!reopened.claim_once(sender,id).unwrap());
  let _=std::fs::remove_dir_all(&dir);
 }
 struct TestDirectory { key:CertifiedKey, revoked:BTreeSet<NodeId>, epoch:u32 }
 impl AuthenticatedKeyDirectory for TestDirectory {
  fn current_encryption_key(&self,node:&NodeId)->Option<CertifiedKey>{if *node==self.key.node_id{Some(self.key.clone())}else{None}}
  fn is_revoked(&self,node:&NodeId)->bool{self.revoked.contains(node)}
  fn is_epoch_current(&self,node:&NodeId,epoch:u32)->bool{*node==self.key.node_id && epoch==self.epoch}
 }
 #[derive(Default)] struct TestTransaction { seen:BTreeSet<(NodeId,[u8;16])>, applied:Vec<Vec<u8>> }
 impl MessageTransaction for TestTransaction {
  fn commit_once(&mut self,sender:NodeId,id:[u8;16],plaintext:&[u8])->Result<(),Error>{
   if !self.seen.insert((sender,id)){return Err(Error::Replay)}
   self.applied.push(plaintext.to_vec());Ok(())
  }
 }
 fn secure_fixture()->(SigningKey,DeviceKey,Enrollment,MembershipRegistry,TestDirectory){
  let sender=SigningKey::from_bytes(&[13;32]);
  let recipient_identity=SigningKey::from_bytes(&[14;32]);
  let recipient=DeviceKey::generate(&recipient_identity,7).unwrap();
  let recipient_enrollment=Enrollment::from_public_key(recipient_identity.verifying_key().to_bytes());
  let mut members=MembershipRegistry::default();
  members.enroll(Enrollment::from_public_key(sender.verifying_key().to_bytes())).unwrap();
  members.enroll(recipient_enrollment).unwrap();
  let directory=TestDirectory{key:recipient.certificate.clone(),revoked:BTreeSet::new(),epoch:7};
  (sender,recipient,Enrollment::from_public_key(recipient_identity.verifying_key().to_bytes()),members,directory)
 }
 #[test] fn authorized_open_rejects_stale_epoch_and_revoked_recipient(){
  let (sender,recipient,enrollment,members,mut directory)=secure_fixture();
  let sealed=seal(b"epoch protected",&sender,&recipient.certificate,&enrollment).unwrap();
  directory.epoch=6;
  assert_eq!(open_authorized(&sealed,&recipient,&members,&directory),Err(Error::InvalidKeyCertificate));
  directory.epoch=7;directory.revoked.insert(recipient.certificate.node_id);
  assert_eq!(open_authorized(&sealed,&recipient,&members,&directory),Err(Error::InvalidKeyCertificate));
 }
 #[test] fn authorized_open_rejects_revoked_sender_and_wrong_directory_key(){
  let (sender,recipient,enrollment,members,mut directory)=secure_fixture();
  let sealed=seal(b"authorized",&sender,&recipient.certificate,&enrollment).unwrap();
  let sender_id=crate::node_id_from_ed25519_public_key(&sender.verifying_key().to_bytes());
  directory.revoked.insert(sender_id);
  assert_eq!(open_authorized(&sealed,&recipient,&members,&directory),Err(Error::SenderNotEnrolled));
  directory.revoked.clear();
  directory.key.public=[99;32];
  assert_eq!(open_authorized(&sealed,&recipient,&members,&directory),Err(Error::InvalidKeyCertificate));
 }
 #[test] fn authorized_transaction_commits_once(){
  let (sender,recipient,enrollment,members,directory)=secure_fixture();
  let sealed=seal(b"commit me",&sender,&recipient.certificate,&enrollment).unwrap();
  let mut tx=TestTransaction::default();
  assert_eq!(open_and_commit(&sealed,&recipient,&members,&directory,&mut tx),Ok(()));
  assert_eq!(tx.applied,vec![b"commit me".to_vec()]);
  assert_eq!(open_and_commit(&sealed,&recipient,&members,&directory,&mut tx),Err(Error::Replay));
  assert_eq!(tx.applied.len(),1);
 }
 #[test] fn encrypted_authenticated_roundtrip_and_replay(){
  let sender=SigningKey::from_bytes(&[3;32]);let recipient_id=SigningKey::from_bytes(&[4;32]);
  let recipient=DeviceKey::generate(&recipient_id,1).unwrap();
  let recipient_enrollment=Enrollment::from_public_key(recipient_id.verifying_key().to_bytes());
  let mut members=MembershipRegistry::default();
  members.enroll(Enrollment::from_public_key(sender.verifying_key().to_bytes())).unwrap();
  members.enroll(recipient_enrollment.clone()).unwrap();
  let msg=b"private API payload";
  let sealed=seal(msg,&sender,&recipient.certificate,&recipient_enrollment).unwrap();
  assert!(!sealed.windows(msg.len()).any(|w|w==msg));
  let (sender_id,id,opened)=open(&sealed,&recipient,&members).unwrap();
  assert_eq!(sender_id,crate::node_id_from_ed25519_public_key(&sender.verifying_key().to_bytes()));
  assert_eq!(opened,msg);
  let mut replay=ReplayGuard::new(8);replay.accept_once(sender_id,id).unwrap();assert_eq!(replay.accept_once(sender_id,id),Err(Error::Replay));
  let mut changed=sealed;changed[90]^=1;assert!(open(&changed,&recipient,&members).is_err());
 }
}
