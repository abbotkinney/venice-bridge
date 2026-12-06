//! Proof of Prudence binary API v1 transport codec.
//!
//! Transport integers are little-endian. This module is deliberately separate
//! from canonical ledger encoders (which remain big-endian and domain-separated).
//! Parsing is byte-oriented: no packed structs, pointer casts, or unchecked Vec
//! allocation. Unknown/reserved values and trailing bytes are rejected.

use crate::{ActionKind, ActionResult, Hash32, NodeId};

pub const HEADER_LEN: usize = 12;
pub const MAGIC: [u8; 2] = [0x4f, 0x50];
pub const FORMAT_VERSION: u8 = 1;
pub const MAX_FRAME_LEN: usize = 1_048_576;
pub const MAX_RECEIPTS: usize = 256;
pub const MAX_MEMBERS: usize = 4096;
pub const MAX_CONTEXT_DATA: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    ValidateRequest = 1,
    ValidateResponse = 2,
    ClaimStatusRequest = 3,
    ClaimStatusResponse = 4,
    PointsRequest = 5,
    PointsResponse = 6,
    MembershipViewRequest = 7,
    MembershipViewResponse = 8,
    AttestRequest = 9,
    AttestResponse = 10,
    BatchValidateRequest = 11,
    BatchValidateResponse = 12,
}

impl TryFrom<u8> for MessageType {
    type Error = ApiError;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::ValidateRequest), 2 => Ok(Self::ValidateResponse),
            3 => Ok(Self::ClaimStatusRequest), 4 => Ok(Self::ClaimStatusResponse),
            5 => Ok(Self::PointsRequest), 6 => Ok(Self::PointsResponse),
            7 => Ok(Self::MembershipViewRequest), 8 => Ok(Self::MembershipViewResponse),
            9 => Ok(Self::AttestRequest), 10 => Ok(Self::AttestResponse),
            11 => Ok(Self::BatchValidateRequest), 12 => Ok(Self::BatchValidateResponse),
            other => Err(ApiError::UnknownMessageType(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    Truncated, InvalidMagic, UnsupportedVersion(u8), UnknownMessageType(u8),
    UnsupportedOperation, NonZeroReserved, PayloadTooLarge, LengthMismatch,
    TrailingBytes, InvalidEnum, InvalidBoolean, CountLimitExceeded,
    IntegerOverflow, InvalidPadding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub message_type: MessageType,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(message_type: MessageType, payload: Vec<u8>) -> Result<Self, ApiError> {
        let total = HEADER_LEN.checked_add(payload.len()).ok_or(ApiError::IntegerOverflow)?;
        if total > MAX_FRAME_LEN || payload.len() > u32::MAX as usize {
            return Err(ApiError::PayloadTooLarge);
        }
        Ok(Self { message_type, payload })
    }

    pub fn encode(&self) -> Result<Vec<u8>, ApiError> {
        let total = HEADER_LEN.checked_add(self.payload.len()).ok_or(ApiError::IntegerOverflow)?;
        if total > MAX_FRAME_LEN || self.payload.len() > u32::MAX as usize {
            return Err(ApiError::PayloadTooLarge);
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&MAGIC);
        out.push(FORMAT_VERSION);
        out.push(self.message_type as u8);
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ApiError> {
        if bytes.len() < HEADER_LEN { return Err(ApiError::Truncated); }
        if bytes[0..2] != MAGIC { return Err(ApiError::InvalidMagic); }
        if bytes[2] != FORMAT_VERSION { return Err(ApiError::UnsupportedVersion(bytes[2])); }
        let message_type = MessageType::try_from(bytes[3])?;
        let payload_len = u32::from_le_bytes(bytes[4..8].try_into().map_err(|_| ApiError::Truncated)?) as usize;
        let reserved = u32::from_le_bytes(bytes[8..12].try_into().map_err(|_| ApiError::Truncated)?);
        if reserved != 0 { return Err(ApiError::NonZeroReserved); }
        if payload_len.checked_add(HEADER_LEN).ok_or(ApiError::IntegerOverflow)? > MAX_FRAME_LEN {
            return Err(ApiError::PayloadTooLarge);
        }
        if bytes.len() < HEADER_LEN + payload_len { return Err(ApiError::Truncated); }
        if bytes.len() > HEADER_LEN + payload_len { return Err(ApiError::TrailingBytes); }
        if matches!(message_type, MessageType::BatchValidateRequest | MessageType::BatchValidateResponse) {
            return Err(ApiError::UnsupportedOperation);
        }
        Ok(Self { message_type, payload: bytes[HEADER_LEN..].to_vec() })
    }

    pub fn expect_type(&self, expected: MessageType) -> Result<(), ApiError> {
        if self.message_type != expected { return Err(ApiError::LengthMismatch); }
        Ok(())
    }
}

fn read_u16(b: &[u8], o: usize) -> Result<u16, ApiError> {
    Ok(u16::from_le_bytes(b.get(o..o+2).ok_or(ApiError::Truncated)?.try_into().map_err(|_| ApiError::Truncated)?))
}
fn read_u32(b: &[u8], o: usize) -> Result<u32, ApiError> {
    Ok(u32::from_le_bytes(b.get(o..o+4).ok_or(ApiError::Truncated)?.try_into().map_err(|_| ApiError::Truncated)?))
}
fn put_u16(v: u16, out: &mut Vec<u8>) { out.extend_from_slice(&v.to_le_bytes()); }
fn put_u32(v: u32, out: &mut Vec<u8>) { out.extend_from_slice(&v.to_le_bytes()); }
fn array<const N: usize>(b: &[u8], o: usize) -> Result<[u8; N], ApiError> {
    b.get(o..o+N).ok_or(ApiError::Truncated)?.try_into().map_err(|_| ApiError::Truncated)
}
fn require_len(b: &[u8], n: usize) -> Result<(), ApiError> {
    if b.len() != n { return Err(ApiError::LengthMismatch); } Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateRequest {
    pub post_hash: Hash32,
    pub validation_context_hash: Hash32,
    /// V1 accepts hash-list mode only. Full receipt records are intentionally
    /// not guessed from payload length; they require a future explicit mode.
    pub receipt_hashes: Vec<Hash32>,
}
impl ValidateRequest {
    pub fn encode(&self) -> Result<Frame, ApiError> {
        if self.receipt_hashes.len() > MAX_RECEIPTS { return Err(ApiError::CountLimitExceeded); }
        let mut p = Vec::with_capacity(68 + self.receipt_hashes.len()*32);
        p.extend_from_slice(&self.post_hash);
        put_u16(self.receipt_hashes.len() as u16, &mut p);
        put_u16(0b10, &mut p); // HASH_LIST_MODE; no inline membership blob
        p.extend_from_slice(&self.validation_context_hash);
        for h in &self.receipt_hashes { p.extend_from_slice(h); }
        Frame::new(MessageType::ValidateRequest, p)
    }
    pub fn decode(f: &Frame) -> Result<Self, ApiError> {
        f.expect_type(MessageType::ValidateRequest)?;
        if f.payload.len() < 68 { return Err(ApiError::Truncated); }
        let count = read_u16(&f.payload, 32)? as usize;
        let flags = read_u16(&f.payload, 34)?;
        if flags != 0b10 { return Err(ApiError::InvalidEnum); }
        if count > MAX_RECEIPTS { return Err(ApiError::CountLimitExceeded); }
        let expected = 68usize.checked_add(count.checked_mul(32).ok_or(ApiError::IntegerOverflow)?).ok_or(ApiError::IntegerOverflow)?;
        require_len(&f.payload, expected)?;
        let mut receipt_hashes = Vec::with_capacity(count);
        for i in 0..count { receipt_hashes.push(array::<32>(&f.payload, 68+i*32)?); }
        Ok(Self { post_hash: array(&f.payload,0)?, validation_context_hash: array(&f.payload,36)?, receipt_hashes })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateResponse {
    pub classification: u8, // 0 Rejected, 1 Pending, 2 Verified
    pub flags: u8,
    pub reason_bits: u16,
    pub receipt_count: u16,
    pub eligible_trusted: u16,
    pub eligible_untrusted: u16,
    pub points_awarded: u32,
    pub evaluated_epoch: u32,
    pub validation_context_hash: Hash32,
}
impl ValidateResponse {
    pub fn encode(&self) -> Result<Frame, ApiError> {
        if self.classification > 2 || self.flags & !0x07 != 0 { return Err(ApiError::InvalidEnum); }
        if self.classification != 2 && self.points_awarded != 0 { return Err(ApiError::InvalidEnum); }
        let mut p=Vec::with_capacity(52);
        p.push(self.classification); p.push(self.flags);
        put_u16(self.reason_bits,&mut p); put_u16(self.receipt_count,&mut p);
        put_u16(self.eligible_trusted,&mut p); put_u16(self.eligible_untrusted,&mut p);
        put_u32(self.points_awarded,&mut p); put_u32(self.evaluated_epoch,&mut p);
        p.extend_from_slice(&self.validation_context_hash); p.extend_from_slice(&[0;2]);
        Frame::new(MessageType::ValidateResponse,p)
    }
    pub fn decode(f:&Frame)->Result<Self,ApiError>{
        f.expect_type(MessageType::ValidateResponse)?; require_len(&f.payload,52)?;
        let b=&f.payload;
        if b[0]>2 || b[1]&!0x07!=0 {return Err(ApiError::InvalidEnum);}
        if b[50..52] != [0,0] {return Err(ApiError::InvalidPadding);}
        let points=read_u32(b,10)?;
        if b[0]!=2 && points!=0 {return Err(ApiError::InvalidEnum);}
        Ok(Self{classification:b[0],flags:b[1],reason_bits:read_u16(b,2)?,receipt_count:read_u16(b,4)?,eligible_trusted:read_u16(b,6)?,eligible_untrusted:read_u16(b,8)?,points_awarded:points,evaluated_epoch:read_u32(b,14)?,validation_context_hash:array(b,18)?})
    }
}

pub fn encode_claim_status_request(post_id: Hash32) -> Result<Frame,ApiError> {
    Frame::new(MessageType::ClaimStatusRequest,post_id.to_vec())
}
pub fn decode_claim_status_request(f:&Frame)->Result<Hash32,ApiError>{
    f.expect_type(MessageType::ClaimStatusRequest)?; require_len(&f.payload,32)?; array(&f.payload,0)
}

/// 96-byte frame: 32-byte post ID, status fields, 16-byte NodeId plus
/// 16 reserved zero bytes (the repo's NodeId is not 32 bytes), and an
/// 8-byte action/outcome block: action u16, outcome u8, five zero bytes.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ClaimStatusResponse {
    pub post_id:Hash32, pub classification:u8, pub flags:u8,
    pub points_awarded:u32, pub verified_epoch:u32, pub author:NodeId,
    pub action:ActionKind, pub outcome:ActionResult,
}
impl ClaimStatusResponse {
    pub fn encode(&self)->Result<Frame,ApiError>{
        if self.classification>2 || (self.classification!=2 && self.points_awarded!=0){return Err(ApiError::InvalidEnum);}
        let mut p=Vec::with_capacity(84);
        p.extend_from_slice(&self.post_id); p.push(self.classification); p.push(self.flags); put_u16(0,&mut p);
        put_u32(self.points_awarded,&mut p); put_u32(self.verified_epoch,&mut p);
        p.extend_from_slice(&self.author); p.extend_from_slice(&[0;16]);
        put_u16(self.action as u16,&mut p); p.push(self.outcome as u8); p.extend_from_slice(&[0;5]);
        Frame::new(MessageType::ClaimStatusResponse,p)
    }
    pub fn decode(f:&Frame)->Result<Self,ApiError>{
        f.expect_type(MessageType::ClaimStatusResponse)?; require_len(&f.payload,84)?;
        let b=&f.payload;
        if b[34..36]!=[0,0] || b[60..76].iter().any(|x|*x!=0) || b[79..84].iter().any(|x|*x!=0){return Err(ApiError::InvalidPadding);}
        let classification=b[32]; let points=read_u32(b,36)?;
        if classification>2 || (classification!=2 && points!=0){return Err(ApiError::InvalidEnum);}
        let action=match read_u16(b,76)? {1=>ActionKind::CustodyPersisted,2=>ActionKind::Forwarded,3=>ActionKind::FinalDeliveryAcknowledged,4=>ActionKind::InvalidPacketRejected,5=>ActionKind::SyncCompleted,6=>ActionKind::TelemetryReported,7=>ActionKind::ConflictDisclosed,_=>return Err(ApiError::InvalidEnum)};
        let outcome=match b[78] {0=>ActionResult::Success,1=>ActionResult::Rejected,2=>ActionResult::FailedAndReported,3=>ActionResult::Conflict,_=>return Err(ApiError::InvalidEnum)};
        Ok(Self{post_id:array(b,0)?,classification,flags:b[33],points_awarded:points,verified_epoch:read_u32(b,40)?,author:array(b,44)?,action,outcome})
    }
}

pub fn encode_points_request(node:NodeId)->Result<Frame,ApiError>{Frame::new(MessageType::PointsRequest,node.to_vec())}
pub fn decode_points_request(f:&Frame)->Result<NodeId,ApiError>{f.expect_type(MessageType::PointsRequest)?;require_len(&f.payload,16)?;array(&f.payload,0)}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct PointsResponse{pub node_id:NodeId,pub total_points:u32,pub verified_claim_count:u32,pub last_updated_epoch:u32}
impl PointsResponse{
    pub fn encode(&self)->Result<Frame,ApiError>{let mut p=Vec::with_capacity(32);p.extend_from_slice(&self.node_id);put_u32(self.total_points,&mut p);put_u32(self.verified_claim_count,&mut p);put_u32(self.last_updated_epoch,&mut p);p.extend_from_slice(&[0;4]);Frame::new(MessageType::PointsResponse,p)}
    pub fn decode(f:&Frame)->Result<Self,ApiError>{f.expect_type(MessageType::PointsResponse)?;require_len(&f.payload,32)?;let b=&f.payload;if b[28..32].iter().any(|x|*x!=0){return Err(ApiError::InvalidPadding);}Ok(Self{node_id:array(b,0)?,total_points:read_u32(b,16)?,verified_claim_count:read_u32(b,20)?,last_updated_epoch:read_u32(b,24)?})}
}

pub fn encode_membership_view_request(hash:Hash32)->Result<Frame,ApiError>{Frame::new(MessageType::MembershipViewRequest,hash.to_vec())}
pub fn decode_membership_view_request(f:&Frame)->Result<Hash32,ApiError>{f.expect_type(MessageType::MembershipViewRequest)?;require_len(&f.payload,32)?;array(&f.payload,0)}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct MembershipViewResponse{
    pub view_hash:Hash32,pub epoch:u32,pub policy_version:u32,pub policy_root:Hash32,
    pub min_trusted_witnesses:u16,pub min_total_witnesses:u16,pub allow_untrusted:bool,
    pub duplicate_issuer_policy:u8,pub witness_min_age_seconds:u32,pub trusted_members:Vec<NodeId>,
}
impl MembershipViewResponse{
    pub fn encode(&self)->Result<Frame,ApiError>{
        if self.trusted_members.len()>MAX_MEMBERS || self.duplicate_issuer_policy>1{return Err(ApiError::CountLimitExceeded);}
        if self.trusted_members.windows(2).any(|w|w[0]>=w[1]){return Err(ApiError::InvalidEnum);}
        let mut p=Vec::with_capacity(84+self.trusted_members.len()*16);
        p.extend_from_slice(&self.view_hash);put_u32(self.epoch,&mut p);put_u32(self.policy_version,&mut p);p.extend_from_slice(&self.policy_root);
        put_u16(self.min_trusted_witnesses,&mut p);put_u16(self.min_total_witnesses,&mut p);
        p.push(self.allow_untrusted as u8);p.push(self.duplicate_issuer_policy);put_u32(self.witness_min_age_seconds,&mut p);
        put_u16(self.trusted_members.len() as u16,&mut p);for id in &self.trusted_members{p.extend_from_slice(id);}
        Frame::new(MessageType::MembershipViewResponse,p)
    }
    pub fn decode(f:&Frame)->Result<Self,ApiError>{
        f.expect_type(MessageType::MembershipViewResponse)?;if f.payload.len()<84{return Err(ApiError::Truncated);}
        let b=&f.payload;let count=read_u16(b,82)? as usize;if count>MAX_MEMBERS{return Err(ApiError::CountLimitExceeded);}
        require_len(b,84usize.checked_add(count.checked_mul(16).ok_or(ApiError::IntegerOverflow)?).ok_or(ApiError::IntegerOverflow)?)?;
        if b[76]>1 || b[77]>1{return Err(ApiError::InvalidBoolean);}
        let mut members=Vec::with_capacity(count);for i in 0..count{members.push(array(b,84+i*16)?);}
        if members.windows(2).any(|w|w[0]>=w[1]){return Err(ApiError::InvalidEnum);}
        Ok(Self{view_hash:array(b,0)?,epoch:read_u32(b,32)?,policy_version:read_u32(b,36)?,policy_root:array(b,40)?,min_trusted_witnesses:read_u16(b,72)?,min_total_witnesses:read_u16(b,74)?,allow_untrusted:b[76]==1,duplicate_issuer_policy:b[77],witness_min_age_seconds:read_u32(b,78)?,trusted_members:members})
    }
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct AttestRequest{pub beneficiary:NodeId,pub subject_hash:Hash32,pub action:u8,pub outcome:u8,pub policy_version:u32,pub payload_hash:Hash32,pub context_data:Vec<u8>}
impl AttestRequest{
    pub fn encode(&self)->Result<Frame,ApiError>{
        if self.context_data.len()>MAX_CONTEXT_DATA{return Err(ApiError::PayloadTooLarge);}
        validate_action(self.action)?;validate_outcome(self.outcome)?;
        let mut p=Vec::with_capacity(90+self.context_data.len());p.extend_from_slice(&self.beneficiary);p.extend_from_slice(&self.subject_hash);
        p.push(self.action);p.push(self.outcome);put_u32(self.policy_version,&mut p);p.extend_from_slice(&self.payload_hash);
        put_u32(self.context_data.len() as u32,&mut p);p.extend_from_slice(&self.context_data);Frame::new(MessageType::AttestRequest,p)
    }
    pub fn decode(f:&Frame)->Result<Self,ApiError>{
        f.expect_type(MessageType::AttestRequest)?;if f.payload.len()<90{return Err(ApiError::Truncated);}
        let b=&f.payload;let n=read_u32(b,86)? as usize;if n>MAX_CONTEXT_DATA{return Err(ApiError::PayloadTooLarge);}require_len(b,90usize.checked_add(n).ok_or(ApiError::IntegerOverflow)?)?;
        validate_action(b[48])?;validate_outcome(b[49])?;
        Ok(Self{beneficiary:array(b,0)?,subject_hash:array(b,16)?,action:b[48],outcome:b[49],policy_version:read_u32(b,50)?,payload_hash:array(b,54)?,context_data:b[90..].to_vec()})
    }
}
fn validate_action(v:u8)->Result<(),ApiError>{if (1..=7).contains(&v){Ok(())}else{Err(ApiError::InvalidEnum)}}
fn validate_outcome(v:u8)->Result<(),ApiError>{if v<=3{Ok(())}else{Err(ApiError::InvalidEnum)}}

/// AttestResponse payload is u32 LE length followed by the exact canonical
/// signed EvidenceReceipt bytes. The receipt itself is never transport-reencoded.
pub fn encode_attest_response(canonical_signed_receipt:&[u8])->Result<Frame,ApiError>{
    if canonical_signed_receipt.len()>MAX_FRAME_LEN-HEADER_LEN-4{return Err(ApiError::PayloadTooLarge);}
    let mut p=Vec::with_capacity(4+canonical_signed_receipt.len());put_u32(canonical_signed_receipt.len() as u32,&mut p);p.extend_from_slice(canonical_signed_receipt);Frame::new(MessageType::AttestResponse,p)
}
pub fn decode_attest_response(f:&Frame)->Result<Vec<u8>,ApiError>{
    f.expect_type(MessageType::AttestResponse)?;if f.payload.len()<4{return Err(ApiError::Truncated);}
    let n=read_u32(&f.payload,0)? as usize;require_len(&f.payload,4usize.checked_add(n).ok_or(ApiError::IntegerOverflow)?)?;Ok(f.payload[4..].to_vec())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn header_roundtrip_and_exact_length(){let f=Frame::new(MessageType::PointsRequest,vec![7;16]).unwrap();let b=f.encode().unwrap();assert_eq!(b.len(),28);assert_eq!(Frame::decode(&b).unwrap(),f);}
    #[test] fn rejects_truncation_trailing_and_reserved(){let f=Frame::new(MessageType::PointsRequest,vec![0;16]).unwrap();let mut b=f.encode().unwrap();assert_eq!(Frame::decode(&b[..b.len()-1]),Err(ApiError::Truncated));b.push(0);assert_eq!(Frame::decode(&b),Err(ApiError::TrailingBytes));let mut c=f.encode().unwrap();c[8]=1;assert_eq!(Frame::decode(&c),Err(ApiError::NonZeroReserved));}
    #[test] fn points_response_is_44_bytes_total(){let v=PointsResponse{node_id:[1;16],total_points:2,verified_claim_count:3,last_updated_epoch:4};let f=v.encode().unwrap();assert_eq!(f.encode().unwrap().len(),44);assert_eq!(PointsResponse::decode(&f).unwrap(),v);}
    #[test] fn validate_response_is_64_bytes_total(){let v=ValidateResponse{classification:2,flags:1,reason_bits:0,receipt_count:1,eligible_trusted:1,eligible_untrusted:0,points_awarded:5,evaluated_epoch:9,validation_context_hash:[4;32]};let f=v.encode().unwrap();assert_eq!(f.encode().unwrap().len(),64);assert_eq!(ValidateResponse::decode(&f).unwrap(),v);}
    #[test] fn claim_status_uses_real_16_byte_node_id(){let v=ClaimStatusResponse{post_id:[1;32],classification:2,flags:0,points_awarded:1,verified_epoch:8,author:[2;16],action:ActionKind::Forwarded,outcome:ActionResult::Success};let f=v.encode().unwrap();assert_eq!(f.encode().unwrap().len(),96);assert_eq!(ClaimStatusResponse::decode(&f).unwrap(),v);}
    #[test] fn membership_list_is_bounded_sorted_and_exact(){let v=MembershipViewResponse{view_hash:[1;32],epoch:1,policy_version:2,policy_root:[3;32],min_trusted_witnesses:1,min_total_witnesses:1,allow_untrusted:false,duplicate_issuer_policy:0,witness_min_age_seconds:10,trusted_members:vec![[1;16],[2;16]]};let f=v.encode().unwrap();assert_eq!(MembershipViewResponse::decode(&f).unwrap(),v);let mut bad=v.clone();bad.trusted_members.reverse();assert_eq!(bad.encode(),Err(ApiError::InvalidEnum));}
    #[test] fn attest_context_is_explicitly_length_prefixed(){let v=AttestRequest{beneficiary:[1;16],subject_hash:[2;32],action:1,outcome:0,policy_version:7,payload_hash:[3;32],context_data:vec![9,8]};let f=v.encode().unwrap();assert_eq!(AttestRequest::decode(&f).unwrap(),v);}
    #[test] fn batch_types_are_reserved_not_guessed(){let mut b=Frame::new(MessageType::BatchValidateRequest,vec![]).unwrap().encode().unwrap();assert_eq!(Frame::decode(&b),Err(ApiError::UnsupportedOperation));b[3]=99;assert_eq!(Frame::decode(&b),Err(ApiError::UnknownMessageType(99)));}
}
