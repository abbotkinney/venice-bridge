//! Constrained-device framing for the PoP API. This is a codec, not security.
use crate::pop_api_binary::{ApiError, Frame, MessageType};
pub const COMPACT_HEADER_LEN: usize = 8;
pub const COMPACT_MAGIC: [u8; 2] = *b"PC";
pub const COMPACT_VERSION: u8 = 1;
pub const MAX_COMPACT_FRAME_LEN: usize = 224;
pub const MAX_COMPACT_PAYLOAD_LEN: usize = MAX_COMPACT_FRAME_LEN - COMPACT_HEADER_LEN;

pub fn encode(frame: &Frame, transport_limit: usize) -> Result<Vec<u8>, ApiError> {
    let total = COMPACT_HEADER_LEN.checked_add(frame.payload.len()).ok_or(ApiError::IntegerOverflow)?;
    if total > transport_limit.min(MAX_COMPACT_FRAME_LEN) || frame.payload.len() > u16::MAX as usize {
        return Err(ApiError::PayloadTooLarge);
    }
    if matches!(frame.message_type, MessageType::BatchValidateRequest | MessageType::BatchValidateResponse) {
        return Err(ApiError::UnsupportedOperation);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&COMPACT_MAGIC); out.push(COMPACT_VERSION); out.push(frame.message_type as u8);
    out.extend_from_slice(&(frame.payload.len() as u16).to_le_bytes()); out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&frame.payload); Ok(out)
}
pub fn decode(bytes: &[u8], transport_limit: usize) -> Result<Frame, ApiError> {
    if bytes.len() > transport_limit.min(MAX_COMPACT_FRAME_LEN) { return Err(ApiError::PayloadTooLarge); }
    if bytes.len() < COMPACT_HEADER_LEN { return Err(ApiError::Truncated); }
    if bytes[0..2] != COMPACT_MAGIC { return Err(ApiError::InvalidMagic); }
    if bytes[2] != COMPACT_VERSION { return Err(ApiError::UnsupportedVersion(bytes[2])); }
    let kind = MessageType::try_from(bytes[3])?;
    let n = u16::from_le_bytes([bytes[4],bytes[5]]) as usize;
    if u16::from_le_bytes([bytes[6],bytes[7]]) != 0 { return Err(ApiError::NonZeroReserved); }
    let expected = COMPACT_HEADER_LEN.checked_add(n).ok_or(ApiError::IntegerOverflow)?;
    if bytes.len() < expected { return Err(ApiError::Truncated); }
    if bytes.len() > expected { return Err(ApiError::TrailingBytes); }
    if matches!(kind, MessageType::BatchValidateRequest | MessageType::BatchValidateResponse) { return Err(ApiError::UnsupportedOperation); }
    Frame::new(kind, bytes[COMPACT_HEADER_LEN..].to_vec())
}
#[cfg(test)]
mod tests {
 use super::*;
 #[test] fn round_trip_and_limit() {
  let f=Frame::new(MessageType::PointsRequest,vec![7;16]).unwrap();
  let b=encode(&f,64).unwrap(); assert_eq!(b.len(),24); assert_eq!(decode(&b,64).unwrap(),f);
  assert_eq!(encode(&f,20),Err(ApiError::PayloadTooLarge));
 }
 #[test] fn rejects_flags_and_trailing() {
  let f=Frame::new(MessageType::PointsRequest,vec![0;16]).unwrap();
  let mut b=encode(&f,64).unwrap(); b[6]=1; assert_eq!(decode(&b,64),Err(ApiError::NonZeroReserved));
  let mut b=encode(&f,64).unwrap(); b.push(0); assert_eq!(decode(&b,64),Err(ApiError::TrailingBytes));
 }
}
