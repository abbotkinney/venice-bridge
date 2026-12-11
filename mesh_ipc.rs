//! Versioned local IPC framing primitives for the future Venice mesh host.
//!
//! This module deliberately does not open sockets or start a daemon. It
//! provides bounded framing and queue primitives for the host implementation.

use std::collections::VecDeque;
use std::io::{self, Read, Write};

pub const MAGIC: [u8; 4] = *b"VBR1";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 20;
pub const MAX_PAYLOAD_LEN: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageKind {
    StatusGet = 0x01,
    FramePublish = 0x02,
    Subscribe = 0x03,
    Status = 0x81,
    PublishAck = 0x82,
    FrameDelivered = 0x83,
    Error = 0xFF,
}

impl TryFrom<u8> for MessageKind {
    type Error = IpcError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::StatusGet),
            0x02 => Ok(Self::FramePublish),
            0x03 => Ok(Self::Subscribe),
            0x81 => Ok(Self::Status),
            0x82 => Ok(Self::PublishAck),
            0x83 => Ok(Self::FrameDelivered),
            0xFF => Ok(Self::Error),
            other => Err(IpcError::UnsupportedKind(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcFrame {
    pub kind: MessageKind,
    pub request_id: u64,
    pub payload: Vec<u8>,
}

impl IpcFrame {
    pub fn new(kind: MessageKind, request_id: u64, payload: Vec<u8>) -> Self {
        Self { kind, request_id, payload }
    }

    pub fn encoded_len(&self) -> usize {
        HEADER_LEN.saturating_add(self.payload.len())
    }
}

#[derive(Debug)]
pub enum IpcError {
    Io(io::Error),
    BadMagic,
    UnsupportedVersion(u8),
    UnsupportedKind(u8),
    ReservedFlags(u16),
    PayloadTooLarge(usize),
    LengthMismatch { declared: usize, actual: usize },
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "IPC I/O error: {error}"),
            Self::BadMagic => write!(f, "invalid IPC magic"),
            Self::UnsupportedVersion(version) => write!(f, "unsupported IPC version: {version}"),
            Self::UnsupportedKind(kind) => write!(f, "unsupported IPC message kind: {kind:#04x}"),
            Self::ReservedFlags(flags) => write!(f, "reserved IPC flags must be zero: {flags:#06x}"),
            Self::PayloadTooLarge(length) => write!(f, "IPC payload too large: {length}"),
            Self::LengthMismatch { declared, actual } => {
                write!(f, "IPC payload length mismatch: declared {declared}, got {actual}")
            }
        }
    }
}

impl std::error::Error for IpcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for IpcError {
    fn from(error: io::Error) -> Self { Self::Io(error) }
}

fn validate_payload_len(length: usize) -> Result<(), IpcError> {
    if length > MAX_PAYLOAD_LEN {
        return Err(IpcError::PayloadTooLarge(length));
    }
    Ok(())
}

/// Encode one complete frame using the fixed 20-byte v1 header.
pub fn encode(frame: &IpcFrame) -> Result<Vec<u8>, IpcError> {
    validate_payload_len(frame.payload.len())?;
    let mut bytes = Vec::with_capacity(frame.encoded_len());
    bytes.extend_from_slice(&MAGIC);
    bytes.push(VERSION);
    bytes.push(frame.kind as u8);
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&frame.request_id.to_be_bytes());
    bytes.extend_from_slice(&(frame.payload.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&frame.payload);
    Ok(bytes)
}

fn parse_header(header: &[u8]) -> Result<(MessageKind, u64, usize), IpcError> {
    if header.len() < HEADER_LEN {
        return Err(IpcError::LengthMismatch { declared: HEADER_LEN, actual: header.len() });
    }
    if header[0..4] != MAGIC {
        return Err(IpcError::BadMagic);
    }
    if header[4] != VERSION {
        return Err(IpcError::UnsupportedVersion(header[4]));
    }
    let kind = MessageKind::try_from(header[5])?;
    let flags = u16::from_be_bytes([header[6], header[7]]);
    if flags != 0 {
        return Err(IpcError::ReservedFlags(flags));
    }
    let request_id = u64::from_be_bytes(header[8..16].try_into().expect("fixed header slice"));
    let payload_len = u32::from_be_bytes(header[16..20].try_into().expect("fixed header slice")) as usize;
    validate_payload_len(payload_len)?;
    Ok((kind, request_id, payload_len))
}

/// Decode exactly one complete frame; trailing bytes are rejected.
pub fn decode(bytes: &[u8]) -> Result<IpcFrame, IpcError> {
    let (kind, request_id, payload_len) = parse_header(bytes)?;
    let actual = bytes.len() - HEADER_LEN;
    if actual != payload_len {
        return Err(IpcError::LengthMismatch { declared: payload_len, actual });
    }
    Ok(IpcFrame {
        kind,
        request_id,
        payload: bytes[HEADER_LEN..].to_vec(),
    })
}

/// Read one frame from a stream, checking the advertised length before
/// allocating its payload buffer.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<IpcFrame, IpcError> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header)?;
    if header[0..4] != MAGIC {
        return Err(IpcError::BadMagic);
    }
    if header[4] != VERSION {
        return Err(IpcError::UnsupportedVersion(header[4]));
    }
    let kind = MessageKind::try_from(header[5])?;
    let flags = u16::from_be_bytes([header[6], header[7]]);
    if flags != 0 {
        return Err(IpcError::ReservedFlags(flags));
    }
    let request_id = u64::from_be_bytes(header[8..16].try_into().expect("fixed header slice"));
    let payload_len = u32::from_be_bytes(header[16..20].try_into().expect("fixed header slice")) as usize;
    validate_payload_len(payload_len)?;
    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload)?;
    Ok(IpcFrame { kind, request_id, payload })
}

/// Write one complete frame to a stream.
pub fn write_frame<W: Write>(writer: &mut W, frame: &IpcFrame) -> Result<(), IpcError> {
    writer.write_all(&encode(frame)?)?;
    writer.flush()?;
    Ok(())
}

/// Incremental decoder for nonblocking stream sockets. Feed each bounded
/// read chunk; it returns every complete frame and retains a partial header or
/// payload for the next call. On a protocol error, close the client connection.
#[derive(Default)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
}

impl FrameDecoder {
    pub fn new() -> Self { Self::default() }

    pub fn buffered_len(&self) -> usize { self.buffer.len() }

    pub fn feed(&mut self, input: &[u8]) -> Result<Vec<IpcFrame>, IpcError> {
        let mut frames = Vec::new();
        let mut cursor = 0usize;

        while cursor < input.len() {
            if self.buffer.len() < HEADER_LEN {
                let take = (HEADER_LEN - self.buffer.len()).min(input.len() - cursor);
                self.buffer.extend_from_slice(&input[cursor..cursor + take]);
                cursor += take;
                if self.buffer.len() < HEADER_LEN {
                    break;
                }
                // Validate before accepting or allocating any payload bytes.
                let _ = parse_header(&self.buffer[..HEADER_LEN])?;
            }

            let (_, _, payload_len) = parse_header(&self.buffer[..HEADER_LEN])?;
            let expected_len = HEADER_LEN + payload_len;
            let take = (expected_len - self.buffer.len()).min(input.len() - cursor);
            self.buffer.extend_from_slice(&input[cursor..cursor + take]);
            cursor += take;

            if self.buffer.len() == expected_len {
                frames.push(decode(&self.buffer)?);
                self.buffer.clear();
            }
        }

        Ok(frames)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueError {
    Full,
    FrameTooLarge,
}

/// Count- and byte-bounded FIFO for frames awaiting IPC delivery.
pub struct BoundedFrameQueue {
    frames: VecDeque<IpcFrame>,
    queued_bytes: usize,
    max_frames: usize,
    max_bytes: usize,
}

impl BoundedFrameQueue {
    pub fn new(max_frames: usize, max_bytes: usize) -> Self {
        Self {
            frames: VecDeque::new(),
            queued_bytes: 0,
            max_frames,
            max_bytes,
        }
    }

    pub fn len(&self) -> usize { self.frames.len() }
    pub fn is_empty(&self) -> bool { self.frames.is_empty() }
    pub fn queued_bytes(&self) -> usize { self.queued_bytes }

    pub fn try_push(&mut self, frame: IpcFrame) -> Result<(), (QueueError, IpcFrame)> {
        let size = frame.encoded_len();
        if size > self.max_bytes {
            return Err((QueueError::FrameTooLarge, frame));
        }
        let Some(next_bytes) = self.queued_bytes.checked_add(size) else {
            return Err((QueueError::Full, frame));
        };
        if self.frames.len() >= self.max_frames || next_bytes > self.max_bytes {
            return Err((QueueError::Full, frame));
        }
        self.queued_bytes = next_bytes;
        self.frames.push_back(frame);
        Ok(())
    }

    pub fn pop(&mut self) -> Option<IpcFrame> {
        let frame = self.frames.pop_front()?;
        self.queued_bytes = self.queued_bytes.saturating_sub(frame.encoded_len());
        Some(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_each_protocol_message_kind() {
        let kinds = [
            MessageKind::StatusGet,
            MessageKind::FramePublish,
            MessageKind::Subscribe,
            MessageKind::Status,
            MessageKind::PublishAck,
            MessageKind::FrameDelivered,
            MessageKind::Error,
        ];
        for kind in kinds {
            let frame = IpcFrame::new(kind, 0x0102_0304_0506_0708, vec![1, 2, 3, 4]);
            assert_eq!(decode(&encode(&frame).unwrap()).unwrap(), frame);
        }
    }

    #[test]
    fn rejects_bad_header_kind_flags_and_trailing_bytes() {
        let frame = IpcFrame::new(MessageKind::StatusGet, 9, Vec::new());
        let encoded = encode(&frame).unwrap();

        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'X';
        assert!(matches!(decode(&bad_magic), Err(IpcError::BadMagic)));

        let mut bad_version = encoded.clone();
        bad_version[4] = 2;
        assert!(matches!(decode(&bad_version), Err(IpcError::UnsupportedVersion(2))));

        let mut bad_kind = encoded.clone();
        bad_kind[5] = 0x7F;
        assert!(matches!(decode(&bad_kind), Err(IpcError::UnsupportedKind(0x7F))));

        let mut bad_flags = encoded.clone();
        bad_flags[7] = 1;
        assert!(matches!(decode(&bad_flags), Err(IpcError::ReservedFlags(1))));

        let mut trailing = encoded;
        trailing.push(0);
        assert!(matches!(
            decode(&trailing),
            Err(IpcError::LengthMismatch { declared: 0, actual: 1 })
        ));
    }

    #[test]
    fn stream_reader_reads_complete_frames_and_rejects_truncation() {
        let frame = IpcFrame::new(MessageKind::FramePublish, 42, b"mesh-frame".to_vec());
        let encoded = encode(&frame).unwrap();
        let mut cursor = io::Cursor::new(encoded.clone());
        assert_eq!(read_frame(&mut cursor).unwrap(), frame);

        let mut truncated = io::Cursor::new(&encoded[..encoded.len() - 1]);
        assert!(matches!(read_frame(&mut truncated), Err(IpcError::Io(_))));
    }

    #[test]
    fn rejects_oversized_payload_length_before_payload_allocation() {
        let mut header = Vec::from(MAGIC);
        header.push(VERSION);
        header.push(MessageKind::FramePublish as u8);
        header.extend_from_slice(&0u16.to_be_bytes());
        header.extend_from_slice(&7u64.to_be_bytes());
        header.extend_from_slice(&((MAX_PAYLOAD_LEN as u32) + 1).to_be_bytes());

        assert!(matches!(
            decode(&header),
            Err(IpcError::PayloadTooLarge(length)) if length == MAX_PAYLOAD_LEN + 1
        ));
        let mut cursor = io::Cursor::new(header.clone());
        assert!(matches!(
            read_frame(&mut cursor),
            Err(IpcError::PayloadTooLarge(length)) if length == MAX_PAYLOAD_LEN + 1
        ));
        let mut decoder = FrameDecoder::new();
        assert!(matches!(
            decoder.feed(&header),
            Err(IpcError::PayloadTooLarge(length)) if length == MAX_PAYLOAD_LEN + 1
        ));
    }

    #[test]
    fn incremental_decoder_handles_fragmented_and_coalesced_frames() {
        let first = IpcFrame::new(MessageKind::FramePublish, 10, b"first".to_vec());
        let second = IpcFrame::new(MessageKind::StatusGet, 11, Vec::new());
        let mut wire = encode(&first).unwrap();
        wire.extend_from_slice(&encode(&second).unwrap());

        let mut decoder = FrameDecoder::new();
        assert!(decoder.feed(&wire[..7]).unwrap().is_empty());
        assert_eq!(decoder.buffered_len(), 7);
        let decoded = decoder.feed(&wire[7..wire.len() - 2]).unwrap();
        assert_eq!(decoded, vec![first.clone()]);
        assert_eq!(decoder.buffered_len(), HEADER_LEN - 2);
        let decoded = decoder.feed(&wire[wire.len() - 2..]).unwrap();
        assert_eq!(decoded, vec![second]);
        assert_eq!(decoder.buffered_len(), 0);
    }

    #[test]
    fn bounded_queue_enforces_item_and_byte_limits_and_releases_capacity() {
        let mut queue = BoundedFrameQueue::new(1, HEADER_LEN + 4);
        let first = IpcFrame::new(MessageKind::PublishAck, 1, vec![1, 2, 3, 4]);
        let second = IpcFrame::new(MessageKind::PublishAck, 2, Vec::new());
        queue.try_push(first.clone()).unwrap();
        assert_eq!(queue.len(), 1);
        let (error, rejected) = queue.try_push(second.clone()).unwrap_err();
        assert_eq!(error, QueueError::Full);
        assert_eq!(rejected, second);
        assert_eq!(queue.queued_bytes(), HEADER_LEN + 4);
        assert_eq!(queue.pop(), Some(first));
        assert!(queue.is_empty());
        assert_eq!(queue.queued_bytes(), 0);
    }

    #[test]
    fn bounded_queue_rejects_single_frame_larger_than_byte_budget() {
        let mut queue = BoundedFrameQueue::new(8, HEADER_LEN + 2);
        let too_large = IpcFrame::new(MessageKind::FrameDelivered, 1, vec![0; 3]);
        assert!(matches!(queue.try_push(too_large), Err((QueueError::FrameTooLarge, _))));
        assert!(queue.is_empty());
    }
}
