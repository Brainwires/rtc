//! Sans-I/O RTMP 1.0 ingest server with AMF0 command handling and FLV/Enhanced-RTMP demuxing.
//!
//! Implements the server side of RTMP 1.0 publishing (OBS, FFmpeg, GStreamer):
//!
//! 1. **Handshake** — C0/C1/C2 <-> S0/S1/S2 1536-byte handshake exchange.
//! 2. **Chunk Stream Demuxer** — 1/2/3-byte CSID, FMT 0/1/2/3 headers, 32-bit extended
//!    timestamps, `SetChunkSize`, and partial TCP chunk reassembly.
//! 3. **AMF0 Command Codec** — `connect`, `releaseStream`, `FCPublish`, `createStream`,
//!    `publish` (emitting [`IngestEvent::StreamPublished`] and sending `_result` / `onStatus`
//!    `NetStream.Publish.Start`).
//! 4. **FLV Media Demuxer** — AVCC H.264 sequence headers & NALUs routed through
//!    [`H264Packetizer`] into RFC 6184 WebRTC RTP packets, Enhanced-RTMP FourCC detection
//!    (`hvc1` / `av01` / `vp09` / `avc1` / `Opus`), and AAC / Opus audio tags.

use std::collections::{HashMap, VecDeque};

use bytes::{BufMut, Bytes, BytesMut};
use rtp::header::{Header, RTP_VERSION};
use rtp::packet::Packet;

use crate::error::{IngestError, Result};
use crate::h264::{DEFAULT_MTU, H264Packetizer};
use crate::{IngestCodec, IngestEvent, IngestTrack};

/// RTMP protocol version (3).
pub const RTMP_VERSION: u8 = 3;

/// Size of an RTMP C1/S1/C2/S2 handshake block in bytes.
pub const HANDSHAKE_BLOCK_SIZE: usize = 1536;

/// Default RTMP chunk size before `SetChunkSize` negotiation.
pub const DEFAULT_CHUNK_SIZE: usize = 128;

/// Outbound chunk size advertised by the ingest server after `connect`.
const SERVER_OUT_CHUNK_SIZE: usize = 4096;

/// Maximum RTMP message payload accepted (16 MiB).
const MAX_RTMP_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

/// Maximum nesting depth allowed when decoding AMF0 containers.
const MAX_AMF0_DEPTH: usize = 16;

/// RTMP message type IDs.
const MSG_SET_CHUNK_SIZE: u8 = 1;
const MSG_ABORT: u8 = 2;
const MSG_ACK: u8 = 3;
const MSG_USER_CONTROL: u8 = 4;
const MSG_WINDOW_ACK_SIZE: u8 = 5;
const MSG_SET_PEER_BANDWIDTH: u8 = 6;
const MSG_AUDIO: u8 = 8;
const MSG_VIDEO: u8 = 9;
const MSG_COMMAND_AMF3: u8 = 17;
const MSG_COMMAND_AMF0: u8 = 20;

/// AMF0 value representation.
#[derive(Debug, Clone, PartialEq)]
pub enum Amf0Value {
    /// IEEE 754 double-precision floating-point number (`0x00`).
    Number(f64),
    /// Boolean value (`0x01`).
    Boolean(bool),
    /// UTF-8 string (`0x02` or `0x0C` LongString).
    String(String),
    /// Key-value property list (`0x03`).
    Object(Vec<(String, Amf0Value)>),
    /// Null marker (`0x05`).
    Null,
    /// Undefined marker (`0x06`).
    Undefined,
    /// Associative array with count prefix (`0x08`).
    EcmaArray(Vec<(String, Amf0Value)>),
    /// Dense array (`0x0A`).
    StrictArray(Vec<Amf0Value>),
}

impl Amf0Value {
    /// Returns the string slice if this value is [`Amf0Value::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the numeric value if this value is [`Amf0Value::Number`].
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }

    /// Looks up a named property if this value is an [`Amf0Value::Object`] or
    /// [`Amf0Value::EcmaArray`].
    pub fn get_property(&self, key: &str) -> Option<&Amf0Value> {
        let props = match self {
            Self::Object(p) | Self::EcmaArray(p) => p,
            _ => return None,
        };
        props.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
}

/// Encodes a single [`Amf0Value`] into `out`.
pub fn encode_amf0(value: &Amf0Value, out: &mut BytesMut) {
    match value {
        Amf0Value::Number(n) => {
            out.put_u8(0x00);
            out.put_f64(*n);
        }
        Amf0Value::Boolean(b) => {
            out.put_u8(0x01);
            out.put_u8(u8::from(*b));
        }
        Amf0Value::String(s) => {
            if let Ok(len) = u16::try_from(s.len()) {
                out.put_u8(0x02);
                out.put_u16(len);
                out.extend_from_slice(s.as_bytes());
            } else {
                out.put_u8(0x0C);
                out.put_u32(s.len() as u32);
                out.extend_from_slice(s.as_bytes());
            }
        }
        Amf0Value::Object(props) => {
            out.put_u8(0x03);
            for (k, v) in props {
                out.put_u16(k.len() as u16);
                out.extend_from_slice(k.as_bytes());
                encode_amf0(v, out);
            }
            out.extend_from_slice(&[0x00, 0x00, 0x09]);
        }
        Amf0Value::Null => out.put_u8(0x05),
        Amf0Value::Undefined => out.put_u8(0x06),
        Amf0Value::EcmaArray(props) => {
            out.put_u8(0x08);
            out.put_u32(props.len() as u32);
            for (k, v) in props {
                out.put_u16(k.len() as u16);
                out.extend_from_slice(k.as_bytes());
                encode_amf0(v, out);
            }
            out.extend_from_slice(&[0x00, 0x00, 0x09]);
        }
        Amf0Value::StrictArray(items) => {
            out.put_u8(0x0A);
            out.put_u32(items.len() as u32);
            for item in items {
                encode_amf0(item, out);
            }
        }
    }
}

/// Decodes a single [`Amf0Value`] from `data`, returning `(value, bytes_consumed)`.
pub fn decode_amf0(data: &[u8]) -> Result<(Amf0Value, usize)> {
    decode_amf0_depth(data, 0)
}

/// Decodes all consecutive AMF0 values in `data`.
pub fn decode_amf0_sequence(data: &[u8]) -> Result<Vec<Amf0Value>> {
    let mut values = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let (val, consumed) = decode_amf0_depth(&data[offset..], 0)?;
        values.push(val);
        offset += consumed;
    }
    Ok(values)
}

fn decode_amf0_depth(data: &[u8], depth: usize) -> Result<(Amf0Value, usize)> {
    if depth > MAX_AMF0_DEPTH {
        return Err(IngestError::RtmpAmfDecode {
            reason: "AMF0 container nesting exceeds maximum depth",
        });
    }
    let Some(&marker) = data.first() else {
        return Err(IngestError::RtmpAmfDecode {
            reason: "unexpected end of AMF0 buffer",
        });
    };

    match marker {
        0x00 => {
            if data.len() < 9 {
                return Err(IngestError::RtmpAmfDecode {
                    reason: "truncated AMF0 number",
                });
            }
            let bits = u64::from_be_bytes([
                data[1], data[2], data[3], data[4], data[5], data[6], data[7], data[8],
            ]);
            Ok((Amf0Value::Number(f64::from_bits(bits)), 9))
        }
        0x01 => {
            if data.len() < 2 {
                return Err(IngestError::RtmpAmfDecode {
                    reason: "truncated AMF0 boolean",
                });
            }
            Ok((Amf0Value::Boolean(data[1] != 0), 2))
        }
        0x02 => {
            if data.len() < 3 {
                return Err(IngestError::RtmpAmfDecode {
                    reason: "truncated AMF0 string length",
                });
            }
            let len = usize::from(u16::from_be_bytes([data[1], data[2]]));
            if data.len() < 3 + len {
                return Err(IngestError::RtmpAmfDecode {
                    reason: "truncated AMF0 string payload",
                });
            }
            let s = std::str::from_utf8(&data[3..3 + len])?.to_string();
            Ok((Amf0Value::String(s), 3 + len))
        }
        0x03 => {
            let (props, consumed) = decode_amf0_object_body(&data[1..], depth + 1)?;
            Ok((Amf0Value::Object(props), 1 + consumed))
        }
        0x05 => Ok((Amf0Value::Null, 1)),
        0x06 => Ok((Amf0Value::Undefined, 1)),
        0x08 => {
            if data.len() < 5 {
                return Err(IngestError::RtmpAmfDecode {
                    reason: "truncated AMF0 ECMAArray count",
                });
            }
            let (props, consumed) = decode_amf0_object_body(&data[5..], depth + 1)?;
            Ok((Amf0Value::EcmaArray(props), 5 + consumed))
        }
        0x0A => {
            if data.len() < 5 {
                return Err(IngestError::RtmpAmfDecode {
                    reason: "truncated AMF0 StrictArray count",
                });
            }
            let count = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
            let mut pos = 5usize;
            let mut items = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                let (item, consumed) = decode_amf0_depth(&data[pos..], depth + 1)?;
                items.push(item);
                pos += consumed;
            }
            Ok((Amf0Value::StrictArray(items), pos))
        }
        0x0C => {
            if data.len() < 5 {
                return Err(IngestError::RtmpAmfDecode {
                    reason: "truncated AMF0 LongString length",
                });
            }
            let len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
            if data.len() < 5 + len {
                return Err(IngestError::RtmpAmfDecode {
                    reason: "truncated AMF0 LongString payload",
                });
            }
            let s = std::str::from_utf8(&data[5..5 + len])?.to_string();
            Ok((Amf0Value::String(s), 5 + len))
        }
        _ => Err(IngestError::RtmpAmfDecode {
            reason: "unsupported AMF0 type marker",
        }),
    }
}

fn decode_amf0_object_body(data: &[u8], depth: usize) -> Result<(Vec<(String, Amf0Value)>, usize)> {
    let mut props = Vec::new();
    let mut pos = 0usize;

    loop {
        if data.len() - pos < 3 {
            return Err(IngestError::RtmpAmfDecode {
                reason: "unterminated AMF0 object (missing ObjectEnd 0x00 0x00 0x09)",
            });
        }
        let key_len = usize::from(u16::from_be_bytes([data[pos], data[pos + 1]]));
        if key_len == 0 && data[pos + 2] == 0x09 {
            return Ok((props, pos + 3));
        }
        pos += 2;
        if data.len() - pos < key_len {
            return Err(IngestError::RtmpAmfDecode {
                reason: "truncated AMF0 object property key",
            });
        }
        let key = std::str::from_utf8(&data[pos..pos + key_len])?.to_string();
        pos += key_len;
        let (val, consumed) = decode_amf0_depth(&data[pos..], depth)?;
        pos += consumed;
        props.push((key, val));
    }
}

/// Lifecycle state of an [`RtmpIngest`] server session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtmpState {
    /// Waiting for the client's 1-byte C0 and 1536-byte C1 handshake.
    WaitC0C1,
    /// Sent S0+S1+S2; waiting for the client's 1536-byte C2 handshake.
    WaitC2,
    /// Handshake complete; processing RTMP chunk streams and AMF0 commands.
    Connected,
    /// Client invoked `publish`; receiving FLV audio/video media tags.
    Publishing,
    /// Session closed cleanly.
    Closed,
}

#[derive(Debug, Default)]
struct ChunkStreamState {
    timestamp: u32,
    timestamp_delta: u32,
    message_length: u32,
    message_type_id: u8,
    message_stream_id: u32,
    has_extended_timestamp: bool,
    delta_mode: bool,
    buffer: BytesMut,
}

/// Sans-I/O RTMP 1.0 ingest server producing WebRTC RTP packets.
#[derive(Debug)]
pub struct RtmpIngest {
    state: RtmpState,
    in_chunk_size: usize,
    out_chunk_size: usize,
    app: String,
    stream_key: Option<String>,
    chunks: HashMap<u32, ChunkStreamState>,
    recv_buf: BytesMut,
    transmit_queue: VecDeque<Bytes>,
    events: VecDeque<IngestEvent>,
    h264: H264Packetizer,
    video_track: Option<IngestTrack>,
    audio_track: Option<IngestTrack>,
    video_seq_num: u16,
    audio_seq_num: u16,
    mtu: usize,
}

impl Default for RtmpIngest {
    fn default() -> Self {
        Self::new()
    }
}

impl RtmpIngest {
    /// Creates a new RTMP 1.0 ingest server using the default RTP MTU ([`DEFAULT_MTU`]).
    pub fn new() -> Self {
        let h264 = H264Packetizer::new(
            IngestCodec::H264.default_payload_type(),
            0x5254_4D00,
            DEFAULT_MTU,
        )
        .expect("DEFAULT_MTU >= MIN_MTU");

        Self {
            state: RtmpState::WaitC0C1,
            in_chunk_size: DEFAULT_CHUNK_SIZE,
            out_chunk_size: DEFAULT_CHUNK_SIZE,
            app: String::new(),
            stream_key: None,
            chunks: HashMap::new(),
            recv_buf: BytesMut::new(),
            transmit_queue: VecDeque::new(),
            events: VecDeque::new(),
            h264,
            video_track: None,
            audio_track: None,
            video_seq_num: 0,
            audio_seq_num: 0,
            mtu: DEFAULT_MTU,
        }
    }

    /// Configures a custom RTP MTU for outgoing packetized media.
    pub fn with_mtu(mut self, mtu: usize) -> Result<Self> {
        self.h264 =
            H264Packetizer::new(IngestCodec::H264.default_payload_type(), 0x5254_4D00, mtu)?;
        self.mtu = mtu;
        Ok(self)
    }

    /// Returns the current RTMP session state.
    pub fn state(&self) -> RtmpState {
        self.state
    }

    /// Returns the peer's current inbound chunk size.
    pub fn in_chunk_size(&self) -> usize {
        self.in_chunk_size
    }

    /// Returns the application name negotiated during `connect`.
    pub fn app(&self) -> &str {
        &self.app
    }

    /// Returns the stream key announced during `publish`, if any.
    pub fn stream_key(&self) -> Option<&str> {
        self.stream_key.as_deref()
    }

    /// Feeds incoming TCP bytes from the RTMP publisher into the server.
    pub fn feed(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.recv_buf.extend_from_slice(data);

        loop {
            match self.state {
                RtmpState::WaitC0C1 => {
                    if !self.process_c0_c1()? {
                        break;
                    }
                }
                RtmpState::WaitC2 => {
                    if !self.process_c2()? {
                        break;
                    }
                }
                RtmpState::Connected | RtmpState::Publishing => {
                    if !self.try_read_chunk()? {
                        break;
                    }
                }
                RtmpState::Closed => break,
            }
        }

        Ok(())
    }

    /// Returns the next outbound byte buffer ready to send over TCP to the publisher.
    pub fn poll_transmit(&mut self) -> Option<Bytes> {
        self.transmit_queue.pop_front()
    }

    /// Returns the next [`IngestEvent`] emitted by the server.
    pub fn poll_event(&mut self) -> Option<IngestEvent> {
        self.events.pop_front()
    }

    fn process_c0_c1(&mut self) -> Result<bool> {
        if self.recv_buf.len() < 1 + HANDSHAKE_BLOCK_SIZE {
            return Ok(false);
        }
        let c0 = self.recv_buf[0];
        if c0 != RTMP_VERSION {
            return Err(IngestError::RtmpUnsupportedVersion { version: c0 });
        }
        let raw = self.recv_buf.split_to(1 + HANDSHAKE_BLOCK_SIZE);
        let c1 = &raw[1..];

        // Build S0 (1 byte) + S1 (1536 bytes) + S2 (1536 bytes echoing C1).
        let mut resp = BytesMut::with_capacity(1 + HANDSHAKE_BLOCK_SIZE * 2);
        resp.put_u8(RTMP_VERSION);
        // S1: timestamp (4), zero (4), 1528 bytes server random.
        resp.put_u32(0);
        resp.put_u32(0);
        for i in 0..(HANDSHAKE_BLOCK_SIZE - 8) {
            resp.put_u8(((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8);
        }
        // S2: echo C1 timestamp, zero, and C1 random payload.
        resp.extend_from_slice(&c1[..4]);
        resp.put_u32(0);
        resp.extend_from_slice(&c1[8..HANDSHAKE_BLOCK_SIZE]);

        self.transmit_queue.push_back(resp.freeze());
        self.state = RtmpState::WaitC2;
        Ok(true)
    }

    fn process_c2(&mut self) -> Result<bool> {
        if self.recv_buf.len() < HANDSHAKE_BLOCK_SIZE {
            return Ok(false);
        }
        let _c2 = self.recv_buf.split_to(HANDSHAKE_BLOCK_SIZE);
        self.state = RtmpState::Connected;
        Ok(true)
    }

    fn try_read_chunk(&mut self) -> Result<bool> {
        let len = self.recv_buf.len();
        if len < 1 {
            return Ok(false);
        }

        let b0 = self.recv_buf[0];
        let fmt = (b0 >> 6) & 0x03;
        let csid_low = b0 & 0x3F;

        let (csid, mut pos) = match csid_low {
            0 => {
                if len < 2 {
                    return Ok(false);
                }
                (64 + u32::from(self.recv_buf[1]), 2usize)
            }
            1 => {
                if len < 3 {
                    return Ok(false);
                }
                (
                    64 + u32::from(self.recv_buf[1]) + u32::from(self.recv_buf[2]) * 256,
                    3usize,
                )
            }
            other => (u32::from(other), 1usize),
        };

        let prev_exists = self.chunks.contains_key(&csid);
        if fmt != 0 && !prev_exists {
            return Err(IngestError::RtmpMalformedChunk {
                reason: "compressed chunk header (FMT 1/2/3) references unknown CSID",
            });
        }

        let (
            prev_ts,
            prev_delta,
            prev_msg_len,
            prev_type_id,
            prev_stream_id,
            prev_ext_ts,
            prev_delta_mode,
            prev_buffered,
        ) = self
            .chunks
            .get(&csid)
            .map_or((0, 0, 0, 0, 0, false, false, 0), |s| {
                (
                    s.timestamp,
                    s.timestamp_delta,
                    s.message_length,
                    s.message_type_id,
                    s.message_stream_id,
                    s.has_extended_timestamp,
                    s.delta_mode,
                    s.buffer.len(),
                )
            });

        let (
            timestamp,
            timestamp_delta,
            message_length,
            message_type_id,
            message_stream_id,
            has_extended_timestamp,
            delta_mode,
            reset_buffer,
        ) = match fmt {
            0 => {
                if len < pos + 11 {
                    return Ok(false);
                }
                let ts_raw = read_u24_be(&self.recv_buf[pos..pos + 3]);
                let msg_len = read_u24_be(&self.recv_buf[pos + 3..pos + 6]);
                let type_id = self.recv_buf[pos + 6];
                let stream_id = u32::from_le_bytes([
                    self.recv_buf[pos + 7],
                    self.recv_buf[pos + 8],
                    self.recv_buf[pos + 9],
                    self.recv_buf[pos + 10],
                ]);
                pos += 11;

                let has_ext = ts_raw == 0xFF_FFFF;
                let ts = if has_ext {
                    if len < pos + 4 {
                        return Ok(false);
                    }
                    let ext = u32::from_be_bytes([
                        self.recv_buf[pos],
                        self.recv_buf[pos + 1],
                        self.recv_buf[pos + 2],
                        self.recv_buf[pos + 3],
                    ]);
                    pos += 4;
                    ext
                } else {
                    ts_raw
                };
                (ts, 0, msg_len, type_id, stream_id, has_ext, false, true)
            }
            1 => {
                if len < pos + 7 {
                    return Ok(false);
                }
                let delta_raw = read_u24_be(&self.recv_buf[pos..pos + 3]);
                let msg_len = read_u24_be(&self.recv_buf[pos + 3..pos + 6]);
                let type_id = self.recv_buf[pos + 6];
                pos += 7;

                let has_ext = delta_raw == 0xFF_FFFF;
                let delta = if has_ext {
                    if len < pos + 4 {
                        return Ok(false);
                    }
                    let ext = u32::from_be_bytes([
                        self.recv_buf[pos],
                        self.recv_buf[pos + 1],
                        self.recv_buf[pos + 2],
                        self.recv_buf[pos + 3],
                    ]);
                    pos += 4;
                    ext
                } else {
                    delta_raw
                };
                let ts = prev_ts.wrapping_add(delta);
                (
                    ts,
                    delta,
                    msg_len,
                    type_id,
                    prev_stream_id,
                    has_ext,
                    true,
                    true,
                )
            }
            2 => {
                if len < pos + 3 {
                    return Ok(false);
                }
                let delta_raw = read_u24_be(&self.recv_buf[pos..pos + 3]);
                pos += 3;

                let has_ext = delta_raw == 0xFF_FFFF;
                let delta = if has_ext {
                    if len < pos + 4 {
                        return Ok(false);
                    }
                    let ext = u32::from_be_bytes([
                        self.recv_buf[pos],
                        self.recv_buf[pos + 1],
                        self.recv_buf[pos + 2],
                        self.recv_buf[pos + 3],
                    ]);
                    pos += 4;
                    ext
                } else {
                    delta_raw
                };
                let ts = prev_ts.wrapping_add(delta);
                (
                    ts,
                    delta,
                    prev_msg_len,
                    prev_type_id,
                    prev_stream_id,
                    has_ext,
                    true,
                    true,
                )
            }
            _ => {
                // FMT 3: continuation or repeated header.
                let mut ts = prev_ts;
                let mut delta = prev_delta;
                if prev_ext_ts {
                    if len < pos + 4 {
                        return Ok(false);
                    }
                    let ext = u32::from_be_bytes([
                        self.recv_buf[pos],
                        self.recv_buf[pos + 1],
                        self.recv_buf[pos + 2],
                        self.recv_buf[pos + 3],
                    ]);
                    pos += 4;
                    if prev_buffered == 0 {
                        if prev_delta_mode {
                            delta = ext;
                            ts = prev_ts.wrapping_add(delta);
                        } else {
                            ts = ext;
                        }
                    }
                } else if prev_buffered == 0 {
                    ts = prev_ts.wrapping_add(delta);
                }
                (
                    ts,
                    delta,
                    prev_msg_len,
                    prev_type_id,
                    prev_stream_id,
                    prev_ext_ts,
                    prev_delta_mode,
                    false,
                )
            }
        };

        let msg_len_usize = message_length as usize;
        if msg_len_usize > MAX_RTMP_MESSAGE_SIZE {
            return Err(IngestError::FrameTooLarge {
                size: msg_len_usize,
                limit: MAX_RTMP_MESSAGE_SIZE,
            });
        }

        let already = if reset_buffer { 0 } else { prev_buffered };
        let remaining = msg_len_usize.saturating_sub(already);
        let chunk_payload_len = remaining.min(self.in_chunk_size);

        if len < pos + chunk_payload_len {
            return Ok(false);
        }

        // Full chunk is available — consume header and payload bytes.
        let _header = self.recv_buf.split_to(pos);
        let chunk_payload = self.recv_buf.split_to(chunk_payload_len);

        let entry = self.chunks.entry(csid).or_default();
        if reset_buffer {
            entry.buffer.clear();
        }
        entry.timestamp = timestamp;
        entry.timestamp_delta = timestamp_delta;
        entry.message_length = message_length;
        entry.message_type_id = message_type_id;
        entry.message_stream_id = message_stream_id;
        entry.has_extended_timestamp = has_extended_timestamp;
        entry.delta_mode = delta_mode;
        entry.buffer.extend_from_slice(&chunk_payload);

        if entry.buffer.len() >= msg_len_usize {
            let payload = entry.buffer.split_to(msg_len_usize).freeze();
            entry.buffer.clear();
            self.dispatch_message(message_type_id, timestamp, message_stream_id, payload)?;
        }

        Ok(true)
    }

    fn dispatch_message(
        &mut self,
        type_id: u8,
        timestamp_ms: u32,
        stream_id: u32,
        payload: Bytes,
    ) -> Result<()> {
        match type_id {
            MSG_SET_CHUNK_SIZE => {
                if payload.len() < 4 {
                    return Err(IngestError::RtmpMalformedChunk {
                        reason: "SetChunkSize payload shorter than 4 bytes",
                    });
                }
                let raw = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let size = raw & 0x7FFF_FFFF;
                if size == 0 || size > 0x0100_0000 {
                    return Err(IngestError::RtmpChunkSizeOutOfRange { size: raw });
                }
                self.in_chunk_size = size as usize;
            }
            MSG_ABORT => {
                if payload.len() >= 4 {
                    let abort_csid =
                        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    if let Some(st) = self.chunks.get_mut(&abort_csid) {
                        st.buffer.clear();
                    }
                }
            }
            MSG_ACK | MSG_USER_CONTROL | MSG_WINDOW_ACK_SIZE | MSG_SET_PEER_BANDWIDTH => {
                // Protocol control messages acknowledged/ignored safely.
            }
            MSG_COMMAND_AMF0 => {
                self.handle_amf0_command(stream_id, &payload)?;
            }
            MSG_COMMAND_AMF3 => {
                // AMF3 command messages begin with a 1-byte 0x00 prefix before AMF0 payload.
                let body = if payload.first() == Some(&0) {
                    &payload[1..]
                } else {
                    &payload[..]
                };
                self.handle_amf0_command(stream_id, body)?;
            }
            MSG_VIDEO => {
                self.handle_flv_video(timestamp_ms, &payload)?;
            }
            MSG_AUDIO => {
                self.handle_flv_audio(timestamp_ms, &payload)?;
            }
            _ => {
                // Metadata (type 18) or other non-media messages are ignored safely.
            }
        }
        Ok(())
    }

    fn handle_amf0_command(&mut self, stream_id: u32, body: &[u8]) -> Result<()> {
        let values = decode_amf0_sequence(body)?;
        let Some(cmd) = values.first().and_then(Amf0Value::as_str) else {
            return Err(IngestError::RtmpAmfDecode {
                reason: "RTMP command message missing command name string",
            });
        };
        let tx_id = values.get(1).and_then(Amf0Value::as_f64).unwrap_or(0.0);

        match cmd {
            "connect" => {
                if let Some(app) = values
                    .get(2)
                    .and_then(|obj| obj.get_property("app"))
                    .and_then(Amf0Value::as_str)
                {
                    self.app = app.to_string();
                }

                // Send WindowAckSize, SetPeerBandwidth, and SetChunkSize.
                self.send_protocol_control(MSG_WINDOW_ACK_SIZE, &2_500_000u32.to_be_bytes());
                let mut bw = [0u8; 5];
                bw[..4].copy_from_slice(&2_500_000u32.to_be_bytes());
                bw[4] = 2; // Dynamic
                self.send_protocol_control(MSG_SET_PEER_BANDWIDTH, &bw);
                self.send_protocol_control(
                    MSG_SET_CHUNK_SIZE,
                    &(SERVER_OUT_CHUNK_SIZE as u32).to_be_bytes(),
                );
                self.out_chunk_size = SERVER_OUT_CHUNK_SIZE;

                let props = Amf0Value::Object(vec![
                    ("fmsVer".into(), Amf0Value::String("FMS/3,0,1,123".into())),
                    ("capabilities".into(), Amf0Value::Number(31.0)),
                ]);
                let info = Amf0Value::Object(vec![
                    ("level".into(), Amf0Value::String("status".into())),
                    (
                        "code".into(),
                        Amf0Value::String("NetConnection.Connect.Success".into()),
                    ),
                    (
                        "description".into(),
                        Amf0Value::String("Connection succeeded.".into()),
                    ),
                    ("objectEncoding".into(), Amf0Value::Number(0.0)),
                ]);
                self.send_amf0_command(
                    3,
                    0,
                    &[
                        Amf0Value::String("_result".into()),
                        Amf0Value::Number(tx_id),
                        props,
                        info,
                    ],
                );
            }
            "releaseStream" | "FCPublish" => {
                self.send_amf0_command(
                    3,
                    0,
                    &[
                        Amf0Value::String("_result".into()),
                        Amf0Value::Number(tx_id),
                        Amf0Value::Null,
                        Amf0Value::Undefined,
                    ],
                );
            }
            "createStream" => {
                self.send_amf0_command(
                    3,
                    0,
                    &[
                        Amf0Value::String("_result".into()),
                        Amf0Value::Number(tx_id),
                        Amf0Value::Null,
                        Amf0Value::Number(1.0),
                    ],
                );
            }
            "publish" => {
                let key = values
                    .get(3)
                    .and_then(Amf0Value::as_str)
                    .unwrap_or("")
                    .to_string();
                self.stream_key = Some(key.clone());
                self.state = RtmpState::Publishing;

                let status = Amf0Value::Object(vec![
                    ("level".into(), Amf0Value::String("status".into())),
                    (
                        "code".into(),
                        Amf0Value::String("NetStream.Publish.Start".into()),
                    ),
                    (
                        "description".into(),
                        Amf0Value::String(format!("Publishing {key}")),
                    ),
                ]);
                self.send_amf0_command(
                    5,
                    stream_id,
                    &[
                        Amf0Value::String("onStatus".into()),
                        Amf0Value::Number(0.0),
                        Amf0Value::Null,
                        status,
                    ],
                );

                self.events.push_back(IngestEvent::StreamPublished {
                    app: self.app.clone(),
                    stream_key: key,
                });
            }
            "FCUnpublish" | "deleteStream" => {
                self.state = RtmpState::Closed;
                self.events.push_back(IngestEvent::Closed);
            }
            _ => {}
        }

        Ok(())
    }

    fn handle_flv_video(&mut self, timestamp_ms: u32, payload: &[u8]) -> Result<()> {
        if payload.is_empty() {
            return Err(IngestError::RtmpMalformedFlvTag {
                reason: "empty FLV video tag",
            });
        }

        let b0 = payload[0];
        let is_ex_header = (b0 & 0x80) != 0;

        if is_ex_header {
            // Enhanced-RTMP Video ExHeader: [isEx(1) | frameType(3) | packetType(4)] [FourCC: 4 bytes]
            if payload.len() < 5 {
                return Err(IngestError::RtmpMalformedFlvTag {
                    reason: "Enhanced-RTMP video tag shorter than 5 bytes",
                });
            }
            let packet_type = b0 & 0x0F;
            let fourcc = [payload[1], payload[2], payload[3], payload[4]];
            let codec = match &fourcc {
                b"hvc1" => IngestCodec::H265,
                b"av01" => IngestCodec::Av1,
                b"vp09" => IngestCodec::Vp9,
                b"avc1" => IngestCodec::H264,
                _ => {
                    return Err(IngestError::RtmpUnsupportedCodec {
                        codec_id: u32::from_be_bytes(fourcc),
                    });
                }
            };

            let track_id = self.ensure_video_track(codec, None);

            match packet_type {
                0 => {
                    // SequenceStart
                    if codec == IngestCodec::H264 && payload.len() > 5 {
                        self.h264.parse_avcc_config(&payload[5..])?;
                    }
                }
                1 => {
                    // CodedFrames (H.264/H.265 carry a 3-byte signed composition time offset)
                    let (cts_ms, data_offset) =
                        if matches!(codec, IngestCodec::H264 | IngestCodec::H265) {
                            if payload.len() < 8 {
                                return Err(IngestError::RtmpMalformedFlvTag {
                                    reason: "Enhanced-RTMP CodedFrames missing 3-byte CTS",
                                });
                            }
                            (read_i24_be(&payload[5..8]), 8usize)
                        } else {
                            (0, 5usize)
                        };
                    let rtp_ts = ms_to_90khz(timestamp_ms, cts_ms);
                    self.emit_video_frame(track_id, codec, &payload[data_offset..], rtp_ts)?;
                }
                3 => {
                    // CodedFramesX (no composition time offset)
                    let rtp_ts = ms_to_90khz(timestamp_ms, 0);
                    self.emit_video_frame(track_id, codec, &payload[5..], rtp_ts)?;
                }
                _ => {}
            }
            return Ok(());
        }

        // Legacy FLV video header.
        let codec_id = b0 & 0x0F;
        match codec_id {
            7 => {
                // AVC (H.264)
                if payload.len() < 5 {
                    return Err(IngestError::RtmpMalformedFlvTag {
                        reason: "FLV AVC video tag shorter than 5 bytes",
                    });
                }
                let avc_packet_type = payload[1];
                let cts_ms = read_i24_be(&payload[2..5]);
                let body = &payload[5..];

                match avc_packet_type {
                    0 => {
                        self.h264.parse_avcc_config(body)?;
                        let fmtp = self.h264.fmtp();
                        self.ensure_video_track(IngestCodec::H264, fmtp);
                    }
                    1 => {
                        let track_id = self.ensure_video_track(IngestCodec::H264, self.h264.fmtp());
                        let rtp_ts = ms_to_90khz(timestamp_ms, cts_ms);
                        let packets = self.h264.packetize_avcc(body, rtp_ts)?;
                        for packet in packets {
                            self.events
                                .push_back(IngestEvent::RtpPacket { track_id, packet });
                        }
                    }
                    2 => {
                        // AVC end of sequence.
                    }
                    _ => {
                        return Err(IngestError::RtmpMalformedFlvTag {
                            reason: "unknown AVC packet type",
                        });
                    }
                }
            }
            12 => {
                // Legacy non-standard HEVC over FLV (codec_id = 12).
                if payload.len() < 5 {
                    return Err(IngestError::RtmpMalformedFlvTag {
                        reason: "FLV HEVC video tag shorter than 5 bytes",
                    });
                }
                let packet_type = payload[1];
                let cts_ms = read_i24_be(&payload[2..5]);
                let track_id = self.ensure_video_track(IngestCodec::H265, None);
                if packet_type == 1 {
                    let rtp_ts = ms_to_90khz(timestamp_ms, cts_ms);
                    self.emit_video_frame(track_id, IngestCodec::H265, &payload[5..], rtp_ts)?;
                }
            }
            other => {
                return Err(IngestError::RtmpUnsupportedCodec {
                    codec_id: u32::from(other),
                });
            }
        }

        Ok(())
    }

    fn emit_video_frame(
        &mut self,
        track_id: u8,
        codec: IngestCodec,
        data: &[u8],
        rtp_ts: u32,
    ) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if codec == IngestCodec::H264 {
            let packets = self.h264.packetize_avcc(data, rtp_ts)?;
            for packet in packets {
                self.events
                    .push_back(IngestEvent::RtpPacket { track_id, packet });
            }
            return Ok(());
        }

        let (payload_type, ssrc) = self
            .video_track
            .as_ref()
            .map_or((codec.default_payload_type(), 0x5254_4D00), |t| {
                (t.payload_type, t.ssrc)
            });
        let max_payload = self.mtu.saturating_sub(12).max(1);
        let chunks: Vec<&[u8]> = data.chunks(max_payload).collect();
        let total = chunks.len();

        for (idx, chunk) in chunks.into_iter().enumerate() {
            let seq = self.video_seq_num;
            self.video_seq_num = self.video_seq_num.wrapping_add(1);
            let packet = Packet {
                header: Header {
                    version: RTP_VERSION,
                    marker: idx + 1 == total,
                    payload_type,
                    sequence_number: seq,
                    timestamp: rtp_ts,
                    ssrc,
                    ..Header::default()
                },
                payload: Bytes::copy_from_slice(chunk),
            };
            self.events
                .push_back(IngestEvent::RtpPacket { track_id, packet });
        }

        Ok(())
    }

    fn handle_flv_audio(&mut self, timestamp_ms: u32, payload: &[u8]) -> Result<()> {
        if payload.is_empty() {
            return Err(IngestError::RtmpMalformedFlvTag {
                reason: "empty FLV audio tag",
            });
        }

        let b0 = payload[0];
        let sound_format = (b0 >> 4) & 0x0F;

        match sound_format {
            9 => {
                // Enhanced-RTMP Audio ExHeader: [soundFormat=9(4) | packetType(4)] [FourCC: 4 bytes]
                if payload.len() < 5 {
                    return Err(IngestError::RtmpMalformedFlvTag {
                        reason: "Enhanced-RTMP audio tag shorter than 5 bytes",
                    });
                }
                let packet_type = b0 & 0x0F;
                let fourcc = [payload[1], payload[2], payload[3], payload[4]];
                let codec = match &fourcc {
                    b"Opus" => IngestCodec::Opus,
                    b"mp4a" => IngestCodec::Aac,
                    _ => {
                        return Err(IngestError::RtmpUnsupportedCodec {
                            codec_id: u32::from_be_bytes(fourcc),
                        });
                    }
                };
                let (track_id, clock_rate, payload_type, ssrc) =
                    self.ensure_audio_track(codec, codec.default_clock_rate());

                if packet_type == 1 && payload.len() > 5 {
                    let rtp_ts = ms_to_clock(timestamp_ms, clock_rate);
                    let rtp_payload = if codec == IngestCodec::Aac {
                        wrap_aac_rfc3640(&payload[5..])
                    } else {
                        Bytes::copy_from_slice(&payload[5..])
                    };
                    self.emit_audio_packet(track_id, payload_type, ssrc, rtp_ts, rtp_payload);
                }
            }
            10 => {
                // Legacy FLV AAC
                if payload.len() < 2 {
                    return Err(IngestError::RtmpMalformedFlvTag {
                        reason: "FLV AAC audio tag shorter than 2 bytes",
                    });
                }
                let aac_packet_type = payload[1];
                let body = &payload[2..];
                match aac_packet_type {
                    0 => {
                        let sample_rate = parse_aac_audio_specific_config(body).unwrap_or(48_000);
                        self.ensure_audio_track(IngestCodec::Aac, sample_rate);
                    }
                    1 => {
                        let (track_id, clock_rate, payload_type, ssrc) =
                            self.ensure_audio_track(IngestCodec::Aac, 48_000);
                        if !body.is_empty() {
                            let rtp_ts = ms_to_clock(timestamp_ms, clock_rate);
                            let rtp_payload = wrap_aac_rfc3640(body);
                            self.emit_audio_packet(
                                track_id,
                                payload_type,
                                ssrc,
                                rtp_ts,
                                rtp_payload,
                            );
                        }
                    }
                    _ => {
                        return Err(IngestError::RtmpMalformedFlvTag {
                            reason: "unknown FLV AAC packet type",
                        });
                    }
                }
            }
            13 => {
                // Non-standard FLV Opus (payload[1..])
                let (track_id, clock_rate, payload_type, ssrc) =
                    self.ensure_audio_track(IngestCodec::Opus, 48_000);
                if payload.len() > 1 {
                    let rtp_ts = ms_to_clock(timestamp_ms, clock_rate);
                    self.emit_audio_packet(
                        track_id,
                        payload_type,
                        ssrc,
                        rtp_ts,
                        Bytes::copy_from_slice(&payload[1..]),
                    );
                }
            }
            other => {
                return Err(IngestError::RtmpUnsupportedCodec {
                    codec_id: u32::from(other),
                });
            }
        }

        Ok(())
    }

    fn ensure_video_track(&mut self, codec: IngestCodec, fmtp: Option<String>) -> u8 {
        if let Some(track) = &mut self.video_track {
            if track.fmtp.is_none() && fmtp.is_some() {
                track.fmtp = fmtp;
            }
            return track.track_id;
        }
        let track_id = u8::from(self.audio_track.is_some());
        let track = IngestTrack {
            track_id,
            codec,
            clock_rate: codec.default_clock_rate(),
            payload_type: codec.default_payload_type(),
            ssrc: 0x5254_4D00,
            fmtp,
        };
        self.video_track = Some(track.clone());
        self.events.push_back(IngestEvent::TrackDiscovered(track));
        track_id
    }

    fn ensure_audio_track(&mut self, codec: IngestCodec, clock_rate: u32) -> (u8, u32, u8, u32) {
        if let Some(track) = &self.audio_track {
            return (
                track.track_id,
                track.clock_rate,
                track.payload_type,
                track.ssrc,
            );
        }
        let track_id = u8::from(self.video_track.is_some());
        let track = IngestTrack {
            track_id,
            codec,
            clock_rate,
            payload_type: codec.default_payload_type(),
            ssrc: 0x5254_4D01,
            fmtp: None,
        };
        let ret = (
            track.track_id,
            track.clock_rate,
            track.payload_type,
            track.ssrc,
        );
        self.audio_track = Some(track.clone());
        self.events.push_back(IngestEvent::TrackDiscovered(track));
        ret
    }

    fn emit_audio_packet(
        &mut self,
        track_id: u8,
        payload_type: u8,
        ssrc: u32,
        timestamp: u32,
        payload: Bytes,
    ) {
        let seq = self.audio_seq_num;
        self.audio_seq_num = self.audio_seq_num.wrapping_add(1);
        let packet = Packet {
            header: Header {
                version: RTP_VERSION,
                marker: true,
                payload_type,
                sequence_number: seq,
                timestamp,
                ssrc,
                ..Header::default()
            },
            payload,
        };
        self.events
            .push_back(IngestEvent::RtpPacket { track_id, packet });
    }

    fn send_protocol_control(&mut self, type_id: u8, body: &[u8]) {
        let bytes = write_rtmp_message(2, 0, type_id, 0, body, self.out_chunk_size);
        self.transmit_queue.push_back(bytes);
    }

    fn send_amf0_command(&mut self, csid: u32, stream_id: u32, values: &[Amf0Value]) {
        let mut body = BytesMut::new();
        for v in values {
            encode_amf0(v, &mut body);
        }
        let bytes = write_rtmp_message(
            csid,
            0,
            MSG_COMMAND_AMF0,
            stream_id,
            &body,
            self.out_chunk_size,
        );
        self.transmit_queue.push_back(bytes);
    }
}

/// Serializes an RTMP message into one or more chunks (FMT 0 followed by FMT 3 continuations).
pub fn write_rtmp_message(
    csid: u32,
    timestamp: u32,
    message_type_id: u8,
    message_stream_id: u32,
    payload: &[u8],
    chunk_size: usize,
) -> Bytes {
    let chunk_size = chunk_size.max(1);
    let mut out = BytesMut::with_capacity(payload.len() + 32);
    let use_ext_ts = timestamp >= 0xFF_FFFF;
    let ts_field = if use_ext_ts { 0xFF_FFFF } else { timestamp };

    // First chunk (FMT 0).
    write_basic_header(0, csid, &mut out);
    write_u24_be(ts_field, &mut out);
    write_u24_be(payload.len() as u32, &mut out);
    out.put_u8(message_type_id);
    out.put_u32_le(message_stream_id);
    if use_ext_ts {
        out.put_u32(timestamp);
    }

    if payload.is_empty() {
        return out.freeze();
    }

    let first_end = payload.len().min(chunk_size);
    out.extend_from_slice(&payload[..first_end]);

    let mut offset = first_end;
    while offset < payload.len() {
        write_basic_header(3, csid, &mut out);
        if use_ext_ts {
            out.put_u32(timestamp);
        }
        let end = (offset + chunk_size).min(payload.len());
        out.extend_from_slice(&payload[offset..end]);
        offset = end;
    }

    out.freeze()
}

fn write_basic_header(fmt: u8, csid: u32, out: &mut BytesMut) {
    let fmt_bits = (fmt & 0x03) << 6;
    if csid < 64 {
        out.put_u8(fmt_bits | (csid as u8));
    } else if csid < 320 {
        out.put_u8(fmt_bits);
        out.put_u8((csid - 64) as u8);
    } else {
        let v = csid - 64;
        out.put_u8(fmt_bits | 1);
        out.put_u8((v & 0xFF) as u8);
        out.put_u8(((v >> 8) & 0xFF) as u8);
    }
}

fn read_u24_be(b: &[u8]) -> u32 {
    (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2])
}

fn read_i24_be(b: &[u8]) -> i32 {
    let raw = read_u24_be(b);
    if (raw & 0x80_0000) != 0 {
        (raw | 0xFF00_0000) as i32
    } else {
        raw as i32
    }
}

fn write_u24_be(val: u32, out: &mut BytesMut) {
    out.put_u8(((val >> 16) & 0xFF) as u8);
    out.put_u8(((val >> 8) & 0xFF) as u8);
    out.put_u8((val & 0xFF) as u8);
}

fn ms_to_90khz(timestamp_ms: u32, cts_ms: i32) -> u32 {
    let total_ms = (i64::from(timestamp_ms) + i64::from(cts_ms)).max(0) as u64;
    total_ms.wrapping_mul(90) as u32
}

fn ms_to_clock(timestamp_ms: u32, clock_rate: u32) -> u32 {
    (u64::from(timestamp_ms) * u64::from(clock_rate) / 1000) as u32
}

/// Wraps a raw AAC access unit in an RFC 3640 `aac-hbr` RTP payload (2-byte AU-headers-length
/// + 2-byte AU-header).
fn wrap_aac_rfc3640(raw_aac: &[u8]) -> Bytes {
    let au_len = raw_aac.len();
    let mut out = BytesMut::with_capacity(4 + au_len);
    // AU-headers-length = 16 bits (1 AU-header of 13-bit size + 3-bit index).
    out.put_u16(16);
    out.put_u8(((au_len >> 5) & 0xFF) as u8);
    out.put_u8(((au_len & 0x1F) << 3) as u8);
    out.extend_from_slice(raw_aac);
    out.freeze()
}

/// Parses sampling frequency from an ISO/IEC 14496-3 AudioSpecificConfig.
fn parse_aac_audio_specific_config(cfg: &[u8]) -> Option<u32> {
    if cfg.len() < 2 {
        return None;
    }
    const FREQS: [u32; 13] = [
        96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025,
        8_000, 7_350,
    ];
    let freq_idx = (((cfg[0] & 0x07) << 1) | ((cfg[1] >> 7) & 0x01)) as usize;
    FREQS.get(freq_idx).copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtp::codec::h264::H264Packet;
    use rtp::packetizer::Depacketizer;

    fn encode_command(values: &[Amf0Value]) -> Bytes {
        let mut buf = BytesMut::new();
        for v in values {
            encode_amf0(v, &mut buf);
        }
        buf.freeze()
    }

    #[test]
    fn amf0_roundtrip_all_types() {
        let vals = vec![
            Amf0Value::String("connect".into()),
            Amf0Value::Number(1.0),
            Amf0Value::Boolean(true),
            Amf0Value::Null,
            Amf0Value::Object(vec![
                ("app".into(), Amf0Value::String("live".into())),
                (
                    "tcUrl".into(),
                    Amf0Value::String("rtmp://127.0.0.1/live".into()),
                ),
            ]),
            Amf0Value::EcmaArray(vec![("width".into(), Amf0Value::Number(1920.0))]),
        ];

        let mut buf = BytesMut::new();
        for v in &vals {
            encode_amf0(v, &mut buf);
        }
        let decoded = decode_amf0_sequence(&buf).unwrap();
        assert_eq!(decoded, vals);
    }

    #[test]
    fn full_rtmp_publish_and_fragmented_h264_idr_to_rtp() {
        let mut server = RtmpIngest::new().with_mtu(100).unwrap();
        assert_eq!(server.state(), RtmpState::WaitC0C1);

        // 1. Handshake: C0 + C1.
        let mut c0c1 = vec![RTMP_VERSION];
        c0c1.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0]);
        c0c1.resize(1 + HANDSHAKE_BLOCK_SIZE, 0xAB);
        server.feed(&c0c1).unwrap();
        assert_eq!(server.state(), RtmpState::WaitC2);

        let s0s1s2 = server.poll_transmit().unwrap();
        assert_eq!(s0s1s2.len(), 1 + HANDSHAKE_BLOCK_SIZE * 2);
        assert_eq!(s0s1s2[0], RTMP_VERSION);
        // S2 echoes C1 timestamp.
        assert_eq!(
            &s0s1s2[1 + HANDSHAKE_BLOCK_SIZE..1 + HANDSHAKE_BLOCK_SIZE + 4],
            &[0x11, 0x22, 0x33, 0x44]
        );

        // Client sends C2.
        let c2 = s0s1s2.slice(1..1 + HANDSHAKE_BLOCK_SIZE);
        server.feed(&c2).unwrap();
        assert_eq!(server.state(), RtmpState::Connected);

        // 2. Client sends SetChunkSize (4096) + connect + createStream + publish.
        let set_cs = write_rtmp_message(2, 0, MSG_SET_CHUNK_SIZE, 0, &4096u32.to_be_bytes(), 128);
        let connect_cmd = encode_command(&[
            Amf0Value::String("connect".into()),
            Amf0Value::Number(1.0),
            Amf0Value::Object(vec![("app".into(), Amf0Value::String("live".into()))]),
        ]);
        let connect_msg = write_rtmp_message(3, 0, MSG_COMMAND_AMF0, 0, &connect_cmd, 4096);

        let create_cmd = encode_command(&[
            Amf0Value::String("createStream".into()),
            Amf0Value::Number(2.0),
            Amf0Value::Null,
        ]);
        let create_msg = write_rtmp_message(3, 0, MSG_COMMAND_AMF0, 0, &create_cmd, 4096);

        let publish_cmd = encode_command(&[
            Amf0Value::String("publish".into()),
            Amf0Value::Number(3.0),
            Amf0Value::Null,
            Amf0Value::String("stream_key_42".into()),
            Amf0Value::String("live".into()),
        ]);
        let publish_msg = write_rtmp_message(8, 0, MSG_COMMAND_AMF0, 1, &publish_cmd, 4096);

        let mut wire = BytesMut::new();
        wire.extend_from_slice(&set_cs);
        wire.extend_from_slice(&connect_msg);
        wire.extend_from_slice(&create_msg);
        wire.extend_from_slice(&publish_msg);

        // Feed split across small TCP chunks to exercise partial chunk reassembly.
        for chunk in wire.chunks(19) {
            server.feed(chunk).unwrap();
        }

        assert_eq!(server.state(), RtmpState::Publishing);
        assert_eq!(server.in_chunk_size(), 4096);
        assert_eq!(server.app(), "live");
        assert_eq!(server.stream_key(), Some("stream_key_42"));

        // Verify server emitted StreamPublished and queued responses including onStatus.
        assert_eq!(
            server.poll_event(),
            Some(IngestEvent::StreamPublished {
                app: "live".into(),
                stream_key: "stream_key_42".into(),
            })
        );
        let mut outbound = Vec::new();
        while let Some(buf) = server.poll_transmit() {
            outbound.extend_from_slice(&buf);
        }
        assert!(memchr::memmem::find(&outbound, b"NetConnection.Connect.Success").is_some());
        assert!(memchr::memmem::find(&outbound, b"NetStream.Publish.Start").is_some());

        // 3. Send FLV AVC Sequence Header (SPS + PPS).
        let sps = [0x67, 0x42, 0xC0, 0x1F, 0xD9, 0x01];
        let pps = [0x68, 0xCE, 0x3C, 0x80];
        let mut avc_seq = vec![0x17, 0x00, 0x00, 0x00, 0x00]; // keyframe + AVC + seq header + cts=0
        avc_seq.extend_from_slice(&[1, 0x42, 0xC0, 0x1F, 0xFF, 0xE1]);
        avc_seq.extend_from_slice(&(sps.len() as u16).to_be_bytes());
        avc_seq.extend_from_slice(&sps);
        avc_seq.push(1);
        avc_seq.extend_from_slice(&(pps.len() as u16).to_be_bytes());
        avc_seq.extend_from_slice(&pps);

        let seq_msg = write_rtmp_message(6, 0, MSG_VIDEO, 1, &avc_seq, 4096);
        server.feed(&seq_msg).unwrap();

        match server.poll_event().unwrap() {
            IngestEvent::TrackDiscovered(track) => {
                assert_eq!(track.codec, IngestCodec::H264);
                assert_eq!(track.clock_rate, 90_000);
                assert!(
                    track
                        .fmtp
                        .as_deref()
                        .unwrap()
                        .contains("profile-level-id=42c01f")
                );
            }
            other => panic!("expected H264 TrackDiscovered, got {other:?}"),
        }

        // 4. Send fragmented IDR frame (250 bytes > MTU 100) at ts=1000ms, cts=33ms.
        let mut idr_nalu = vec![0x65];
        idr_nalu.extend((0..249u8).map(|i| i.wrapping_mul(7)));

        let mut flv_idr = vec![0x17, 0x01, 0x00, 0x00, 33]; // keyframe + AVC NALU + cts=33ms
        flv_idr.extend_from_slice(&(idr_nalu.len() as u32).to_be_bytes());
        flv_idr.extend_from_slice(&idr_nalu);

        let idr_msg = write_rtmp_message(6, 1000, MSG_VIDEO, 1, &flv_idr, 4096);
        server.feed(&idr_msg).unwrap();

        let mut rtp_packets = Vec::new();
        while let Some(ev) = server.poll_event() {
            if let IngestEvent::RtpPacket { track_id, packet } = ev {
                assert_eq!(track_id, 0);
                rtp_packets.push(packet);
            }
        }

        // SPS (1) + PPS (1) + FU-A fragments of 250-byte IDR (>= 3) = >= 5 packets.
        assert!(rtp_packets.len() >= 5);
        assert_eq!(rtp_packets[0].payload.as_ref(), &sps);
        assert_eq!(rtp_packets[1].payload.as_ref(), &pps);
        assert!(rtp_packets.last().unwrap().header.marker);
        // Expected 90 kHz timestamp: (1000 + 33) * 90 = 92_970.
        for p in &rtp_packets {
            assert_eq!(p.header.timestamp, 92_970);
            assert!(p.payload.len() <= 100 - 12);
        }

        // Reassemble FU-A IDR fragments via rtci-rtp's H264Packet depacketizer.
        let mut depkt = H264Packet::default();
        let mut reassembled = Vec::new();
        for p in &rtp_packets[2..] {
            reassembled.extend_from_slice(&depkt.depacketize(&p.payload).unwrap());
        }
        assert_eq!(
            crate::h264::split_annex_b(&reassembled),
            vec![idr_nalu.as_slice()]
        );
    }

    #[test]
    fn enhanced_rtmp_hevc_and_opus_detection() {
        let mut server = RtmpIngest::new();
        let mut hs = vec![RTMP_VERSION];
        hs.resize(1 + HANDSHAKE_BLOCK_SIZE, 0);
        server.feed(&hs).unwrap();
        let _ = server.poll_transmit();
        server.feed(&vec![0u8; HANDSHAKE_BLOCK_SIZE]).unwrap();

        // Enhanced-RTMP Video: ExHeader keyframe(1) + CodedFramesX(3) + FourCC "hvc1".
        let mut hevc_tag = vec![0x80 | (1 << 4) | 3];
        hevc_tag.extend_from_slice(b"hvc1");
        hevc_tag.extend_from_slice(&[0x26, 0x01, 0xAF, 0x08]);
        server
            .feed(&write_rtmp_message(6, 500, MSG_VIDEO, 1, &hevc_tag, 128))
            .unwrap();

        // Enhanced-RTMP Audio: soundFormat=9, packetType=1 (CodedFrames), FourCC "Opus".
        let mut opus_tag = vec![(9 << 4) | 1];
        opus_tag.extend_from_slice(b"Opus");
        opus_tag.extend_from_slice(&[0xFC, 0xAA, 0xBB]);
        server
            .feed(&write_rtmp_message(4, 500, MSG_AUDIO, 1, &opus_tag, 128))
            .unwrap();

        let events: Vec<_> = std::iter::from_fn(|| server.poll_event()).collect();
        assert!(events.iter().any(|e| matches!(
            e,
            IngestEvent::TrackDiscovered(t) if t.codec == IngestCodec::H265
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            IngestEvent::TrackDiscovered(t) if t.codec == IngestCodec::Opus
        )));
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, IngestEvent::RtpPacket { .. }))
                .count(),
            2
        );
    }

    #[test]
    fn rejects_invalid_version_and_truncated_amf0() {
        let mut server = RtmpIngest::new();
        let mut bad = vec![4u8];
        bad.resize(1 + HANDSHAKE_BLOCK_SIZE, 0);
        assert!(matches!(
            server.feed(&bad),
            Err(IngestError::RtmpUnsupportedVersion { version: 4 })
        ));

        assert!(matches!(
            decode_amf0(&[0x00, 0x01, 0x02]),
            Err(IngestError::RtmpAmfDecode { .. })
        ));
        assert!(matches!(
            decode_amf0(&[0x03, 0x00, 0x03, b'a', b'b']),
            Err(IngestError::RtmpAmfDecode { .. })
        ));
    }

    #[test]
    fn extended_csid_extended_timestamp_aac_and_av1() {
        let mut server = RtmpIngest::new();
        let mut hs = vec![RTMP_VERSION];
        hs.resize(1 + HANDSHAKE_BLOCK_SIZE, 0);
        server.feed(&hs).unwrap();
        let _ = server.poll_transmit();
        server.feed(&vec![0u8; HANDSHAKE_BLOCK_SIZE]).unwrap();

        // Send releaseStream + FCPublish on 2-byte CSID (csid = 100).
        let rel = encode_command(&[
            Amf0Value::String("releaseStream".into()),
            Amf0Value::Number(2.0),
            Amf0Value::Null,
            Amf0Value::String("k".into()),
        ]);
        server
            .feed(&write_rtmp_message(100, 0, MSG_COMMAND_AMF0, 0, &rel, 128))
            .unwrap();
        assert!(server.poll_transmit().is_some());

        // Enhanced-RTMP AV1 on 3-byte CSID (csid = 400) with extended 32-bit timestamp.
        let mut av1_tag = vec![0x80 | (1 << 4) | 3]; // keyframe + CodedFramesX
        av1_tag.extend_from_slice(b"av01");
        av1_tag.extend_from_slice(&[0x12, 0x00, 0x0A, 0x0B]);
        let ext_ts = 0x0100_0010u32;
        server
            .feed(&write_rtmp_message(
                400, ext_ts, MSG_VIDEO, 1, &av1_tag, 128,
            ))
            .unwrap();

        // FLV AAC Sequence Header (44.1 kHz: objectType=2, freqIdx=4 -> 0x12 0x10) + Raw AAC frame.
        let aac_seq = [0xAF, 0x00, 0x12, 0x10];
        let aac_raw = [0xAF, 0x01, 0xDE, 0xAD, 0xBE];
        server
            .feed(&write_rtmp_message(4, 1000, MSG_AUDIO, 1, &aac_seq, 128))
            .unwrap();
        server
            .feed(&write_rtmp_message(4, 1000, MSG_AUDIO, 1, &aac_raw, 128))
            .unwrap();

        let events: Vec<_> = std::iter::from_fn(|| server.poll_event()).collect();
        assert!(events.iter().any(|e| matches!(
            e,
            IngestEvent::TrackDiscovered(t) if t.codec == IngestCodec::Av1
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            IngestEvent::TrackDiscovered(t) if t.codec == IngestCodec::Aac && t.clock_rate == 44_100
        )));

        // Verify RFC 3640 AU-header wrapping on AAC RTP packet.
        let aac_pkt = events
            .iter()
            .find_map(|e| match e {
                IngestEvent::RtpPacket {
                    track_id: 1,
                    packet,
                } => Some(packet),
                _ => None,
            })
            .unwrap();
        assert_eq!(aac_pkt.header.timestamp, 44_100);
        assert_eq!(&aac_pkt.payload[..2], &[0x00, 0x10]); // 16-bit AU-headers-length
        assert_eq!(&aac_pkt.payload[4..], &[0xDE, 0xAD, 0xBE]);

        // deleteStream closes cleanly.
        let del = encode_command(&[
            Amf0Value::String("deleteStream".into()),
            Amf0Value::Number(4.0),
            Amf0Value::Null,
            Amf0Value::Number(1.0),
        ]);
        server
            .feed(&write_rtmp_message(3, 0, MSG_COMMAND_AMF0, 0, &del, 128))
            .unwrap();
        assert_eq!(server.state(), RtmpState::Closed);
        assert_eq!(server.poll_event(), Some(IngestEvent::Closed));
    }

    #[test]
    fn rejects_malformed_chunk_and_invalid_chunk_size() {
        let mut server = RtmpIngest::new();
        let mut hs = vec![RTMP_VERSION];
        hs.resize(1 + HANDSHAKE_BLOCK_SIZE, 0);
        server.feed(&hs).unwrap();
        let _ = server.poll_transmit();
        server.feed(&vec![0u8; HANDSHAKE_BLOCK_SIZE]).unwrap();

        // FMT 1 on unknown CSID 9 must fail cleanly.
        assert!(matches!(
            server.feed(&[(1 << 6) | 9, 0, 0, 0, 0, 0, 0, 0]),
            Err(IngestError::RtmpMalformedChunk { .. })
        ));

        let mut server2 = RtmpIngest::new();
        server2.feed(&hs).unwrap();
        let _ = server2.poll_transmit();
        server2.feed(&vec![0u8; HANDSHAKE_BLOCK_SIZE]).unwrap();
        let bad_cs = write_rtmp_message(2, 0, MSG_SET_CHUNK_SIZE, 0, &0u32.to_be_bytes(), 128);
        assert!(matches!(
            server2.feed(&bad_cs),
            Err(IngestError::RtmpChunkSizeOutOfRange { size: 0 })
        ));
    }
}
