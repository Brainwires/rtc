//! Sans-I/O RTSP 1.0 client (RFC 2326) with TCP interleaved RTP/RTCP framing.
//!
//! Drives the standard `OPTIONS -> DESCRIBE -> SETUP (TCP interleaved) -> PLAY -> TEARDOWN`
//! state machine, parses SDP track metadata via [`sdp::SessionDescription`], supports HTTP Basic
//! authentication, and demuxes RFC 2326 §10.12 `$` interleaved binary frames directly into
//! [`IngestEvent::RtpPacket`].

use std::collections::VecDeque;
use std::io::Cursor;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::{Bytes, BytesMut};
use rtp::packet::Packet;
use sdp::SessionDescription;
use shared::marshal::Unmarshal;

use crate::error::{IngestError, Result};
use crate::{IngestCodec, IngestEvent, IngestTrack};

/// Default User-Agent sent in RTSP requests.
const USER_AGENT: &str = "rtci-ingest/1.0";

/// Maximum accepted RTSP response header block size (64 KiB).
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Maximum accepted RTSP response body size (1 MiB).
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Maximum accepted RFC 2326 interleaved frame length (`u16::MAX`).
const MAX_INTERLEAVED_LEN: usize = u16::MAX as usize;

/// Credentials used for HTTP Basic authentication on RTSP requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspCredentials {
    /// Username for Basic auth.
    pub username: String,
    /// Password for Basic auth.
    pub password: String,
}

impl RtspCredentials {
    /// Formats the `Basic <base64>` Authorization header value.
    pub fn basic_header_value(&self) -> String {
        let raw = format!("{}:{}", self.username, self.password);
        format!("Basic {}", BASE64_STANDARD.encode(raw.as_bytes()))
    }
}

/// Current state of an [`RtspClient`] session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtspState {
    /// Initial state before [`RtspClient::start`] has been called.
    Init,
    /// `OPTIONS` request queued; awaiting response.
    OptionsSent,
    /// `DESCRIBE` request queued; awaiting SDP response.
    DescribeSent,
    /// `SETUP` request queued for the given zero-based track index.
    SetupSent {
        /// Index into [`RtspClient::tracks`].
        track_index: usize,
    },
    /// `PLAY` request queued; awaiting response.
    PlaySent,
    /// Session is actively playing and demuxing interleaved RTP/RTCP frames.
    Playing,
    /// `TEARDOWN` request queued; awaiting response.
    TeardownSent,
    /// Session closed cleanly.
    Closed,
}

impl RtspState {
    const fn name(self) -> &'static str {
        match self {
            Self::Init => "Init",
            Self::OptionsSent => "OptionsSent",
            Self::DescribeSent => "DescribeSent",
            Self::SetupSent { .. } => "SetupSent",
            Self::PlaySent => "PlaySent",
            Self::Playing => "Playing",
            Self::TeardownSent => "TeardownSent",
            Self::Closed => "Closed",
        }
    }
}

/// Discovered RTSP media track paired with its control URI and TCP interleaved channels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspTrackInfo {
    /// Common ingest track metadata.
    pub track: IngestTrack,
    /// Resolved `SETUP` control URI from SDP `a=control:`.
    pub control_uri: String,
    /// Interleaved channel ID carrying RTP packets (even).
    pub rtp_channel: u8,
    /// Interleaved channel ID carrying RTCP packets (odd).
    pub rtcp_channel: u8,
}

/// Sans-I/O RTSP 1.0 client (RFC 2326).
#[derive(Debug)]
pub struct RtspClient {
    url: String,
    aggregate_url: String,
    credentials: Option<RtspCredentials>,
    state: RtspState,
    cseq: u32,
    session_id: Option<String>,
    www_authenticate: Option<String>,
    tracks: Vec<RtspTrackInfo>,
    recv_buf: BytesMut,
    transmit_queue: VecDeque<Bytes>,
    events: VecDeque<IngestEvent>,
    rtcp_packets_received: u64,
}

impl RtspClient {
    /// Creates a new RTSP client targeting `url` (must start with `rtsp://`).
    pub fn new(url: impl Into<String>) -> Result<Self> {
        let url = url.into();
        let lower = url.to_ascii_lowercase();
        if !lower.starts_with("rtsp://") || url.len() <= "rtsp://".len() {
            return Err(IngestError::InvalidUrl {
                url,
                reason: "expected rtsp:// scheme with non-empty host",
            });
        }
        let after_scheme = &url["rtsp://".len()..];
        let host_part = after_scheme.split('/').next().unwrap_or("");
        if host_part.is_empty() {
            return Err(IngestError::InvalidUrl {
                url,
                reason: "missing host in RTSP URL",
            });
        }

        Ok(Self {
            aggregate_url: url.clone(),
            url,
            credentials: None,
            state: RtspState::Init,
            cseq: 0,
            session_id: None,
            www_authenticate: None,
            tracks: Vec::new(),
            recv_buf: BytesMut::new(),
            transmit_queue: VecDeque::new(),
            events: VecDeque::new(),
            rtcp_packets_received: 0,
        })
    }

    /// Configures HTTP Basic authentication credentials for all RTSP requests.
    pub fn with_credentials(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.credentials = Some(RtspCredentials {
            username: username.into(),
            password: password.into(),
        });
        self
    }

    /// Returns the current protocol state.
    pub fn state(&self) -> RtspState {
        self.state
    }

    /// Returns the RTSP `Session` identifier negotiated during `SETUP`, if any.
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    /// Returns the last `WWW-Authenticate` header received from the server, if any.
    pub fn www_authenticate(&self) -> Option<&str> {
        self.www_authenticate.as_deref()
    }

    /// Returns all tracks discovered from the `DESCRIBE` SDP response.
    pub fn tracks(&self) -> &[RtspTrackInfo] {
        &self.tracks
    }

    /// Returns the count of interleaved RTCP packets observed on odd channels.
    pub fn rtcp_packets_received(&self) -> u64 {
        self.rtcp_packets_received
    }

    /// Starts the RTSP session by queueing the initial `OPTIONS` request.
    pub fn start(&mut self) -> Result<()> {
        if self.state != RtspState::Init {
            return Err(IngestError::InvalidState {
                expected: "Init",
                actual: self.state.name(),
            });
        }
        let url = self.url.clone();
        self.enqueue_request("OPTIONS", &url, &[]);
        self.state = RtspState::OptionsSent;
        Ok(())
    }

    /// Queues a `TEARDOWN` request to cleanly terminate the RTSP session.
    pub fn teardown(&mut self) -> Result<()> {
        if matches!(self.state, RtspState::Init | RtspState::Closed) {
            return Err(IngestError::InvalidState {
                expected: "active RTSP session",
                actual: self.state.name(),
            });
        }
        let url = self.aggregate_url.clone();
        self.enqueue_request("TEARDOWN", &url, &[]);
        self.state = RtspState::TeardownSent;
        Ok(())
    }

    /// Feeds raw incoming TCP bytes from the RTSP server into the client.
    ///
    /// Supports arbitrary TCP segmentation (including 1-byte reads) across both RTSP response
    /// messages and RFC 2326 §10.12 `$` interleaved binary frames.
    pub fn feed(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.recv_buf.extend_from_slice(data);

        loop {
            if self.recv_buf.is_empty() {
                break;
            }

            if self.recv_buf[0] == b'$' {
                if !self.try_parse_interleaved()? {
                    break;
                }
            } else if !self.try_parse_response()? {
                break;
            }
        }

        Ok(())
    }

    /// Returns the next outbound RTSP request buffer ready to write to the TCP socket.
    pub fn poll_transmit(&mut self) -> Option<Bytes> {
        self.transmit_queue.pop_front()
    }

    /// Returns the next [`IngestEvent`] produced by the client.
    pub fn poll_event(&mut self) -> Option<IngestEvent> {
        self.events.pop_front()
    }

    fn enqueue_request(&mut self, method: &str, uri: &str, extra_headers: &[(&str, &str)]) {
        self.cseq = self.cseq.wrapping_add(1);
        let mut req = format!(
            "{method} {uri} RTSP/1.0\r\nCSeq: {}\r\nUser-Agent: {USER_AGENT}\r\n",
            self.cseq
        );
        if let Some(session) = &self.session_id {
            req.push_str(&format!("Session: {session}\r\n"));
        }
        if let Some(creds) = &self.credentials {
            req.push_str(&format!(
                "Authorization: {}\r\n",
                creds.basic_header_value()
            ));
        }
        for (name, value) in extra_headers {
            req.push_str(&format!("{name}: {value}\r\n"));
        }
        req.push_str("\r\n");
        self.transmit_queue.push_back(Bytes::from(req));
    }

    fn try_parse_interleaved(&mut self) -> Result<bool> {
        if self.recv_buf.len() < 4 {
            return Ok(false);
        }
        let channel = self.recv_buf[1];
        let length = usize::from(u16::from_be_bytes([self.recv_buf[2], self.recv_buf[3]]));
        if length > MAX_INTERLEAVED_LEN {
            return Err(IngestError::RtspInterleavedFrameTooLarge {
                length,
                max: MAX_INTERLEAVED_LEN,
            });
        }
        let total = 4 + length;
        if self.recv_buf.len() < total {
            return Ok(false);
        }

        let frame = self.recv_buf.split_to(total).freeze();
        let mut payload = frame.slice(4..);

        if channel.is_multiple_of(2) {
            if let Some(info) = self.tracks.iter().find(|t| t.rtp_channel == channel) {
                let packet = Packet::unmarshal(&mut payload)?;
                self.events.push_back(IngestEvent::RtpPacket {
                    track_id: info.track.track_id,
                    packet,
                });
            }
        } else {
            self.rtcp_packets_received = self.rtcp_packets_received.saturating_add(1);
        }

        Ok(true)
    }

    fn try_parse_response(&mut self) -> Result<bool> {
        // Verify prefix once we have enough bytes so malformed binary junk fails fast.
        let prefix = b"RTSP/";
        let check_len = self.recv_buf.len().min(prefix.len());
        if self.recv_buf[..check_len] != prefix[..check_len] {
            return Err(IngestError::RtspMalformedResponse {
                reason: "expected `RTSP/` response line or `$` interleaved frame",
            });
        }

        let Some(header_end_rel) = memchr::memmem::find(&self.recv_buf, b"\r\n\r\n") else {
            if self.recv_buf.len() > MAX_HEADER_BYTES {
                return Err(IngestError::RtspMalformedResponse {
                    reason: "RTSP response headers exceed maximum size",
                });
            }
            return Ok(false);
        };

        let header_str = std::str::from_utf8(&self.recv_buf[..header_end_rel])?;
        let parsed = parse_rtsp_response_headers(header_str)?;

        if parsed.content_length > MAX_BODY_BYTES {
            return Err(IngestError::FrameTooLarge {
                size: parsed.content_length,
                limit: MAX_BODY_BYTES,
            });
        }

        let body_start = header_end_rel + 4;
        let total_len = body_start + parsed.content_length;
        if self.recv_buf.len() < total_len {
            return Ok(false);
        }

        let raw = self.recv_buf.split_to(total_len).freeze();
        let body = raw.slice(body_start..total_len);
        self.handle_response(parsed, &body)?;
        Ok(true)
    }

    fn handle_response(&mut self, resp: RtspResponseHeaders, body: &[u8]) -> Result<()> {
        if let Some(auth) = resp.www_authenticate {
            self.www_authenticate = Some(auth);
        }

        if !(200..300).contains(&resp.status_code) {
            return Err(IngestError::RtspErrorStatus {
                status_code: resp.status_code,
                reason: resp.reason,
            });
        }

        match self.state {
            RtspState::OptionsSent => {
                let url = self.url.clone();
                self.enqueue_request("DESCRIBE", &url, &[("Accept", "application/sdp")]);
                self.state = RtspState::DescribeSent;
            }
            RtspState::DescribeSent => {
                let sdp_text = std::str::from_utf8(body)?;
                let base_url = resp.content_base.as_deref().unwrap_or(&self.url);
                let (aggregate, tracks) = parse_describe_sdp(sdp_text, base_url)?;
                if tracks.is_empty() {
                    return Err(IngestError::RtspNoSupportedTracks);
                }

                self.aggregate_url = aggregate;
                for info in &tracks {
                    self.events
                        .push_back(IngestEvent::TrackDiscovered(info.track.clone()));
                }
                self.tracks = tracks;
                self.send_setup(0);
            }
            RtspState::SetupSent { track_index } => {
                if let Some(session) = resp.session {
                    self.session_id = Some(session);
                }
                if let Some(transport) = resp.transport.as_deref()
                    && let Some((rtp_ch, rtcp_ch)) = parse_interleaved_channels(transport)
                    && let Some(info) = self.tracks.get_mut(track_index)
                {
                    info.rtp_channel = rtp_ch;
                    info.rtcp_channel = rtcp_ch;
                }

                let next_index = track_index + 1;
                if next_index < self.tracks.len() {
                    self.send_setup(next_index);
                } else {
                    let url = self.aggregate_url.clone();
                    self.enqueue_request("PLAY", &url, &[("Range", "npt=0.000-")]);
                    self.state = RtspState::PlaySent;
                }
            }
            RtspState::PlaySent => {
                self.state = RtspState::Playing;
            }
            RtspState::TeardownSent => {
                self.state = RtspState::Closed;
                self.events.push_back(IngestEvent::Closed);
            }
            RtspState::Playing => {
                // Allow unsolicited keepalive / GET_PARAMETER 200 OK responses while playing.
            }
            RtspState::Init | RtspState::Closed => {
                return Err(IngestError::InvalidState {
                    expected: "awaiting RTSP response",
                    actual: self.state.name(),
                });
            }
        }

        Ok(())
    }

    fn send_setup(&mut self, track_index: usize) {
        let control_uri = self.tracks[track_index].control_uri.clone();
        let rtp_ch = self.tracks[track_index].rtp_channel;
        let rtcp_ch = self.tracks[track_index].rtcp_channel;
        let transport = format!("RTP/AVP/TCP;unicast;interleaved={rtp_ch}-{rtcp_ch}");
        self.enqueue_request("SETUP", &control_uri, &[("Transport", &transport)]);
        self.state = RtspState::SetupSent { track_index };
    }
}

#[derive(Debug)]
struct RtspResponseHeaders {
    status_code: u16,
    reason: String,
    _cseq: u32,
    session: Option<String>,
    transport: Option<String>,
    content_length: usize,
    content_base: Option<String>,
    www_authenticate: Option<String>,
}

fn parse_rtsp_response_headers(header_block: &str) -> Result<RtspResponseHeaders> {
    let mut lines = header_block.split("\r\n");
    let status_line = lines.next().ok_or(IngestError::RtspMalformedResponse {
        reason: "empty RTSP response",
    })?;

    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("RTSP/") {
        return Err(IngestError::RtspMalformedResponse {
            reason: "invalid RTSP version prefix in status line",
        });
    }
    let code_str = parts.next().ok_or(IngestError::RtspMalformedResponse {
        reason: "missing status code in RTSP status line",
    })?;
    let status_code = code_str
        .parse::<u16>()
        .map_err(|_| IngestError::RtspMalformedResponse {
            reason: "non-numeric status code in RTSP status line",
        })?;
    let reason = parts.next().unwrap_or("").trim().to_string();

    let mut cseq: Option<u32> = None;
    let mut session: Option<String> = None;
    let mut transport: Option<String> = None;
    let mut content_length: usize = 0;
    let mut content_base: Option<String> = None;
    let mut www_authenticate: Option<String> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(IngestError::RtspMalformedResponse {
                reason: "RTSP header line missing colon separator",
            });
        };
        let key = name.trim().to_ascii_lowercase();
        let val = val.trim();

        match key.as_str() {
            "cseq" => {
                cseq = Some(
                    val.parse::<u32>()
                        .map_err(|_| IngestError::RtspHeaderParse {
                            header: "CSeq",
                            value: val.to_string(),
                        })?,
                );
            }
            "session" => {
                let id = val.split(';').next().unwrap_or("").trim();
                if !id.is_empty() {
                    session = Some(id.to_string());
                }
            }
            "transport" => {
                transport = Some(val.to_string());
            }
            "content-length" => {
                content_length =
                    val.parse::<usize>()
                        .map_err(|_| IngestError::RtspHeaderParse {
                            header: "Content-Length",
                            value: val.to_string(),
                        })?;
            }
            "content-base" | "content-location" => {
                if content_base.is_none() && !val.is_empty() {
                    content_base = Some(val.to_string());
                }
            }
            "www-authenticate" => {
                www_authenticate = Some(val.to_string());
            }
            _ => {}
        }
    }

    let cseq = cseq.ok_or(IngestError::RtspMissingHeader { header: "CSeq" })?;

    Ok(RtspResponseHeaders {
        status_code,
        reason,
        _cseq: cseq,
        session,
        transport,
        content_length,
        content_base,
        www_authenticate,
    })
}

fn parse_interleaved_channels(transport: &str) -> Option<(u8, u8)> {
    for param in transport.split(';') {
        let param = param.trim();
        if let Some(val) = param
            .strip_prefix("interleaved=")
            .or_else(|| param.strip_prefix("INTERLEAVED="))
        {
            if let Some((a, b)) = val.split_once('-') {
                if let (Ok(rtp_ch), Ok(rtcp_ch)) = (a.trim().parse::<u8>(), b.trim().parse::<u8>())
                {
                    return Some((rtp_ch, rtcp_ch));
                }
            } else if let Ok(rtp_ch) = val.trim().parse::<u8>() {
                return Some((rtp_ch, rtp_ch.saturating_add(1)));
            }
        }
    }
    None
}

fn resolve_control_uri(base_url: &str, control: &str) -> String {
    let control = control.trim();
    if control.is_empty() || control == "*" {
        return base_url.to_string();
    }
    let lower = control.to_ascii_lowercase();
    if lower.starts_with("rtsp://") || lower.starts_with("rtsps://") {
        return control.to_string();
    }
    if base_url.ends_with('/') {
        format!("{base_url}{}", control.trim_start_matches('/'))
    } else {
        format!("{base_url}/{}", control.trim_start_matches('/'))
    }
}

fn parse_describe_sdp(sdp_text: &str, base_url: &str) -> Result<(String, Vec<RtspTrackInfo>)> {
    let mut cursor = Cursor::new(sdp_text.as_bytes());
    let desc = SessionDescription::unmarshal(&mut cursor)?;

    let session_control = desc
        .attribute("control")
        .map(|c| resolve_control_uri(base_url, c))
        .unwrap_or_else(|| base_url.to_string());

    let mut tracks = Vec::new();

    for media in &desc.media_descriptions {
        let codecs = media.codecs();

        // Walk formats in m-line order for deterministic track codec selection.
        let mut selected = None;
        for fmt in &media.media_name.formats {
            if let Ok(pt) = fmt.parse::<u8>()
                && let Some(codec) = codecs.get(&pt)
                && let Some(ingest_codec) = IngestCodec::from_sdp_name(&codec.name)
            {
                selected = Some((pt, ingest_codec, codec.clock_rate, codec.fmtp.clone()));
                break;
            }
        }

        let Some((payload_type, codec, clock_rate, fmtp)) = selected else {
            continue;
        };

        let track_id = tracks.len() as u8;
        let control_uri = media
            .attribute("control")
            .flatten()
            .map(|c| resolve_control_uri(&session_control, c))
            .unwrap_or_else(|| session_control.clone());

        let ssrc = media
            .attribute("ssrc")
            .flatten()
            .and_then(|v| v.split_whitespace().next())
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0x5254_5300 + u32::from(track_id));

        let clock_rate = if clock_rate == 0 {
            codec.default_clock_rate()
        } else {
            clock_rate
        };

        let rtp_channel = track_index_channel(track_id, false);
        let rtcp_channel = track_index_channel(track_id, true);

        tracks.push(RtspTrackInfo {
            track: IngestTrack {
                track_id,
                codec,
                clock_rate,
                payload_type,
                ssrc,
                fmtp: if fmtp.is_empty() { None } else { Some(fmtp) },
            },
            control_uri,
            rtp_channel,
            rtcp_channel,
        });
    }

    Ok((session_control, tracks))
}

const fn track_index_channel(track_id: u8, is_rtcp: bool) -> u8 {
    let base = track_id.saturating_mul(2);
    if is_rtcp {
        base.saturating_add(1)
    } else {
        base
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BufMut;
    use rtp::header::{Header, RTP_VERSION};
    use shared::marshal::Marshal;

    const SAMPLE_SDP: &str = "v=0\r\n\
o=- 0 0 IN IP4 127.0.0.1\r\n\
s=Camera Feed\r\n\
t=0 0\r\n\
a=control:*\r\n\
m=video 0 RTP/AVP 96\r\n\
c=IN IP4 0.0.0.0\r\n\
a=rtpmap:96 H264/90000\r\n\
a=fmtp:96 packetization-mode=1;profile-level-id=42c01f\r\n\
a=control:trackID=0\r\n\
m=audio 0 RTP/AVP 111\r\n\
c=IN IP4 0.0.0.0\r\n\
a=rtpmap:111 opus/48000/2\r\n\
a=control:trackID=1\r\n";

    fn interleaved_frame(channel: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + payload.len());
        out.put_u8(b'$');
        out.put_u8(channel);
        out.put_u16(payload.len() as u16);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn full_rtsp_session_with_split_tcp_interleaved_rtp() {
        let mut client = RtspClient::new("rtsp://127.0.0.1:8554/live/cam1")
            .unwrap()
            .with_credentials("admin", "secret");
        client.start().unwrap();
        assert_eq!(client.state(), RtspState::OptionsSent);

        // 1. OPTIONS request carries Basic auth header.
        let req1 = String::from_utf8(client.poll_transmit().unwrap().to_vec()).unwrap();
        assert!(req1.starts_with("OPTIONS rtsp://127.0.0.1:8554/live/cam1 RTSP/1.0\r\n"));
        assert!(req1.contains("CSeq: 1\r\n"));
        assert!(req1.contains("Authorization: Basic YWRtaW46c2VjcmV0\r\n"));

        // Server responds to OPTIONS.
        client
            .feed(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: DESCRIBE, SETUP, TEARDOWN, PLAY\r\n\r\n")
            .unwrap();
        assert_eq!(client.state(), RtspState::DescribeSent);

        // 2. DESCRIBE request.
        let req2 = String::from_utf8(client.poll_transmit().unwrap().to_vec()).unwrap();
        assert!(req2.starts_with("DESCRIBE rtsp://127.0.0.1:8554/live/cam1 RTSP/1.0\r\n"));
        assert!(req2.contains("Accept: application/sdp\r\n"));

        // Feed DESCRIBE response split across two TCP chunks.
        let describe_resp = format!(
            "RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{}",
            SAMPLE_SDP.len(),
            SAMPLE_SDP
        );
        let mid = describe_resp.len() / 2;
        client.feed(&describe_resp.as_bytes()[..mid]).unwrap();
        assert_eq!(client.state(), RtspState::DescribeSent);
        client.feed(&describe_resp.as_bytes()[mid..]).unwrap();
        assert_eq!(client.state(), RtspState::SetupSent { track_index: 0 });

        // Verify discovered tracks.
        let ev0 = client.poll_event().unwrap();
        let ev1 = client.poll_event().unwrap();
        match ev0 {
            IngestEvent::TrackDiscovered(t) => {
                assert_eq!(t.track_id, 0);
                assert_eq!(t.codec, IngestCodec::H264);
                assert_eq!(t.clock_rate, 90_000);
                assert_eq!(t.payload_type, 96);
            }
            other => panic!("expected video TrackDiscovered, got {other:?}"),
        }
        match ev1 {
            IngestEvent::TrackDiscovered(t) => {
                assert_eq!(t.track_id, 1);
                assert_eq!(t.codec, IngestCodec::Opus);
                assert_eq!(t.clock_rate, 48_000);
                assert_eq!(t.payload_type, 111);
            }
            other => panic!("expected audio TrackDiscovered, got {other:?}"),
        }

        // 3. SETUP track 0.
        let req3 = String::from_utf8(client.poll_transmit().unwrap().to_vec()).unwrap();
        assert!(req3.starts_with("SETUP rtsp://127.0.0.1:8554/live/cam1/trackID=0 RTSP/1.0\r\n"));
        assert!(req3.contains("Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n"));

        client
            .feed(
                b"RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: SESS42;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n",
            )
            .unwrap();
        assert_eq!(client.session_id(), Some("SESS42"));
        assert_eq!(client.state(), RtspState::SetupSent { track_index: 1 });

        // 4. SETUP track 1 (with Session header).
        let req4 = String::from_utf8(client.poll_transmit().unwrap().to_vec()).unwrap();
        assert!(req4.starts_with("SETUP rtsp://127.0.0.1:8554/live/cam1/trackID=1 RTSP/1.0\r\n"));
        assert!(req4.contains("Session: SESS42\r\n"));
        assert!(req4.contains("Transport: RTP/AVP/TCP;unicast;interleaved=2-3\r\n"));

        client
            .feed(
                b"RTSP/1.0 200 OK\r\nCSeq: 4\r\nSession: SESS42\r\nTransport: RTP/AVP/TCP;unicast;interleaved=2-3\r\n\r\n",
            )
            .unwrap();
        assert_eq!(client.state(), RtspState::PlaySent);

        // 5. PLAY request.
        let req5 = String::from_utf8(client.poll_transmit().unwrap().to_vec()).unwrap();
        assert!(req5.starts_with("PLAY rtsp://127.0.0.1:8554/live/cam1 RTSP/1.0\r\n"));
        assert!(req5.contains("Session: SESS42\r\n"));

        // Build a real video RTP packet, an RTCP packet, and an audio RTP packet and feed
        // them right after PLAY 200 OK, fragmented 3 bytes at a time!
        let video_pkt = Packet {
            header: Header {
                version: RTP_VERSION,
                marker: true,
                payload_type: 96,
                sequence_number: 1001,
                timestamp: 90_000,
                ssrc: 0xDEAD_BEEF,
                ..Header::default()
            },
            payload: Bytes::from_static(&[0x65, 0x88, 0x84, 0x21]),
        };
        let audio_pkt = Packet {
            header: Header {
                version: RTP_VERSION,
                marker: false,
                payload_type: 111,
                sequence_number: 500,
                timestamp: 48_000,
                ssrc: 0xCAFE_BABE,
                ..Header::default()
            },
            payload: Bytes::from_static(&[0xFC, 0x01, 0x02]),
        };

        let mut wire = Vec::new();
        wire.extend_from_slice(b"RTSP/1.0 200 OK\r\nCSeq: 5\r\nSession: SESS42\r\n\r\n");
        wire.extend_from_slice(&interleaved_frame(0, &video_pkt.marshal().unwrap()));
        wire.extend_from_slice(&interleaved_frame(1, &[0x80, 0xC8, 0x00, 0x01, 0, 0, 0, 0]));
        wire.extend_from_slice(&interleaved_frame(2, &audio_pkt.marshal().unwrap()));

        for chunk in wire.chunks(3) {
            client.feed(chunk).unwrap();
        }

        assert_eq!(client.state(), RtspState::Playing);
        assert_eq!(client.rtcp_packets_received(), 1);

        match client.poll_event().unwrap() {
            IngestEvent::RtpPacket { track_id, packet } => {
                assert_eq!(track_id, 0);
                assert_eq!(packet, video_pkt);
            }
            other => panic!("expected video RtpPacket, got {other:?}"),
        }
        match client.poll_event().unwrap() {
            IngestEvent::RtpPacket { track_id, packet } => {
                assert_eq!(track_id, 1);
                assert_eq!(packet, audio_pkt);
            }
            other => panic!("expected audio RtpPacket, got {other:?}"),
        }

        // 6. TEARDOWN.
        client.teardown().unwrap();
        let req6 = String::from_utf8(client.poll_transmit().unwrap().to_vec()).unwrap();
        assert!(req6.starts_with("TEARDOWN rtsp://127.0.0.1:8554/live/cam1 RTSP/1.0\r\n"));
        client
            .feed(b"RTSP/1.0 200 OK\r\nCSeq: 6\r\nSession: SESS42\r\n\r\n")
            .unwrap();
        assert_eq!(client.state(), RtspState::Closed);
        assert_eq!(client.poll_event(), Some(IngestEvent::Closed));
    }

    #[test]
    fn rejects_malformed_url_and_error_status() {
        assert!(matches!(
            RtspClient::new("http://127.0.0.1/live"),
            Err(IngestError::InvalidUrl { .. })
        ));

        let mut client = RtspClient::new("rtsp://127.0.0.1:8554/live").unwrap();
        client.start().unwrap();
        let err = client
            .feed(b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Basic realm=\"cam\"\r\n\r\n")
            .unwrap_err();
        assert!(matches!(
            err,
            IngestError::RtspErrorStatus {
                status_code: 401,
                ..
            }
        ));
        assert_eq!(client.www_authenticate(), Some("Basic realm=\"cam\""));
    }

    #[test]
    fn rejects_malformed_response_bytes_without_panic() {
        let mut client = RtspClient::new("rtsp://127.0.0.1:8554/live").unwrap();
        client.start().unwrap();
        assert!(matches!(
            client.feed(b"GARBAGE_BYTES_NOT_RTSP"),
            Err(IngestError::RtspMalformedResponse { .. })
        ));
    }

    #[test]
    fn handles_content_base_channel_reassignment_and_missing_cseq() {
        let mut client = RtspClient::new("rtsp://127.0.0.1:8554/stream").unwrap();
        client.start().unwrap();
        let _ = client.poll_transmit();
        assert!(matches!(
            client.feed(b"RTSP/1.0 200 OK\r\nPublic: PLAY\r\n\r\n"),
            Err(IngestError::RtspMissingHeader { header: "CSeq" })
        ));

        let mut client = RtspClient::new("rtsp://127.0.0.1:8554/stream").unwrap();
        client.start().unwrap();
        let _ = client.poll_transmit();
        client.feed(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n").unwrap();
        let _ = client.poll_transmit();

        let single_sdp = "v=0\r\n\
o=- 0 0 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=video 0 RTP/AVP 96\r\n\
a=rtpmap:96 H264/90000\r\n\
a=control:video0\r\n";
        let resp = format!(
            "RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Base: rtsp://127.0.0.1:8554/base/\r\nContent-Length: {}\r\n\r\n{}",
            single_sdp.len(),
            single_sdp
        );
        client.feed(resp.as_bytes()).unwrap();
        let setup_req = String::from_utf8(client.poll_transmit().unwrap().to_vec()).unwrap();
        assert!(setup_req.starts_with("SETUP rtsp://127.0.0.1:8554/base/video0 RTSP/1.0\r\n"));

        // Server reassigns interleaved channels to 4-5.
        client
            .feed(
                b"RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: S9\r\nTransport: RTP/AVP/TCP;unicast;interleaved=4-5\r\n\r\n",
            )
            .unwrap();
        assert_eq!(client.tracks()[0].rtp_channel, 4);
        assert_eq!(client.tracks()[0].rtcp_channel, 5);

        let _ = client.poll_transmit();
        client
            .feed(b"RTSP/1.0 200 OK\r\nCSeq: 4\r\nSession: S9\r\n\r\n")
            .unwrap();
        let _ = client.poll_event(); // TrackDiscovered

        // Truncated RTP packet inside `$` frame on channel 4 yields RtpMarshal error.
        let bad_frame = interleaved_frame(4, &[0x80, 0x60]);
        assert!(matches!(
            client.feed(&bad_frame),
            Err(IngestError::RtpMarshal(_))
        ));
    }
}
