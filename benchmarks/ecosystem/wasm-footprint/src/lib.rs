use std::io::Cursor;
use std::time::Duration;

use rtci_audio::neteq::{NetEq, NetEqConfig, Pcm16Decoder};
use rtci_rtcp::header::Header as RtcpHeader;
use rtci_rtp::packet::Packet as RtpPacket;
use rtci_sdp::SessionDescription;
use rtci_shared::marshal::Unmarshal;

// SAFETY: Exported symbol for wasm32 footprint probe; no conflicting symbol exists.
#[unsafe(no_mangle)]
pub extern "C" fn rtci_wasm_parse_rtp_seq(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len < 12 {
        return -1;
    }
    // SAFETY: Caller passes a valid buffer of `len` bytes in wasm linear memory.
    let mut slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    match RtpPacket::unmarshal(&mut slice) {
        Ok(pkt) => i32::from(pkt.header.sequence_number),
        Err(_) => -2,
    }
}

// SAFETY: Exported symbol for wasm32 footprint probe; no conflicting symbol exists.
#[unsafe(no_mangle)]
pub extern "C" fn rtci_wasm_parse_rtcp_type(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len < 4 {
        return -1;
    }
    // SAFETY: Caller passes a valid buffer of `len` bytes in wasm linear memory.
    let mut slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    match RtcpHeader::unmarshal(&mut slice) {
        Ok(hdr) => i32::from(u8::from(hdr.packet_type)),
        Err(_) => -2,
    }
}

// SAFETY: Exported symbol for wasm32 footprint probe; no conflicting symbol exists.
#[unsafe(no_mangle)]
pub extern "C" fn rtci_wasm_parse_sdp_media_count(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 {
        return -1;
    }
    // SAFETY: Caller passes a valid UTF-8 SDP buffer of `len` bytes in wasm linear memory.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    let mut cursor = Cursor::new(slice);
    match SessionDescription::unmarshal(&mut cursor) {
        Ok(sd) => sd.media_descriptions.len() as i32,
        Err(_) => -2,
    }
}

// SAFETY: Exported symbol for wasm32 footprint probe; no conflicting symbol exists.
#[unsafe(no_mangle)]
pub extern "C" fn rtci_wasm_neteq_tick() -> i32 {
    let mut neteq = NetEq::new(Pcm16Decoder::mono_48khz(), NetEqConfig::default());
    let mut out = [0.0f32; 480];
    let _ = neteq.get_audio(Duration::from_millis(10), &mut out);
    out.len() as i32
}
