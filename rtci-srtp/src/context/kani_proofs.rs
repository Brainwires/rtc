//! Kani bounded model-checking proof harnesses for `rtci-srtp` wire parsing,
//! header-extension masking, Cryptex framing, ROC arithmetic, and replay-window bounds.
//!
//! Run with `./scripts/run-kani.sh rtci-srtp`.

use shared::replay_detector::{ReplayDetector, SlidingWindowDetector};

use super::{MAX_ROC, PackedSentSlot, SrtpSsrcState};
use crate::cryptex;
use crate::header_extension::{self, EncryptedHeaderExtensions};

/// RFC 3550 / RFC 6904: `extension_data` never panics on arbitrary bounded packets and
/// any returned slice range lies strictly inside the input packet.
#[kani::proof]
fn kani_srtp_extension_data_no_panic_and_in_bounds() {
    let raw: [u8; 32] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let packet = &raw[..len];

    if let Some((_profile, range)) = header_extension::extension_data(packet) {
        assert!(range.start <= range.end);
        assert!(range.end <= packet.len());
    }
}

/// RFC 6904 / RFC 8285: `encryption_mask` never panics on arbitrary bounded extension
/// payloads and every returned byte range lies strictly within the extension data slice.
#[kani::proof]
#[kani::unwind(18)]
fn kani_srtp_encryption_mask_in_bounds() {
    let raw: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let data = &raw[..len];

    let profile: u16 = kani::any();
    let id_a: u8 = kani::any();
    kani::assume((1..=14).contains(&id_a));
    let ids = EncryptedHeaderExtensions::new(&[id_a]).expect("valid extension id");

    let ranges = header_extension::encryption_mask(profile, data, &ids);
    for r in &ranges {
        assert!(r.start <= r.end);
        assert!(r.end <= data.len());
    }
}

/// RFC 9335 Cryptex: `cryptex::received` and `cryptex::carries_csrcs_or_extension` never
/// panic on arbitrary bounded packets.
#[kani::proof]
fn kani_srtp_cryptex_received_no_panic() {
    let raw: [u8; 32] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let packet = &raw[..len];

    let _ = cryptex::carries_csrcs_or_extension(packet);
    let _ = cryptex::received(packet);
}

/// RFC 3711 §3.3.1: `SrtpSsrcState::next_rollover_count` and `update_rollover_count`
/// never panic, keep the 48-bit index monotonic on positive updates, and accurately flag
/// `MAX_ROC` wraparound overflow.
#[kani::proof]
fn kani_srtp_roc_update_monotonic_and_no_panic() {
    let index: u64 = kani::any();
    kani::assume(index <= ((1u64 << 48) - 1));
    let rollover_has_processed: bool = kani::any();
    let seq: u16 = kani::any();

    let mut state = SrtpSsrcState {
        ssrc: 0,
        index,
        rollover_has_processed,
        replay_detector: None,
        sent_indexes: None,
    };

    let (guess_roc, diff, wrapped) = state.next_rollover_count(seq);
    let local_roc = (index >> 16) as u32;
    assert_eq!(wrapped, guess_roc == 0 && local_roc == MAX_ROC);

    if rollover_has_processed && diff > 0 && !wrapped {
        let before = state.index;
        state.update_rollover_count(seq, diff);
        assert!(state.index > before);
    } else {
        state.update_rollover_count(seq, diff);
    }
}

/// RFC 3711 §3.3.2 / RFC 7714: `PackedSentSlot` bit-packing roundtrips all 48-bit packet
/// indexes and 15-bit send epochs losslessly, and `SlidingWindowDetector` enforces upper
/// bounds, rejects duplicates, and rejects packets behind the 64-packet window without
/// panicking.
#[kani::proof]
#[kani::unwind(66)]
fn kani_srtp_replay_window_and_packed_slot_bounds() {
    let index: u64 = kani::any();
    let fp: u64 = kani::any();
    let epoch: u32 = kani::any();
    kani::assume(index < (1u64 << 48));
    kani::assume(epoch <= 0x7FFF);

    let slot = PackedSentSlot::pack(index, fp, epoch);
    assert!(slot.is_occupied());
    assert_eq!(slot.index(), index);
    assert_eq!(slot.epoch(), epoch);
    assert_eq!(slot.fingerprint, fp);

    let max_seq: u64 = kani::any();
    kani::assume(max_seq >= 128 && max_seq <= ((1u64 << 48) - 1));
    let mut detector = SlidingWindowDetector::new(64, max_seq);

    // Above max_seq is always rejected.
    let over: u64 = kani::any();
    kani::assume(over > max_seq);
    assert!(!detector.check(over));

    // A fresh packet within bounds is accepted once and rejected on immediate replay.
    let seq1: u64 = kani::any();
    kani::assume(seq1 <= max_seq);
    assert!(detector.check(seq1));
    detector.accept();
    assert!(!detector.check(seq1));

    // Any packet strictly behind the 64-packet window is rejected without panic.
    let seq2: u64 = kani::any();
    if seq1 >= 64 + seq2 {
        assert!(!detector.check(seq2));
    }
}
