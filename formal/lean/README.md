# `rtci` Lean 4 Formal Verification (`formal/lean/`)

Machine-checked **Lean 4** proofs (zero `sorry`, zero custom axioms, zero Mathlib dependency) of the security-critical RFC state machines, wire codecs, kernel-offload checksum arithmetic, federation routing invariants, and end-to-end WebRTC session trace monitor in `rtci`, coupled with an executable differential oracle (`rtci-oracle`) tested against 10 Rust crates (111,000+ randomized & boundary operations) plus end-to-end `RTCPeerConnection` session traces in CI.

## Proved Modules & Theorems (125 Headline Theorems)

| Crate | Lean Module | RFCs | Key Machine-Checked Invariants |
|---|---|---|---|
| `rtci-srtp` | [`RtciFormal/Srtp.lean`](RtciFormal/Srtp.lean) | RFC 3711 §3.3.1, §4.3.1, §9.1–9.2; RFC 7714 §8.1, §10 | `PackedSentSlot` bit-packing round-trip (`bv_decide`); `SentIndexes.no_nonce_reuse` (no index can ever return `.new` twice across arbitrary send traces); `updateRolloverCount_monotonic`; exact forward (`0xFFFF → 0x0000`) & backward (`0x0000 → 0xFFFF`) ROC wraparound; `u32::MAX` ROC overflow detection; KDR monotonicity & `2^48` SRTP / `2^31` SRTCP key-lifetime ceilings |
| `rtci-sframe` | [`RtciFormal/Sframe.lean`](RtciFormal/Sframe.lean) | RFC 9605 §4.3, §9.3 | Header encoded length `1..=17`; `decodeHeader_encodeHeader` round-trip over all 64-bit `(kid, ctr)` with arbitrary trailing AEAD ciphertext; `decodeHeader_canonical` (strict non-malleability: no two distinct byte sequences decode to the same header); `ReplayWindow.wf_accept` & `ReplayWindow.no_replay_ever` (once accepted, a counter is never fresh again across any future trace) |
| `rtci-dtls` | [`RtciFormal/Dtls.lean`](RtciFormal/Dtls.lean) | RFC 9147 §4.2.2, §4.5.1, §6.1, §8; RFC 5764 §4.2 | Exact 12-state DTLS 1.3 handshake model; `established_implies_full_authentication` (zero SRTP key export or app data before `Finished` MAC + certificate fingerprint + `CertificateVerify` signature verification); `epoch_monotonic_trace`, `sendKeyUpdate_strictly_monotonic`, `recvKeyUpdate_strictly_monotonic` & `2^48 - 1` `MAX_SEND_EPOCH` bound; `trafficKeyForEpoch_injective` & `sendKeyUpdate_fresh_traffic_key` (key-update separation / zero cross-epoch key reuse); `pruneAppReadEpochs_rejects_stale`, `consecutive_app_epochs_disjoint_bits` (2-bit wire epoch disambiguation), `advanceReadEpochWindow_rejects_old_keys` (security review F-2), `reconstructSequenceNumber_{low_bits,exact_in_window}`, `RecordGuard.{no_replay_same_epoch,stale_epoch_always_rejected}`; CNSA 2.0 hybrid post-quantum KEM transcript policy binding |
| `rtci-ice` | [`RtciFormal/Ice.lean`](RtciFormal/Ice.lean) | RFC 8445 §6.1.2.3, §6.1.2.6, §7.2.5.1, §7.3.1.1, §8.1.1; RFC 7675 §5.1 | `roleConflict_resolves_in_one_rtt` & `roleConflict_simultaneous_antisymmetry` (no role-conflict livelock for any distinct 64-bit tie-breakers); `CandidatePairState.failed_absorbing` (`Failed` pairs never resurrect); `ConsentState.{hard_stop_after_30s,unauth_never_refreshes,stale_response_never_revives}` & `ConsentSession.expired_permanently_revokes_5tuple` (permanent 5-tuple revocation after 30s consent loss); `pairPriority_role_agreement` & `pairPriority_tie_breaking_injective`; `nomination_highestPriority_{monotonic,finality}` & `nomination_latest_renomination_monotonic` |
| `rtci-sctp` | [`RtciFormal/Sctp.lean`](RtciFormal/Sctp.lean) | RFC 9260 §3.3.4, §7.2; RFC 1982 | `sna32lt_irrefl`, `sna32lt_asymm`, `sna32gt_iff_sna32lt_non_antipodal`, `sna32lt_trans_window`, `sna16lt_*` (`bv_decide` over the full `2^32 × 2^32` / `2^16 × 2^16` space); SACK gap-ack block validity & `advanceCumulativeTsn_monotonic`; `FlightState.flight_size_conserved` across arbitrary send/ack/timeout/retransmit traces |
| `rtci-turn-ebpf` | [`RtciFormal/TurnEbpf.lean`](RtciFormal/TurnEbpf.lean) | RFC 1071; RFC 1624; RFC 768; RFC 8656 | `onesAdd16_{comm,assoc}`, `csumAdd32_order_independent` (endianness invariance); `incrementalIpCsum_eq_full` & `incrementalUdpCsum_eq_full` (RFC 1624 incremental checksum equivalence to full RFC 791/768 recomputation via `bv_decide`); `incrementalUdpCsum_zero_preserved` & `incrementalUdpCsum_never_zero_when_nonzero`; TURN `ChannelData` range `0x4000..=0x7FFF` and 4-byte strip/add length round-trip conservation |
| `rtci-record` | [`RtciFormal/RtpSync.lean`](RtciFormal/RtpSync.lean) | RFC 3550 | `rtpClockUpdate_highwater_monotonic`, `rtpClockUpdate_wraparound_continuity` (`u32::MAX → 0` advances by `+1`), `rtpClockUpdate_out_of_order_preserves_highwater` (half-space reorderings never regress high-water and clamp safely at `0`), 16-bit `rtpSeqUnwrap_*`, `ticksToNs_monotonic` & `ticksToMs_monotonic` |
| `rtci` | [`RtciFormal/Jsep.lean`](RtciFormal/Jsep.lean) | RFC 9429 §5.6–5.7; RFC 3264 | Exact equivalence between `nextSignalingState` and `checkNextSignalingState`; `closed_is_absorbing`; local & remote offer/answer round-trips; `answer_always_lands_stable`; `rollback_always_lands_stable` & `rollback_only_from_pending_offer`; `glare_remote_answer_rejected_in_stable`; `no_sdp_trace_reaches_closed`; `transition_deterministic` |
| `rtci-sfu` | [`RtciFormal/SfuFederation.lean`](RtciFormal/SfuFederation.lean) | Multi-region SFU federation | `hopPath_new_nodup`, `hopPath_extend_preserves_nodup`, `hopPath_extend_rejects_cycle`, `hopPath_trace_nodup` (zero routing loops across arbitrary topologies), `hopPath_bounded_by_universe` (finite termination bound); `down_link_never_routed`, `relaxDistance_monotonic`, `selectBestLink_optimal`, `selectNextHop_loop_free_and_up` |
| `rtci-moq` | [`RtciFormal/Moq.lean`](RtciFormal/Moq.lean) | RFC 9000 §16; `draft-ietf-moq-transport` | `encodedLen_valid_values` (`1, 2, 4, 8`), `encodedLen_none_iff_overflow` (`> 2^62 - 1`), `decodeVarint_encodeVarint` exact round-trip, `decodeVarint_prefix_independent` (trailing bytes ignored), `decodeVarint_value_le_max`; `groupCache_insert_respects_cap`, `groupCache_insert_preserves_sorted`, `groupCache_insert_retains_inserted` |
| `rtci` (end-to-end) | [`RtciFormal/TraceMonitor.lean`](RtciFormal/TraceMonitor.lean) | RFC 9429 + 8445 + 7675 + 9147 + 3711 + 9605 | Composed session trace conformance monitor (`validateTrace` / `rtci-oracle trace-check`): `validateTrace_preserves_inv`, `validateTrace_dtls_epoch_monotonic`, `validateTrace_closed_absorbing`, `validateTrace_no_media_before_dtls`, `validateTrace_no_srtp_nonce_reuse`, `validateTrace_no_dtls_replay`, `validateTrace_no_sframe_replay` |

## Running Locally

Install [elan](https://github.com/leanprover/elan) (the Lean version manager — `lean-toolchain` pins `leanprover/lean4:v4.20.0`), then:

```bash
# 1. Build all 11 Lean proof modules + rtci-oracle binary + run the 125-theorem axiom audit
./formal/lean/verify.sh

# 2. Run Rust differential oracle tests across all 10 crates + end-to-end session trace conformance
RTCI_LEAN_ORACLE="$PWD/formal/lean/.lake/build/bin/rtci-oracle" \
  cargo test -p rtci-dtls -p rtci-sframe -p rtci-srtp -p rtci-sctp -p rtci-ice \
             -p rtci-turn-ebpf -p rtci-record -p rtci-sfu -p rtci-moq --lib lean_oracle
RTCI_LEAN_ORACLE="$PWD/formal/lean/.lake/build/bin/rtci-oracle" \
  cargo test -p rtci --lib peer_connection::state::lean_oracle
RTCI_LEAN_ORACLE="$PWD/formal/lean/.lake/build/bin/rtci-oracle" \
  cargo test -p rtci --test lean_trace_conformance_rtc2rtc
```

Because `formal/lean` uses pure Lean 4 core (no Mathlib), a cold build + full 125-theorem axiom audit + native oracle compile finishes in ~15 seconds.

## Differential Oracle, End-to-End Trace & Fuzz Coverage

Each crate runs both boundary tests and deterministic high-volume randomized multi-step differential stress tests (10,000+ operations per crate) comparing the production Rust implementation directly against `rtci-oracle` (compiled from the verified Lean 4 definitions in `Main.lean`):

- `rtci-dtls/src/lean_oracle_test.rs` — DTLS 1.3 `reconstruct_sequence_number`, read-epoch window progression & pruning, 2-bit epoch selection, and `KeyUpdateUnderOldKeys` (F-2) rejection (+ 10,000 randomized ops)
- `rtci-sframe/src/lean_oracle_test.rs` — `Header::encode`, strict `Header::decode` (including truncated & non-minimal inputs), `ReplayWindow::is_fresh`/`accept` (+ 16,000 randomized ops)
- `rtci-srtp/src/context/lean_oracle_test.rs` — `PackedSentSlot::pack`/`unpack`, `SrtpSsrcState::next_rollover_count` (+ 10,000 randomized ops)
- `rtci-sctp/src/lean_oracle_test.rs` — `sna32lt`, `sna32lte`, `sna32gt`, `sna32gte`, `sna16lt` (+ 10,000 randomized ops)
- `rtci-ice/src/agent/lean_oracle_test.rs` — `Agent::detect_role_conflict`, `CandidatePair::priority`, `Agent::accept_nomination`, and `Agent::validate_selected_pair` consent expiry (+ 10,000 randomized ops)
- `rtci-turn-ebpf/src/lean_oracle_test.rs` — `incremental_ip_csum_be`, `incremental_udp_csum_be`, `rewrite_client_to_peer`, `rewrite_peer_to_client` (+ 10,000 randomized ops)
- `rtci-record/src/lean_oracle_test.rs` — `RtpClock::update` 32-bit wraparound & out-of-order clamping, `ticks_to_ns`/`ticks_to_ms` (+ 14,000 randomized ops)
- `rtci-sfu/src/lean_oracle_test.rs` — `HopPath::new`/`extend`/`contains` split-horizon cycle prevention (+ 10,000 randomized ops)
- `rtci-moq/src/lean_oracle_test.rs` — RFC 9000 `encode_varint`/`decode_varint` & `GroupCache` bounded eviction (+ 10,500 randomized ops)
- `src/peer_connection/state/lean_oracle_test.rs` — exhaustive 288-cell JSEP signaling state matrix + 10,000 randomized signaling state-machine steps
- `tests/lean_trace_conformance_rtc2rtc.rs` — real `RTCPeerConnection` ↔ `RTCPeerConnection` sessions (clean + ICE restart + impaired 5% loss / 45% reordering / 4% dup across RFC 7675 consent expiry & SRTP ROC wraparound) validated through `rtci-oracle trace-check`, plus 6 adversarial violation rejection tests
- `fuzz/fuzz_targets/lean_oracle_diff.rs` — libFuzzer differential invariant target across SFrame, SRTP, SCTP, and ICE with optional live `RTCI_LEAN_ORACLE` cross-checking
