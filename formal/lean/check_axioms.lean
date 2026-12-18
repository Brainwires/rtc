import RtciFormal

/-!
# Axiom Audit

Prints the exact axioms used by every headline theorem in `RtciFormal`.
CI runs `lean check_axioms.lean` and asserts that `sorryAx` never appears and
only standard Lean 4 core axioms (`propext`, `Quot.sound`, `Classical.choice`,
`Lean.ofReduceBool`, `Lean.trustCompiler`) are referenced.
-/

-- SRTP (RFC 3711 / RFC 7714)
#print axioms RtciFormal.Srtp.packedSentSlot_isOccupied
#print axioms RtciFormal.Srtp.packedSentSlot_roundtrip_index
#print axioms RtciFormal.Srtp.packedSentSlot_roundtrip_epoch
#print axioms RtciFormal.Srtp.SentIndexes.no_nonce_reuse
#print axioms RtciFormal.Srtp.updateRolloverCount_monotonic
#print axioms RtciFormal.Srtp.nextRolloverCount_forward_wrap
#print axioms RtciFormal.Srtp.nextRolloverCount_backward_wrap
#print axioms RtciFormal.Srtp.nextRolloverCount_detects_roc_overflow
#print axioms RtciFormal.Srtp.kdrEpoch_monotonic
#print axioms RtciFormal.Srtp.keyLifetime_enforces_srtp_ceiling
#print axioms RtciFormal.Srtp.keyLifetime_enforces_srtcp_ceiling

-- SFrame (RFC 9605)
#print axioms RtciFormal.Sframe.encodeHeader_length_bounds
#print axioms RtciFormal.Sframe.decodeHeader_encodeHeader
#print axioms RtciFormal.Sframe.decodeHeader_canonical
#print axioms RtciFormal.Sframe.ReplayWindow.wf_accept
#print axioms RtciFormal.Sframe.ReplayWindow.no_replay_ever
#print axioms RtciFormal.Sframe.ReplayWindow.above_top_fresh

-- DTLS 1.3 (RFC 9147 / RFC 5764)
#print axioms RtciFormal.Dtls.Conn13State.inv_initClient
#print axioms RtciFormal.Dtls.Conn13State.inv_initServer
#print axioms RtciFormal.Dtls.Conn13State.inv_runTrace
#print axioms RtciFormal.Dtls.Conn13State.epoch_monotonic_trace
#print axioms RtciFormal.Dtls.established_implies_full_authentication
#print axioms RtciFormal.Dtls.Conn13State.sendKeyUpdate_strictly_monotonic
#print axioms RtciFormal.Dtls.Conn13State.recvKeyUpdate_strictly_monotonic
#print axioms RtciFormal.Dtls.trafficKeyForEpoch_injective
#print axioms RtciFormal.Dtls.sendKeyUpdate_fresh_traffic_key
#print axioms RtciFormal.Dtls.pruneAppReadEpochs_rejects_stale
#print axioms RtciFormal.Dtls.consecutive_app_epochs_disjoint_bits
#print axioms RtciFormal.Dtls.advanceReadEpochWindow_rejects_old_keys
#print axioms RtciFormal.Dtls.reconstructSequenceNumber_low_bits
#print axioms RtciFormal.Dtls.reconstructSequenceNumber_exact_in_window
#print axioms RtciFormal.Dtls.RecordGuard.no_replay_same_epoch
#print axioms RtciFormal.Dtls.RecordGuard.stale_epoch_always_rejected

-- ICE (RFC 8445 / RFC 7675)
#print axioms RtciFormal.Ice.roleConflict_opposite_noop
#print axioms RtciFormal.Ice.roleConflict_resolves_in_one_rtt
#print axioms RtciFormal.Ice.roleConflict_simultaneous_antisymmetry
#print axioms RtciFormal.Ice.CandidatePairState.failed_absorbing
#print axioms RtciFormal.Ice.ConsentState.hard_stop_after_30s
#print axioms RtciFormal.Ice.ConsentState.unauth_never_refreshes
#print axioms RtciFormal.Ice.ConsentState.stale_response_never_revives
#print axioms RtciFormal.Ice.ConsentSession.expired_permanently_revokes_5tuple
#print axioms RtciFormal.Ice.pairPriority_role_agreement
#print axioms RtciFormal.Ice.pairPriority_tie_breaking_injective
#print axioms RtciFormal.Ice.nomination_highestPriority_monotonic
#print axioms RtciFormal.Ice.nomination_highestPriority_finality
#print axioms RtciFormal.Ice.nomination_latest_renomination_monotonic

-- SCTP (RFC 9260 / RFC 1982)
#print axioms RtciFormal.Sctp.sna32lt_irrefl
#print axioms RtciFormal.Sctp.sna32lt_asymm
#print axioms RtciFormal.Sctp.sna32gt_iff_sna32lt_non_antipodal
#print axioms RtciFormal.Sctp.sna32lt_trans_window
#print axioms RtciFormal.Sctp.sna16lt_irrefl
#print axioms RtciFormal.Sctp.sna16lt_asymm
#print axioms RtciFormal.Sctp.validGapBlocks_implies_bounds
#print axioms RtciFormal.Sctp.advanceCumulativeTsn_monotonic
#print axioms RtciFormal.Sctp.FlightState.flight_size_conserved

-- TURN eBPF Fast-Path (RFC 1071 / RFC 1624 / RFC 768 / RFC 8656)
#print axioms RtciFormal.TurnEbpf.csumFold16_idempotent_inv
#print axioms RtciFormal.TurnEbpf.onesAdd16_comm
#print axioms RtciFormal.TurnEbpf.onesAdd16_assoc
#print axioms RtciFormal.TurnEbpf.csumAdd32_order_independent
#print axioms RtciFormal.TurnEbpf.incrementalIpCsum_eq_full
#print axioms RtciFormal.TurnEbpf.incrementalIpCsum_eq_full_mod_zero
#print axioms RtciFormal.TurnEbpf.incrementalUdpCsum_zero_preserved
#print axioms RtciFormal.TurnEbpf.incrementalUdpCsum_never_zero_when_nonzero
#print axioms RtciFormal.TurnEbpf.incrementalUdpCsum_eq_full
#print axioms RtciFormal.TurnEbpf.channelNumber_valid_bounds
#print axioms RtciFormal.TurnEbpf.rewriteLengthsC2P_reduces_by_four
#print axioms RtciFormal.TurnEbpf.rewriteLengthsP2C_increases_by_four
#print axioms RtciFormal.TurnEbpf.rewriteLengths_c2p_p2c_roundtrip
#print axioms RtciFormal.TurnEbpf.rewriteLengths_p2c_c2p_roundtrip

-- RTP Clock & Sequence Synchronization (RFC 3550)
#print axioms RtciFormal.RtpSync.rtpClockUpdate_first_is_zero
#print axioms RtciFormal.RtpSync.rtpClockUpdate_highwater_monotonic
#print axioms RtciFormal.RtpSync.rtpClockUpdate_trace_highwater_monotonic
#print axioms RtciFormal.RtpSync.rtpClockUpdate_returned_le_highwater
#print axioms RtciFormal.RtpSync.rtpClockUpdate_forward_step
#print axioms RtciFormal.RtpSync.rtpClockUpdate_wraparound_continuity
#print axioms RtciFormal.RtpSync.rtpClockUpdate_wraparound_step
#print axioms RtciFormal.RtpSync.rtpClockUpdate_out_of_order_preserves_highwater
#print axioms RtciFormal.RtpSync.rtpSeqUnwrap_first_is_zero
#print axioms RtciFormal.RtpSync.rtpSeqUnwrap_highwater_monotonic
#print axioms RtciFormal.RtpSync.rtpSeqUnwrap_wraparound_continuity
#print axioms RtciFormal.RtpSync.rtpSeqUnwrap_out_of_order_preserves_highwater
#print axioms RtciFormal.RtpSync.ticksToNs_monotonic
#print axioms RtciFormal.RtpSync.ticksToMs_monotonic

-- JSEP Signaling State Machine (RFC 9429 / RFC 3264)
#print axioms RtciFormal.Jsep.checkNextSignalingState_iff_nextSignalingState
#print axioms RtciFormal.Jsep.closed_is_absorbing
#print axioms RtciFormal.Jsep.offer_answer_local_roundtrip
#print axioms RtciFormal.Jsep.offer_answer_remote_roundtrip
#print axioms RtciFormal.Jsep.answer_always_lands_stable
#print axioms RtciFormal.Jsep.rollback_always_lands_stable
#print axioms RtciFormal.Jsep.rollback_only_from_pending_offer
#print axioms RtciFormal.Jsep.glare_remote_answer_rejected_in_stable
#print axioms RtciFormal.Jsep.no_transition_reaches_closed
#print axioms RtciFormal.Jsep.transition_deterministic
#print axioms RtciFormal.Jsep.no_sdp_trace_reaches_closed

-- SFU Federation Split-Horizon & Shortest-Path Routing
#print axioms RtciFormal.SfuFederation.hopPath_new_nodup
#print axioms RtciFormal.SfuFederation.hopPath_extend_preserves_nodup
#print axioms RtciFormal.SfuFederation.hopPath_extend_rejects_cycle
#print axioms RtciFormal.SfuFederation.hopPath_extend_len_succ
#print axioms RtciFormal.SfuFederation.hopPath_trace_nodup
#print axioms RtciFormal.SfuFederation.hopPath_bounded_by_universe
#print axioms RtciFormal.SfuFederation.compositeCost_down_none
#print axioms RtciFormal.SfuFederation.relaxDistance_monotonic
#print axioms RtciFormal.SfuFederation.relaxDistance_down_noop
#print axioms RtciFormal.SfuFederation.down_link_never_routed
#print axioms RtciFormal.SfuFederation.selectBestLink_mem
#print axioms RtciFormal.SfuFederation.selectBestLink_optimal
#print axioms RtciFormal.SfuFederation.selectNextHop_loop_free_and_up

-- MoQ Transport Varint & Group Cache (RFC 9000 §16 / draft-ietf-moq-transport)
#print axioms RtciFormal.Moq.encodedLen_valid_values
#print axioms RtciFormal.Moq.encodedLen_none_iff_overflow
#print axioms RtciFormal.Moq.encodeVarint_length_eq_encodedLen
#print axioms RtciFormal.Moq.decodeVarint_encodeVarint
#print axioms RtciFormal.Moq.decodeVarint_prefix_independent
#print axioms RtciFormal.Moq.decodeVarint_value_le_max
#print axioms RtciFormal.Moq.groupCache_insert_respects_cap
#print axioms RtciFormal.Moq.groupCache_insert_preserves_sorted
#print axioms RtciFormal.Moq.groupCache_insert_retains_inserted

-- Composed End-to-End WebRTC Session Trace Conformance Monitor
#print axioms RtciFormal.TraceMonitor.MonitorState.inv_init
#print axioms RtciFormal.TraceMonitor.stepMonitor_preserves_inv
#print axioms RtciFormal.TraceMonitor.validateTrace_preserves_inv
#print axioms RtciFormal.TraceMonitor.validateTrace_dtls_epoch_monotonic
#print axioms RtciFormal.TraceMonitor.validateTrace_closed_absorbing
#print axioms RtciFormal.TraceMonitor.validateTrace_no_media_before_dtls
#print axioms RtciFormal.TraceMonitor.validateTrace_no_srtp_nonce_reuse
#print axioms RtciFormal.TraceMonitor.validateTrace_no_dtls_replay
#print axioms RtciFormal.TraceMonitor.validateTrace_no_sframe_replay
