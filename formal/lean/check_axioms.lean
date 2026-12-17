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
