# `rtci` Lean 4 Formal Verification (`formal/lean/`)

Machine-checked **Lean 4** proofs (zero `sorry`, zero custom axioms, zero Mathlib dependency) of the security-critical RFC state machines, wire codecs, and arithmetic invariants in `rtci`, coupled with an executable differential oracle (`rtci-oracle`) tested directly against the Rust crates in CI.

## Proved Modules & Theorems (55 Headline Theorems)

| Crate | Lean Module | RFCs | Key Machine-Checked Invariants |
|---|---|---|---|
| `rtci-srtp` | [`RtciFormal/Srtp.lean`](RtciFormal/Srtp.lean) | RFC 3711 §3.3.1, §4.3.1, §9.1–9.2; RFC 7714 §8.1, §10 | `PackedSentSlot` bit-packing round-trip (`bv_decide`); `SentIndexes.no_nonce_reuse` (no index can ever return `.new` twice across arbitrary send traces); `updateRolloverCount_monotonic`; exact forward (`0xFFFF → 0x0000`) & backward (`0x0000 → 0xFFFF`) ROC wraparound; `u32::MAX` ROC overflow detection; KDR monotonicity & `2^48` SRTP / `2^31` SRTCP key-lifetime ceilings |
| `rtci-sframe` | [`RtciFormal/Sframe.lean`](RtciFormal/Sframe.lean) | RFC 9605 §4.3, §9.3 | Header encoded length `1..=17`; `decodeHeader_encodeHeader` round-trip over all 64-bit `(kid, ctr)` with arbitrary trailing AEAD ciphertext; `decodeHeader_canonical` (strict non-malleability: no two distinct byte sequences decode to the same header); `ReplayWindow.wf_accept` & `ReplayWindow.no_replay_ever` (once accepted, a counter is never fresh again across any future trace) |
| `rtci-dtls` | [`RtciFormal/Dtls.lean`](RtciFormal/Dtls.lean) | RFC 9147 §4.2.2, §4.5.1, §6.1, §8; RFC 5764 §4.2 | Exact 12-state DTLS 1.3 handshake model; `established_implies_full_authentication` (zero SRTP key export or app data before `Finished` MAC + certificate fingerprint + `CertificateVerify` signature verification); `epoch_monotonic_trace`, `sendKeyUpdate_strictly_monotonic`, `recvKeyUpdate_strictly_monotonic` & `2^48 - 1` `MAX_SEND_EPOCH` bound; `trafficKeyForEpoch_injective` & `sendKeyUpdate_fresh_traffic_key` (key-update separation / zero cross-epoch key reuse); `pruneAppReadEpochs_rejects_stale`, `consecutive_app_epochs_disjoint_bits` (2-bit wire epoch disambiguation), `advanceReadEpochWindow_rejects_old_keys` (security review F-2), `reconstructSequenceNumber_{low_bits,exact_in_window}`, `RecordGuard.{no_replay_same_epoch,stale_epoch_always_rejected}`; CNSA 2.0 hybrid post-quantum KEM transcript policy binding |
| `rtci-ice` | [`RtciFormal/Ice.lean`](RtciFormal/Ice.lean) | RFC 8445 §6.1.2.3, §6.1.2.6, §7.2.5.1, §7.3.1.1, §8.1.1; RFC 7675 §5.1 | `roleConflict_resolves_in_one_rtt` & `roleConflict_simultaneous_antisymmetry` (no role-conflict livelock for any distinct 64-bit tie-breakers); `CandidatePairState.failed_absorbing` (`Failed` pairs never resurrect); `ConsentState.{hard_stop_after_30s,unauth_never_refreshes,stale_response_never_revives}` & `ConsentSession.expired_permanently_revokes_5tuple` (permanent 5-tuple revocation after 30s consent loss); `pairPriority_role_agreement` & `pairPriority_tie_breaking_injective`; `nomination_highestPriority_{monotonic,finality}` & `nomination_latest_renomination_monotonic` |
| `rtci-sctp` | [`RtciFormal/Sctp.lean`](RtciFormal/Sctp.lean) | RFC 9260 §3.3.4, §7.2; RFC 1982 | `sna32lt_irrefl`, `sna32lt_asymm`, `sna32gt_iff_sna32lt_non_antipodal`, `sna32lt_trans_window`, `sna16lt_*` (`bv_decide` over the full `2^32 × 2^32` / `2^16 × 2^16` space); SACK gap-ack block validity & `advanceCumulativeTsn_monotonic`; `FlightState.flight_size_conserved` across arbitrary send/ack/timeout/retransmit traces |

## Running Locally

Install [elan](https://github.com/leanprover/elan) (the Lean version manager — `lean-toolchain` pins `leanprover/lean4:v4.20.0`), then:

```bash
# 1. Build all 5 Lean proof modules + rtci-oracle binary + run the 55-theorem axiom audit
./formal/lean/verify.sh

# 2. Run Rust differential oracle tests against the verified Lean 4 executable model
RTCI_LEAN_ORACLE="$PWD/formal/lean/.lake/build/bin/rtci-oracle" \
  cargo test -p rtci-dtls -p rtci-sframe -p rtci-srtp -p rtci-sctp -p rtci-ice lean_oracle
```

Because `formal/lean` uses pure Lean 4 core (no Mathlib), a cold build + full axiom audit + native oracle compile finishes in ~10 seconds.

## Differential Oracle Coverage

Each crate runs white-box differential tests comparing the production Rust implementation directly against `rtci-oracle` (compiled from the verified Lean 4 definitions in `Main.lean`):

- `rtci-dtls/src/lean_oracle_test.rs` — DTLS 1.3 `reconstruct_sequence_number`, read-epoch window progression & pruning, 2-bit epoch selection, and `KeyUpdateUnderOldKeys` (F-2) rejection
- `rtci-sframe/src/lean_oracle_test.rs` — `Header::encode`, strict `Header::decode` (including truncated & non-minimal inputs), `ReplayWindow::is_fresh`/`accept`
- `rtci-srtp/src/context/lean_oracle_test.rs` — `PackedSentSlot::pack`/`unpack`, `SrtpSsrcState::next_rollover_count`
- `rtci-sctp/src/lean_oracle_test.rs` — `sna32lt`, `sna32lte`, `sna32gt`, `sna32gte`, `sna16lt`
- `rtci-ice/src/agent/lean_oracle_test.rs` — `Agent::detect_role_conflict`, `CandidatePair::priority`, `Agent::accept_nomination`, and `Agent::validate_selected_pair` consent expiry
