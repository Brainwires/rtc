/-!
# Formal Verification of JSEP / WebRTC Signaling State Machine (RFC 9429 / RFC 3264)

Machine-checked Lean 4 proofs (zero `sorry`, zero custom axioms) of the SDP
offer/answer signaling state machine implemented in:
- `src/peer_connection/state/signaling_state.rs` (`RTCSignalingState`, `StateChangeOp`,
  `check_next_signaling_state`)
- `src/peer_connection/sdp/sdp_type.rs` (`RTCSdpType`)

Verified properties:
1. Exact equivalence between the functional transition table `nextSignalingState`
   and the verbatim Rust validator `checkNextSignalingState`.
2. `closed` is strictly absorbing: no `(op, sdpType)` transition can leave `closed`.
3. Standard offer/answer round-trips (both local-offerer and remote-offerer) succeed
   and return to `stable`.
4. Every accepted `.answer` transition lands in `stable`.
5. Every accepted `.rollback` transition lands in `stable`, cannot originate from
   `closed`, and is only permitted from pending offer states (`haveLocalOffer` or
   `haveRemoteOffer`), matching RFC 9429 §5.7 and the Rust implementation.
6. Answers in `stable` (glare / unsolicited answer) are always rejected.
7. No SDP signaling transition can produce `closed` (only explicit `close()` does).
8. `checkNextSignalingState` is deterministic: each `(cur, op, sdpType)` admits at
   most one valid successor state.
-/

namespace RtciFormal.Jsep

/-! ## 1. Signaling State, Operation, and SDP Types -/

/-- Exact mirror of `RTCSignalingState` (`src/peer_connection/state/signaling_state.rs:188-249`),
    modeling all six valid WebRTC / JSEP signaling states. -/
inductive SignalingState where
  | stable
  | haveLocalOffer
  | haveRemoteOffer
  | haveLocalPranswer
  | haveRemotePranswer
  | closed
  deriving DecidableEq, Repr

/-- Exact mirror of `StateChangeOp` (`src/peer_connection/state/signaling_state.rs:8-12`). -/
inductive StateChangeOp where
  | setLocal
  | setRemote
  deriving DecidableEq, Repr

/-- Exact mirror of `RTCSdpType` (`src/peer_connection/sdp/sdp_type.rs:91-171`),
    modeling the four valid SDP description types. -/
inductive SdpType where
  | offer
  | pranswer
  | answer
  | rollback
  deriving DecidableEq, Repr

/-! ## 2. Executable Transition Function & Rust Validator Mirror -/

/-- Functional transition table for the JSEP signaling state machine, matching
    `check_next_signaling_state` in `src/peer_connection/state/signaling_state.rs:308-451`. -/
def nextSignalingState (cur : SignalingState) (op : StateChangeOp) (sdpType : SdpType) :
    Option SignalingState :=
  match cur, op, sdpType with
  -- Stable state
  | .stable, .setLocal,  .offer    => some .haveLocalOffer
  | .stable, .setRemote, .offer    => some .haveRemoteOffer
  -- HaveLocalOffer state (RFC 9429 §5.7 allows rollback via either SetLocal or SetRemote)
  | .haveLocalOffer, .setRemote, .answer   => some .stable
  | .haveLocalOffer, .setRemote, .pranswer => some .haveRemotePranswer
  | .haveLocalOffer, .setRemote, .rollback => some .stable
  | .haveLocalOffer, .setLocal,  .offer    => some .haveLocalOffer
  | .haveLocalOffer, .setLocal,  .rollback => some .stable
  -- HaveRemotePranswer state
  | .haveRemotePranswer, .setRemote, .answer   => some .stable
  | .haveRemotePranswer, .setRemote, .pranswer => some .haveRemotePranswer
  -- HaveRemoteOffer state (RFC 9429 §5.7 allows rollback via either SetLocal or SetRemote)
  | .haveRemoteOffer, .setLocal,  .answer   => some .stable
  | .haveRemoteOffer, .setLocal,  .pranswer => some .haveLocalPranswer
  | .haveRemoteOffer, .setLocal,  .rollback => some .stable
  | .haveRemoteOffer, .setRemote, .offer    => some .haveRemoteOffer
  | .haveRemoteOffer, .setRemote, .rollback => some .stable
  -- HaveLocalPranswer state
  | .haveLocalPranswer, .setLocal, .answer   => some .stable
  | .haveLocalPranswer, .setLocal, .pranswer => some .haveLocalPranswer
  -- Closed and all other combinations are invalid
  | _, _, _ => none

/-- Verbatim mirror of `check_next_signaling_state` in
    `src/peer_connection/state/signaling_state.rs:308-451`, preserving its exact
    rollback guard and state-by-state match structure. -/
def checkNextSignalingState (cur next : SignalingState) (op : StateChangeOp) (sdpType : SdpType) :
    Bool :=
  -- Special case for rollbacks in Stable
  if sdpType == .rollback && cur == .stable then
    false
  -- Rollback undoes pending offer in HaveLocalOffer / HaveRemoteOffer regardless of op
  else if sdpType == .rollback && next == .stable &&
      (cur == .haveLocalOffer || cur == .haveRemoteOffer) then
    true
  else
    match cur with
    | .stable =>
        match op with
        | .setLocal  => sdpType == .offer && next == .haveLocalOffer
        | .setRemote => sdpType == .offer && next == .haveRemoteOffer
    | .haveLocalOffer =>
        match op with
        | .setRemote =>
            match sdpType with
            | .answer   => next == .stable
            | .pranswer => next == .haveRemotePranswer
            | _         => false
        | .setLocal =>
            match sdpType with
            | .offer    => next == .haveLocalOffer
            | .rollback => next == .stable
            | _         => false
    | .haveRemotePranswer =>
        match op with
        | .setRemote =>
            match sdpType with
            | .answer   => next == .stable
            | .pranswer => next == .haveRemotePranswer
            | _         => false
        | .setLocal => false
    | .haveRemoteOffer =>
        match op with
        | .setLocal =>
            match sdpType with
            | .answer   => next == .stable
            | .pranswer => next == .haveLocalPranswer
            | _         => false
        | .setRemote =>
            match sdpType with
            | .offer    => next == .haveRemoteOffer
            | .rollback => next == .stable
            | _         => false
    | .haveLocalPranswer =>
        match op with
        | .setLocal =>
            match sdpType with
            | .answer   => next == .stable
            | .pranswer => next == .haveLocalPranswer
            | _         => false
        | .setRemote => false
    | .closed => false

/-- Multi-step signaling trace execution over `(StateChangeOp × SdpType)` pairs. -/
def applySignalingTrace (st : SignalingState) : List (StateChangeOp × SdpType) → Option SignalingState
  | [] => some st
  | (op, sdpType) :: rest =>
      match nextSignalingState st op sdpType with
      | none => none
      | some next => applySignalingTrace next rest

/-! ## 3. Machine-Checked Theorems -/

/-- Exact equivalence between the verbatim Rust validator `checkNextSignalingState`
    and the functional transition table `nextSignalingState`. -/
theorem checkNextSignalingState_iff_nextSignalingState
    (cur next : SignalingState) (op : StateChangeOp) (sdpType : SdpType) :
    checkNextSignalingState cur next op sdpType = true ↔
      nextSignalingState cur op sdpType = some next := by
  cases cur <;> cases next <;> cases op <;> cases sdpType <;> decide

/-- `closed` is strictly absorbing: no `(op, sdpType)` transition can succeed from `closed`. -/
theorem closed_is_absorbing (op : StateChangeOp) (sdpType : SdpType) :
    nextSignalingState .closed op sdpType = none := by
  cases op <;> cases sdpType <;> rfl

/-- Local offerer round-trip:
    `stable -> (setLocal, offer) -> haveLocalOffer -> (setRemote, answer) -> stable`. -/
theorem offer_answer_local_roundtrip :
    nextSignalingState .stable .setLocal .offer = some .haveLocalOffer ∧
    nextSignalingState .haveLocalOffer .setRemote .answer = some .stable := by
  exact ⟨rfl, rfl⟩

/-- Remote offerer round-trip:
    `stable -> (setRemote, offer) -> haveRemoteOffer -> (setLocal, answer) -> stable`. -/
theorem offer_answer_remote_roundtrip :
    nextSignalingState .stable .setRemote .offer = some .haveRemoteOffer ∧
    nextSignalingState .haveRemoteOffer .setLocal .answer = some .stable := by
  exact ⟨rfl, rfl⟩

/-- Whenever an `.answer` transition succeeds, the resulting signaling state is `stable`. -/
theorem answer_always_lands_stable (cur next : SignalingState) (op : StateChangeOp)
    (h : nextSignalingState cur op .answer = some next) :
    next = .stable := by
  cases cur <;> cases op <;> simp [nextSignalingState] at h <;> exact h.symm

/-- Whenever a `.rollback` transition succeeds, it lands in `stable` and cannot have
    originated from `closed`. -/
theorem rollback_always_lands_stable (cur next : SignalingState) (op : StateChangeOp)
    (h : nextSignalingState cur op .rollback = some next) :
    next = .stable ∧ cur ≠ .closed := by
  cases cur <;> cases op <;> simp [nextSignalingState] at h
  all_goals exact ⟨h.symm, by decide⟩

/-- Exact characterization of rollback origins: rollback succeeds only from
    `haveLocalOffer` or `haveRemoteOffer` (never from `stable`, `closed`, or
    provisional-answer states, matching RFC 9429 §5.7 / `signaling_state.rs:323-331`). -/
theorem rollback_only_from_pending_offer (cur next : SignalingState) (op : StateChangeOp)
    (h : nextSignalingState cur op .rollback = some next) :
    cur = .haveLocalOffer ∨ cur = .haveRemoteOffer := by
  cases cur <;> cases op <;> simp [nextSignalingState] at h
  · exact Or.inl rfl
  · exact Or.inl rfl
  · exact Or.inr rfl
  · exact Or.inr rfl

/-- Applying an answer in `stable` (either remote or local) is always rejected. -/
theorem glare_remote_answer_rejected_in_stable :
    nextSignalingState .stable .setRemote .answer = none ∧
    nextSignalingState .stable .setLocal .answer = none := by
  exact ⟨rfl, rfl⟩

/-- No SDP signaling transition can ever reach `closed` (only explicit `close()` does). -/
theorem no_transition_reaches_closed (cur : SignalingState) (op : StateChangeOp) (sdpType : SdpType) :
    nextSignalingState cur op sdpType ≠ some .closed := by
  cases cur <;> cases op <;> cases sdpType <;> decide

/-- Determinism of `checkNextSignalingState`: for any `(cur, op, sdpType)`, at most
    one next state is accepted. -/
theorem transition_deterministic (cur n1 n2 : SignalingState) (op : StateChangeOp)
    (sdpType : SdpType)
    (h1 : checkNextSignalingState cur n1 op sdpType = true)
    (h2 : checkNextSignalingState cur n2 op sdpType = true) :
    n1 = n2 := by
  rw [checkNextSignalingState_iff_nextSignalingState] at h1 h2
  rw [h1] at h2
  exact Option.some.inj h2

/-- Multi-step consequence: starting from any non-closed state, no finite sequence of
    SDP signaling operations can ever transition into `closed`. -/
theorem no_sdp_trace_reaches_closed (st : SignalingState) (hne : st ≠ .closed)
    (tr : List (StateChangeOp × SdpType)) :
    applySignalingTrace st tr ≠ some .closed := by
  induction tr generalizing st with
  | nil =>
      intro h
      simp [applySignalingTrace] at h
      exact hne h
  | cons step rest ih =>
      rcases step with ⟨op, sdpType⟩
      simp only [applySignalingTrace]
      cases hnext : nextSignalingState st op sdpType with
      | none => simp
      | some next =>
          have hnotclosed : next ≠ .closed := by
            intro heq
            subst heq
            exact no_transition_reaches_closed st op sdpType hnext
          exact ih next hnotclosed

end RtciFormal.Jsep
