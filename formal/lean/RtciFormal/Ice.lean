/-!
# Formal Verification of `rtci-ice` (RFC 8445 / RFC 7675)

Machine-checked Lean 4 proofs (zero `sorry`) of the ICE role-conflict resolution,
candidate-pair state machine, and consent-freshness invariants implemented in
`rtci-ice/src/agent/mod.rs` and `rtci-ice/src/candidate/candidate_pair.rs`:

1. **ICE Role-Conflict Antisymmetry & 1-RTT Termination** (RFC 8445 §7.3.1.1;
   `rtci-ice/src/agent/mod.rs:5923-5975`):
   - Opposite roles never conflict.
   - Same-role peers with distinct 64-bit tie-breakers (`tbA ≠ tbB`) ALWAYS
     resolve into opposite roles (`controlling` vs `controlled`) within at most
     one round-trip — never livelocking.
2. **Candidate-Pair `Failed` Absorbing State** (RFC 8445 §6.1.2.6;
   `rtci-ice/src/candidate/candidate_pair.rs:17`):
   once a candidate pair enters `Failed`, no subsequent check/unfreeze/response
   event can ever resurrect it to `Waiting`, `InProgress`, or `Succeeded`.
3. **Consent Freshness 30-Second Hard-Stop** (RFC 7675 §5.1):
   once `30_000 ms` have elapsed since the last authenticated STUN consent
   response, `consentValid` is `false` and media transmission is strictly halted;
   unauthenticated packets can NEVER extend the consent deadline.
-/

namespace RtciFormal.Ice

/-! ## 1. RFC 8445 §7.3.1.1 Role-Conflict Resolution (`rtci-ice/src/agent/mod.rs:5923-5975`) -/

inductive IceRole where
  | controlling
  | controlled
  deriving DecidableEq, Repr

def IceRole.flip : IceRole → IceRole
  | .controlling => .controlled
  | .controlled  => .controlling

structure RoleConflictOutcome where
  newRole : IceRole
  send487 : Bool
  deriving DecidableEq, Repr

/-- Exact mirror of `Agent::detect_role_conflict` (`rtci-ice/src/agent/mod.rs:5923-5975`). -/
def detectRoleConflict (localRole : IceRole) (localTb : Nat)
    (remoteRole : IceRole) (remoteTb : Nat) : RoleConflictOutcome :=
  match localRole, remoteRole with
  | .controlling, .controlling =>
      if localTb ≥ remoteTb then
        { newRole := .controlling, send487 := true }
      else
        { newRole := .controlled, send487 := false }
  | .controlled, .controlled =>
      if localTb ≥ remoteTb then
        { newRole := .controlling, send487 := false }
      else
        { newRole := .controlled, send487 := true }
  | r, _ =>
      { newRole := r, send487 := false }

/-- Opposite roles never conflict and never mutate role. -/
theorem roleConflict_opposite_noop (localRole remoteRole : IceRole) (localTb remoteTb : Nat)
    (hne : localRole ≠ remoteRole) :
    detectRoleConflict localRole localTb remoteRole remoteTb =
      { newRole := localRole, send487 := false } := by
  cases localRole <;> cases remoteRole
  · exact absurd rfl hne
  · rfl
  · rfl
  · exact absurd rfl hne

/-- When a peer receives a 487 Role Conflict error response (RFC 8445 §7.2.5.1),
    it switches to the opposite role. -/
def handleRoleConflict487 (role : IceRole) : IceRole :=
  role.flip

/-- **1-RTT Role-Conflict Termination Theorem (RFC 8445 §7.3.1.1 & §7.2.5.1)**:
    Suppose peer A (tie-breaker `tbA`) and peer B (tie-breaker `tbB ≠ tbA`) start in
    the same role `r` and peer B sends a Binding Request to peer A.
    - If A does NOT send 487, A immediately switched role so A and B now have
      OPPOSITE roles (`newRoleA ≠ r`).
    - If A DOES send 487, A retained role `r` and B receives 487 and flips to
      `r.flip`, so again A and B have OPPOSITE roles (`newRoleA ≠ r.flip`).
    In every case, one single request/response resolves the conflict! -/
theorem roleConflict_resolves_in_one_rtt (r : IceRole) (tbA tbB : Nat) :
    let outA := detectRoleConflict r tbA r tbB
    let finalRoleB := if outA.send487 then handleRoleConflict487 r else r
    outA.newRole ≠ finalRoleB := by
  cases r <;> dsimp only [detectRoleConflict, handleRoleConflict487, IceRole.flip]
  · by_cases h : tbA ≥ tbB
    · simp [h]
    · simp [h]
  · by_cases h : tbA ≥ tbB
    · simp [h]
    · simp [h]

/-- **Tie-Breaker Antisymmetry Theorem**:
    When both peers simultaneously send Binding Requests to each other with the
    same role `r` and distinct tie-breakers (`tbA ≠ tbB`), EXACTLY ONE peer
    switches role immediately and the other sends 487 — they can never both
    switch (which would swap roles and cause a livelock) and can never both
    refuse to switch. -/
theorem roleConflict_simultaneous_antisymmetry (r : IceRole) (tbA tbB : Nat)
    (hne : tbA ≠ tbB) :
    let outA := detectRoleConflict r tbA r tbB
    let outB := detectRoleConflict r tbB r tbA
    outA.send487 = !outB.send487 ∧ outA.newRole ≠ outB.newRole := by
  cases r <;> dsimp only [detectRoleConflict]
  · by_cases h : tbA ≥ tbB
    · have hnot : ¬ tbB ≥ tbA := by omega
      simp [h, hnot]
    · have hge : tbB ≥ tbA := by omega
      simp [h, hge]
  · by_cases h : tbA ≥ tbB
    · have hnot : ¬ tbB ≥ tbA := by omega
      simp [h, hnot]
    · have hge : tbB ≥ tbA := by omega
      simp [h, hge]

/-! ## 2. Candidate-Pair State Machine (`rtci-ice/src/candidate/candidate_pair.rs:17`) -/

inductive CandidatePairState where
  | frozen
  | waiting
  | inProgress
  | failed
  | succeeded
  deriving DecidableEq, Repr

inductive PairEvent where
  | unfreeze
  | startCheck
  | checkSucceeded
  | checkFailed
  deriving DecidableEq, Repr

/-- Exact transition rules for a single candidate pair (RFC 8445 §6.1.2.6). -/
def CandidatePairState.step (st : CandidatePairState) (ev : PairEvent) : CandidatePairState :=
  match st, ev with
  | .frozen, .unfreeze         => .waiting
  | .waiting, .startCheck      => .inProgress
  | .inProgress, .checkSucceeded => .succeeded
  | .inProgress, .checkFailed  => .failed
  | .waiting, .checkFailed     => .failed
  | .frozen, .checkFailed      => .failed
  | .succeeded, .checkFailed   => .failed
  | .failed, _                 => .failed
  | s, _                       => s

def CandidatePairState.runTrace (st : CandidatePairState) : List PairEvent → CandidatePairState
  | [] => st
  | ev :: rest => (st.step ev).runTrace rest

/-- **`Failed` Absorbing State Theorem**:
    Once a candidate pair transitions to `Failed`, NO sequence of events can ever
    resurrect it to `Frozen`, `Waiting`, `InProgress`, or `Succeeded`. -/
theorem CandidatePairState.failed_absorbing (tr : List PairEvent) :
    CandidatePairState.failed.runTrace tr = .failed := by
  induction tr with
  | nil => rfl
  | cons ev rest ih =>
      simp only [CandidatePairState.runTrace, CandidatePairState.step]
      exact ih

/-! ## 3. RFC 7675 §5.1 Consent Freshness Hard-Stop -/

/-- RFC 7675 §5.1 consent expiry timeout in milliseconds (30 seconds). -/
def consentTimeoutMs : Nat := 30000

structure ConsentState where
  lastAuthResponseMs : Nat
  deriving DecidableEq, Repr

inductive ConsentEvent where
  | authenticatedStunResponse (nowMs : Nat)
  | unauthenticatedPacket (nowMs : Nat)
  deriving DecidableEq, Repr

def ConsentState.apply (c : ConsentState) (ev : ConsentEvent) : ConsentState :=
  match ev with
  | .authenticatedStunResponse t => { lastAuthResponseMs := max c.lastAuthResponseMs t }
  | .unauthenticatedPacket _     => c

def ConsentState.canSendMedia (c : ConsentState) (nowMs : Nat) : Bool :=
  nowMs < c.lastAuthResponseMs + consentTimeoutMs

/-- **RFC 7675 §5.1 Hard-Stop Theorem**:
    If `nowMs ≥ lastAuthResponseMs + 30000`, media transmission is strictly prohibited. -/
theorem ConsentState.hard_stop_after_30s (c : ConsentState) (nowMs : Nat)
    (hexpired : c.lastAuthResponseMs + consentTimeoutMs ≤ nowMs) :
    c.canSendMedia nowMs = false := by
  unfold ConsentState.canSendMedia
  have hnot : ¬ nowMs < c.lastAuthResponseMs + consentTimeoutMs := by omega
  simp [hnot]

/-- **Unauthenticated Traffic Isolation Theorem** (matches `test_unauthenticated_traffic_does_not_refresh_consent`):
    Any finite sequence of unauthenticated packets NEVER extends consent lifetime. -/
theorem ConsentState.unauth_never_refreshes (c : ConsentState) (timestamps : List Nat)
    (nowMs : Nat) :
    let c' := timestamps.foldl (fun st t => st.apply (.unauthenticatedPacket t)) c
    c'.canSendMedia nowMs = c.canSendMedia nowMs := by
  induction timestamps generalizing c with
  | nil => rfl
  | cons t ts ih =>
      exact ih c

end RtciFormal.Ice
