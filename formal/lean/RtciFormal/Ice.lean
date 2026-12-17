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

/-- **Stale Authenticated Response Never Revives Expired Consent**:
    Once consent has expired (`lastAuthResponseMs + 30000 ≤ nowMs`), an older or
    replayed authenticated STUN timestamp `t ≤ lastAuthResponseMs` cannot re-enable
    media transmission. -/
theorem ConsentState.stale_response_never_revives (c : ConsentState) (t nowMs : Nat)
    (hstale : t ≤ c.lastAuthResponseMs)
    (hexpired : c.lastAuthResponseMs + consentTimeoutMs ≤ nowMs) :
    (c.apply (.authenticatedStunResponse t)).canSendMedia nowMs = false := by
  unfold ConsentState.apply ConsentState.canSendMedia
  dsimp only
  have hmax : max c.lastAuthResponseMs t = c.lastAuthResponseMs := Nat.max_eq_left hstale
  rw [hmax]
  have hnot : ¬ nowMs < c.lastAuthResponseMs + consentTimeoutMs := by omega
  simp [hnot]

/-! ## 4. RFC 7675 §5.1 Permanent 5-Tuple Revocation After Consent Expiry
    (`rtci-ice/src/candidate/candidate_pair.rs:115` & `rtci-ice/src/agent/mod.rs:4957-5010`) -/

/-- Models a single 5-tuple's consent lifecycle with RFC 7675 §5.1's `consent_lost` latch:
    "After consent is lost, the same ICE credentials MUST NOT be used on the affected
    5-tuple again." -/
structure ConsentSession where
  lastAuthResponseMs : Nat
  consentLost        : Bool
  deriving DecidableEq, Repr

inductive ConsentSessionEvent where
  | checkExpiry (nowMs : Nat)
  | authenticatedStunResponse (nowMs : Nat)
  | unauthenticatedPacket (nowMs : Nat)
  deriving DecidableEq, Repr

def ConsentSession.step (s : ConsentSession) (ev : ConsentSessionEvent) : ConsentSession :=
  if s.consentLost then
    s
  else
    match ev with
    | .checkExpiry nowMs =>
        if s.lastAuthResponseMs + consentTimeoutMs ≤ nowMs then
          { s with consentLost := true }
        else
          s
    | .authenticatedStunResponse t =>
        { s with lastAuthResponseMs := max s.lastAuthResponseMs t }
    | .unauthenticatedPacket _ =>
        s

def ConsentSession.runTrace (s : ConsentSession) : List ConsentSessionEvent → ConsentSession
  | [] => s
  | ev :: rest => (s.step ev).runTrace rest

def ConsentSession.canSendMedia (s : ConsentSession) (nowMs : Nat) : Bool :=
  !s.consentLost && decide (nowMs < s.lastAuthResponseMs + consentTimeoutMs)

private theorem ConsentSession.lost_absorbing (s : ConsentSession) (tr : List ConsentSessionEvent)
    (hlost : s.consentLost = true) :
    (s.runTrace tr).consentLost = true := by
  induction tr generalizing s with
  | nil => exact hlost
  | cons ev rest ih =>
      simp only [ConsentSession.runTrace, ConsentSession.step, hlost, ↓reduceIte]
      exact ih s hlost

/-- **Permanent 5-Tuple Consent Expiry Theorem (RFC 7675 §5.1)**:
    Once consent expires (`lastAuthResponseMs + 30000 ≤ expiryMs`) and is observed by
    `checkExpiry expiryMs`, `consentLost` latches permanently to `true` and
    `canSendMedia` remains `false` across ANY subsequent event trace — even if late
    authenticated STUN responses arrive afterwards. -/
theorem ConsentSession.expired_permanently_revokes_5tuple (s : ConsentSession)
    (expiryMs nowMs : Nat) (future : List ConsentSessionEvent)
    (hexp : s.lastAuthResponseMs + consentTimeoutMs ≤ expiryMs) :
    let sf := (s.step (.checkExpiry expiryMs)).runTrace future
    sf.consentLost = true ∧ sf.canSendMedia nowMs = false := by
  have hlost1 : (s.step (.checkExpiry expiryMs)).consentLost = true := by
    unfold ConsentSession.step
    by_cases h : s.consentLost = true
    · simp [h]
    · simp [h, hexp]
  have hlostF : ((s.step (.checkExpiry expiryMs)).runTrace future).consentLost = true :=
    ConsentSession.lost_absorbing _ future hlost1
  refine ⟨hlostF, ?_⟩
  unfold ConsentSession.canSendMedia
  simp [hlostF]

/-! ## 5. RFC 8445 §6.1.2.3 Pair Priority Tie-Breaking & §8.1.1 Nomination Finality
    (`rtci-ice/src/candidate/candidate_pair.rs:241-254`, `agent_selector.rs:1720-1768`) -/

/-- Exact mirror of `CandidatePair::priority` (`rtci-ice/src/candidate/candidate_pair.rs:241-254`,
    RFC 8445 §6.1.2.3):
    `pair_priority = 2^32 * MIN(G, D) + 2 * MAX(G, D) + (if G > D then 1 else 0)`. -/
def pairPriority (controlling : Bool) (localPrio remotePrio : Nat) : Nat :=
  let g := if controlling then localPrio else remotePrio
  let d := if controlling then remotePrio else localPrio
  (min g d) * (1 <<< 32) + 2 * (max g d) + (if g > d then 1 else 0)

/-- **Symmetric Pair-Priority Consensus Theorem (RFC 8445 §6.1.2.3)**:
    The controlling agent (local=`a`, remote=`b`) and the controlled agent
    (local=`b`, remote=`a`) ALWAYS derive the exact same 64-bit pair priority. -/
theorem pairPriority_role_agreement (a b : Nat) :
    pairPriority true a b = pairPriority false b a := by
  rfl

/-- **Deterministic Tie-Breaking Injectivity Theorem (RFC 8445 §6.1.2.3)**:
    Over valid RFC 8445 §5.1.2 candidate priorities (`< 2^31`), `pairPriority` is
    strictly injective in `(G, D)`: two pairs have the same combined priority if and
    only if they have identical controlling and controlled candidate priorities.
    In particular, `(a, b)` and `(b, a)` with `a ≠ b` ALWAYS tie-break strictly via
    the controlling agent's bit. -/
theorem pairPriority_tie_breaking_injective (g₁ d₁ g₂ d₂ : Nat)
    (hg1 : g₁ < 1 <<< 31) (hd1 : d₁ < 1 <<< 31)
    (hg2 : g₂ < 1 <<< 31) (hd2 : d₂ < 1 <<< 31)
    (heq : pairPriority true g₁ d₁ = pairPriority true g₂ d₂) :
    g₁ = g₂ ∧ d₁ = d₂ := by
  unfold pairPriority at heq
  dsimp only [↓reduceIte] at heq
  have hpow31 : (1 <<< 31 : Nat) = 2147483648 := by decide
  have hpow32 : (1 <<< 32 : Nat) = 4294967296 := by decide
  rw [hpow31] at hg1 hd1 hg2 hd2
  rw [hpow32] at heq
  by_cases h1 : g₁ > d₁ <;> by_cases h2 : g₂ > d₂
  · simp only [h1, h2, ↓reduceIte] at heq
    have hmin1 : min g₁ d₁ = d₁ := Nat.min_eq_right (by omega)
    have hmax1 : max g₁ d₁ = g₁ := Nat.max_eq_left (by omega)
    have hmin2 : min g₂ d₂ = d₂ := Nat.min_eq_right (by omega)
    have hmax2 : max g₂ d₂ = g₂ := Nat.max_eq_left (by omega)
    rw [hmin1, hmax1, hmin2, hmax2] at heq
    omega
  · simp only [h1, h2, ↓reduceIte] at heq
    omega
  · simp only [h1, h2, ↓reduceIte] at heq
    omega
  · simp only [h1, h2, ↓reduceIte] at heq
    have hmin1 : min g₁ d₁ = g₁ := Nat.min_eq_left (by omega)
    have hmax1 : max g₁ d₁ = d₁ := Nat.max_eq_right (by omega)
    have hmin2 : min g₂ d₂ = g₂ := Nat.min_eq_left (by omega)
    have hmax2 : max g₂ d₂ = d₂ := Nat.max_eq_right (by omega)
    rw [hmin1, hmax1, hmin2, hmax2] at heq
    omega

/-- Exact mirror of `NominationAcceptance` (`rtci-ice/src/agent/agent_config.rs:135`). -/
inductive NominationAcceptance where
  | highestPriority
  | latest
  deriving DecidableEq, Repr

/-- Summary of a nominated valid candidate pair for selection decisions. -/
structure NominatedPair where
  id               : Nat
  priority         : Nat
  remoteNomination : Nat
  deriving DecidableEq, Repr

/-- Exact mirror of `Agent::accept_nomination` (`rtci-ice/src/agent/agent_selector.rs:1720-1768`). -/
def acceptNomination (policy : NominationAcceptance) (disconnected : Bool)
    (current : Option NominatedPair) (offered : NominatedPair) : NominatedPair :=
  match current with
  | none => offered
  | some cur =>
      if cur.id == offered.id then
        cur
      else
        match policy with
        | .highestPriority =>
            if offered.priority > cur.priority || disconnected then offered else cur
        | .latest =>
            if offered.remoteNomination ≥ cur.remoteNomination then offered else cur

/-- **RFC 8445 §8.1.1 Highest-Priority Nomination Monotonicity**:
    Under `HighestPriority` while connected (`disconnected = false`), accepting any
    sequence of peer nominations NEVER decreases the selected pair's priority. -/
theorem nomination_highestPriority_monotonic (cur : NominatedPair)
    (offers : List NominatedPair) :
    cur.priority ≤
      (offers.foldl (fun c o => acceptNomination .highestPriority false (some c) o) cur).priority := by
  induction offers generalizing cur with
  | nil => exact Nat.le_refl _
  | cons o rest ih =>
      dsimp only [List.foldl]
      have hstep : cur.priority ≤ (acceptNomination .highestPriority false (some cur) o).priority := by
        unfold acceptNomination
        by_cases hid : (cur.id == o.id) = true
        · simp [hid]
        · simp only [hid, Bool.false_eq_true, ↓reduceIte, Bool.or_false]
          by_cases hgt : o.priority > cur.priority
          · simp [hgt]; omega
          · simp [hgt]
      exact Nat.le_trans hstep (ih _)

/-- **Nomination Finality Theorem (RFC 8445 §8.1.1)**:
    Under `HighestPriority` while connected (`disconnected = false`), once a pair `cur`
    is selected, NO sequence of lower-or-equal-priority nominations can ever displace it. -/
theorem nomination_highestPriority_finality (cur : NominatedPair)
    (offers : List NominatedPair)
    (hdom : ∀ o ∈ offers, o.priority ≤ cur.priority) :
    offers.foldl (fun c o => acceptNomination .highestPriority false (some c) o) cur = cur := by
  induction offers with
  | nil => rfl
  | cons o rest ih =>
      dsimp only [List.foldl]
      have ho : o.priority ≤ cur.priority := hdom o (List.mem_cons_self ..)
      have hsame : acceptNomination .highestPriority false (some cur) o = cur := by
        unfold acceptNomination
        by_cases hid : (cur.id == o.id) = true
        · simp [hid]
        · have hnot : ¬ (o.priority > cur.priority) := by omega
          simp [hid, hnot]
      rw [hsame]
      exact ih (fun x hx => hdom x (List.mem_cons_of_mem _ hx))

/-- **Renomination Counter Monotonicity Theorem (libwebrtc `Latest` policy)**:
    Under `NominationAcceptance::Latest`, accepting any sequence of peer nominations
    NEVER decreases the winning `remoteNomination` counter (delayed earlier nominations
    with a lower `NOMINATION` attribute cannot revert the selected pair). -/
theorem nomination_latest_renomination_monotonic (cur : NominatedPair)
    (disconnected : Bool) (offers : List NominatedPair) :
    cur.remoteNomination ≤
      (offers.foldl (fun c o => acceptNomination .latest disconnected (some c) o) cur).remoteNomination := by
  induction offers generalizing cur with
  | nil => exact Nat.le_refl _
  | cons o rest ih =>
      dsimp only [List.foldl]
      have hstep : cur.remoteNomination ≤
          (acceptNomination .latest disconnected (some cur) o).remoteNomination := by
        unfold acceptNomination
        by_cases hid : (cur.id == o.id) = true
        · simp [hid]
        · simp only [hid, Bool.false_eq_true, ↓reduceIte]
          by_cases hge : o.remoteNomination ≥ cur.remoteNomination
          · simp [hge]
          · simp [hge]
      exact Nat.le_trans hstep (ih _)

end RtciFormal.Ice
