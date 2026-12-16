/-!
# Formal Verification of `rtci-dtls` (RFC 9147 / RFC 5764)

Machine-checked Lean 4 proofs (zero `sorry`) of the DTLS 1.3 handshake security
and epoch-management invariants implemented in `rtci-dtls/src/dtls13/conn.rs`:

1. **Zero Key Export Before Authentication** (RFC 5764 §4.2 / RFC 9147):
   no sequence of handshake events can ever enable `export_keying_material` for
   SRTP before BOTH peer `Finished` MAC verification AND peer certificate
   fingerprint binding have succeeded.
2. **Zero Application Data Before `Established`**:
   application data is never accepted before reaching `HandshakeState::Established`
   at `readEpoch ≥ EPOCH_APPLICATION (3)` with full peer authentication.
3. **Epoch Monotonicity & 48-bit Ceiling** (RFC 9147 §6.1 & §8):
   `writeEpoch` and `readEpoch` never decrease across any handshake or `KeyUpdate`
   trace, and `writeEpoch` never exceeds `MAX_SEND_EPOCH = 2^48 - 1`.
4. **CNSA 2.0 / Hybrid Post-Quantum Transcript Policy Binding**:
   when `requireHybridPq = true`, no trace can reach `Established` or export
   SRTP keying material without an ML-KEM hybrid key share bound in the handshake
   transcript.
-/

namespace RtciFormal.Dtls

def epochPlaintext   : Nat := 0
def epochEarly       : Nat := 1
def epochHandshake   : Nat := 2
def epochApplication : Nat := 3
def maxSendEpoch     : Nat := (1 <<< 48) - 1

/-- Exact mirror of `HandshakeState` (`rtci-dtls/src/dtls13/conn.rs:76-91`). -/
inductive HandshakeState where
  | clientWaitServerHello
  | clientWaitEncryptedExtensions
  | clientWaitCertificateOrRequest
  | clientWaitCertificate
  | clientWaitCertificateVerify
  | clientWaitFinished
  | clientWaitConfirmation
  | serverWaitClientHello
  | serverWaitCertificate
  | serverWaitCertificateVerify
  | serverWaitFinished
  | established
  deriving DecidableEq, Repr

inductive Role where
  | client
  | server
  deriving DecidableEq, Repr

structure Conn13State where
  role                    : Role
  requireHybridPq         : Bool
  state                   : HandshakeState
  writeEpoch              : Nat
  readEpoch               : Nat
  hybridKemBound          : Bool
  certFingerprintVerified : Bool
  certVerifyOk            : Bool
  finishedVerified        : Bool
  deriving DecidableEq, Repr

def Conn13State.initClient (requireHybridPq : Bool) : Conn13State :=
  { role := .client
    requireHybridPq
    state := .clientWaitServerHello
    writeEpoch := epochPlaintext
    readEpoch := epochPlaintext
    hybridKemBound := false
    certFingerprintVerified := false
    certVerifyOk := false
    finishedVerified := false }

def Conn13State.initServer (requireHybridPq : Bool) : Conn13State :=
  { role := .server
    requireHybridPq
    state := .serverWaitClientHello
    writeEpoch := epochPlaintext
    readEpoch := epochPlaintext
    hybridKemBound := false
    certFingerprintVerified := false
    certVerifyOk := false
    finishedVerified := false }

/-- Events driving the DTLS 1.3 state machine. -/
inductive Event where
  | recvClientHello (hasHybridKem : Bool)
  | recvServerHello (hasHybridKem : Bool)
  | recvEncryptedExtensions
  | recvCertificateRequest
  | recvCertificate (fingerprintMatches : Bool)
  | recvCertificateVerify (sigValid : Bool)
  | recvFinished (macValid : Bool)
  | recvClientConfirmation
  | sendKeyUpdate
  | recvKeyUpdate
  deriving DecidableEq, Repr

/-- Exact security gate for SRTP `export_keying_material` (RFC 5764 §4.2). -/
def Conn13State.canExportSrtp (s : Conn13State) : Bool :=
  s.state == .established && s.finishedVerified && s.certFingerprintVerified &&
  s.certVerifyOk && (!s.requireHybridPq || s.hybridKemBound)

/-- Exact security gate for accepting DTLS application-data records. -/
def Conn13State.canAcceptAppData (s : Conn13State) : Bool :=
  s.state == .established && s.readEpoch ≥ epochApplication &&
  s.finishedVerified && s.certFingerprintVerified && s.certVerifyOk

/-- State transition function matching `rtci-dtls/src/dtls13/conn.rs`. -/
def Conn13State.step (s : Conn13State) (ev : Event) : Conn13State :=
  match s.state, ev with
  -- Server handshake progression
  | .serverWaitClientHello, .recvClientHello hasHybrid =>
      if s.requireHybridPq && !hasHybrid then
        s
      else
        { s with
          state := .serverWaitCertificate
          writeEpoch := max s.writeEpoch epochHandshake
          readEpoch := max s.readEpoch epochHandshake
          hybridKemBound := hasHybrid }
  | .serverWaitCertificate, .recvCertificate fpOk =>
      if fpOk then
        { s with state := .serverWaitCertificateVerify, certFingerprintVerified := true }
      else
        s
  | .serverWaitCertificateVerify, .recvCertificateVerify sigOk =>
      if sigOk then
        { s with state := .serverWaitFinished, certVerifyOk := true }
      else
        s
  | .serverWaitFinished, .recvFinished macOk =>
      if macOk then
        { s with
          state := .established
          writeEpoch := max s.writeEpoch epochApplication
          readEpoch := max s.readEpoch epochApplication
          finishedVerified := true }
      else
        s
  -- Client handshake progression
  | .clientWaitServerHello, .recvServerHello hasHybrid =>
      if s.requireHybridPq && !hasHybrid then
        s
      else
        { s with
          state := .clientWaitEncryptedExtensions
          writeEpoch := max s.writeEpoch epochHandshake
          readEpoch := max s.readEpoch epochHandshake
          hybridKemBound := hasHybrid }
  | .clientWaitEncryptedExtensions, .recvEncryptedExtensions =>
      { s with state := .clientWaitCertificateOrRequest }
  | .clientWaitCertificateOrRequest, .recvCertificateRequest =>
      { s with state := .clientWaitCertificate }
  | .clientWaitCertificateOrRequest, .recvCertificate fpOk =>
      if fpOk then
        { s with state := .clientWaitCertificateVerify, certFingerprintVerified := true }
      else
        s
  | .clientWaitCertificate, .recvCertificate fpOk =>
      if fpOk then
        { s with state := .clientWaitCertificateVerify, certFingerprintVerified := true }
      else
        s
  | .clientWaitCertificateVerify, .recvCertificateVerify sigOk =>
      if sigOk then
        { s with state := .clientWaitFinished, certVerifyOk := true }
      else
        s
  | .clientWaitFinished, .recvFinished macOk =>
      if macOk then
        { s with
          state := .clientWaitConfirmation
          writeEpoch := max s.writeEpoch epochApplication
          readEpoch := max s.readEpoch epochApplication
          finishedVerified := true }
      else
        s
  | .clientWaitConfirmation, .recvClientConfirmation =>
      { s with state := .established }
  -- Post-handshake KeyUpdate (RFC 9147 §8): strictly monotonic, bounded by MAX_SEND_EPOCH
  | .established, .sendKeyUpdate =>
      if s.writeEpoch < maxSendEpoch then
        { s with writeEpoch := s.writeEpoch + 1 }
      else
        s
  | .established, .recvKeyUpdate =>
      if s.readEpoch < maxSendEpoch then
        { s with readEpoch := s.readEpoch + 1 }
      else
        s
  | _, _ => s

def Conn13State.runTrace (s : Conn13State) : List Event → Conn13State
  | [] => s
  | ev :: rest => (s.step ev).runTrace rest

/-- Inductive security invariant maintained across EVERY reachable DTLS 1.3 state. -/
def Conn13State.inv (s : Conn13State) : Prop :=
  s.writeEpoch ≤ maxSendEpoch ∧
  s.readEpoch ≤ maxSendEpoch ∧
  -- After ServerHello/ClientHello, hybrid policy is satisfied
  (s.state ≠ .clientWaitServerHello ∧ s.state ≠ .serverWaitClientHello →
      s.requireHybridPq = true → s.hybridKemBound = true) ∧
  -- Certificate fingerprint verified before advancing past Certificate
  (s.state ∈ [.clientWaitCertificateVerify, .clientWaitFinished, .clientWaitConfirmation,
              .serverWaitCertificateVerify, .serverWaitFinished, .established] →
      s.certFingerprintVerified = true) ∧
  -- CertificateVerify signature verified before advancing past CertificateVerify
  (s.state ∈ [.clientWaitFinished, .clientWaitConfirmation, .serverWaitFinished, .established] →
      s.certVerifyOk = true) ∧
  -- Finished MAC verified and application epoch installed before Confirmation / Established
  (s.state ∈ [.clientWaitConfirmation, .established] →
      s.finishedVerified = true ∧ s.writeEpoch ≥ epochApplication ∧ s.readEpoch ≥ epochApplication)

theorem Conn13State.inv_initClient (pq : Bool) : (Conn13State.initClient pq).inv := by
  unfold Conn13State.inv Conn13State.initClient epochPlaintext maxSendEpoch
  dsimp only
  refine ⟨by omega, by omega, ?_, ?_, ?_, ?_⟩
  · intro h; exact absurd rfl h.1
  · intro h; simp at h
  · intro h; simp at h
  · intro h; simp at h

theorem Conn13State.inv_initServer (pq : Bool) : (Conn13State.initServer pq).inv := by
  unfold Conn13State.inv Conn13State.initServer epochPlaintext maxSendEpoch
  dsimp only
  refine ⟨by omega, by omega, ?_, ?_, ?_, ?_⟩
  · intro h; exact absurd rfl h.2
  · intro h; simp at h
  · intro h; simp at h
  · intro h; simp at h

/-- Every single state transition preserves the full DTLS 1.3 security invariant. -/
theorem Conn13State.inv_step (s : Conn13State) (ev : Event) (hinv : s.inv) :
    (s.step ev).inv := by
  rcases hinv with ⟨hwMax, hrMax, hPq, hFp, hCv, hFin⟩
  have hEpH : epochHandshake ≤ maxSendEpoch := by decide
  have hEpA : epochApplication ≤ maxSendEpoch := by decide
  cases hst : s.state <;> cases ev <;>
    simp only [Conn13State.step, hst]
  all_goals
    try exact ⟨hwMax, hrMax, hPq, hFp, hCv, hFin⟩
  -- Remaining non-trivial transitions:
  · -- clientWaitServerHello + recvServerHello
    rename_i hasHybrid
    by_cases hbad : (s.requireHybridPq && !hasHybrid) = true
    · simp only [hbad, ↓reduceIte]
      exact ⟨hwMax, hrMax, hPq, hFp, hCv, hFin⟩
    · simp only [hbad, Bool.false_eq_true, ↓reduceIte]
      unfold Conn13State.inv; dsimp only
      refine ⟨by omega, by omega, ?_, ?_, ?_, ?_⟩
      · intro _ hpq
        cases hasHybrid
        · simp [hpq] at hbad
        · rfl
      · intro h; simp at h
      · intro h; simp at h
      · intro h; simp at h
  · -- clientWaitEncryptedExtensions + recvEncryptedExtensions
    unfold Conn13State.inv; dsimp only
    refine ⟨hwMax, hrMax, ?_, ?_, ?_, ?_⟩
    · intro _ hpq
      exact hPq ⟨by simp [hst], by simp [hst]⟩ hpq
    · intro h; simp at h
    · intro h; simp at h
    · intro h; simp at h
  · -- clientWaitCertificateOrRequest + recvCertificateRequest
    unfold Conn13State.inv; dsimp only
    refine ⟨hwMax, hrMax, ?_, ?_, ?_, ?_⟩
    · intro _ hpq
      exact hPq ⟨by simp [hst], by simp [hst]⟩ hpq
    · intro h; simp at h
    · intro h; simp at h
    · intro h; simp at h
  · -- clientWaitCertificateOrRequest + recvCertificate
    rename_i fpOk
    by_cases hfp : fpOk = true
    · simp only [hfp, ↓reduceIte]
      unfold Conn13State.inv; dsimp only
      refine ⟨hwMax, hrMax, ?_, ?_, ?_, ?_⟩
      · intro _ hpq; exact hPq ⟨by simp [hst], by simp [hst]⟩ hpq
      · intro _; rfl
      · intro h; simp at h
      · intro h; simp at h
    · simp only [hfp, ↓reduceIte]
      exact ⟨hwMax, hrMax, hPq, hFp, hCv, hFin⟩
  · -- clientWaitCertificate + recvCertificate
    rename_i fpOk
    by_cases hfp : fpOk = true
    · simp only [hfp, ↓reduceIte]
      unfold Conn13State.inv; dsimp only
      refine ⟨hwMax, hrMax, ?_, ?_, ?_, ?_⟩
      · intro _ hpq; exact hPq ⟨by simp [hst], by simp [hst]⟩ hpq
      · intro _; rfl
      · intro h; simp at h
      · intro h; simp at h
    · simp only [hfp, ↓reduceIte]
      exact ⟨hwMax, hrMax, hPq, hFp, hCv, hFin⟩
  · -- clientWaitCertificateVerify + recvCertificateVerify
    rename_i sigOk
    by_cases hsig : sigOk = true
    · simp only [hsig, ↓reduceIte]
      unfold Conn13State.inv; dsimp only
      refine ⟨hwMax, hrMax, ?_, ?_, ?_, ?_⟩
      · intro _ hpq; exact hPq ⟨by simp [hst], by simp [hst]⟩ hpq
      · intro _; exact hFp (by simp [hst])
      · intro _; rfl
      · intro h; simp at h
    · simp only [hsig, ↓reduceIte]
      exact ⟨hwMax, hrMax, hPq, hFp, hCv, hFin⟩
  · -- clientWaitFinished + recvFinished
    rename_i macOk
    by_cases hmac : macOk = true
    · simp only [hmac, ↓reduceIte]
      unfold Conn13State.inv; dsimp only
      refine ⟨by omega, by omega, ?_, ?_, ?_, ?_⟩
      · intro _ hpq; exact hPq ⟨by simp [hst], by simp [hst]⟩ hpq
      · intro _; exact hFp (by simp [hst])
      · intro _; exact hCv (by simp [hst])
      · intro _; exact ⟨rfl, by omega, by omega⟩
    · simp only [hmac, ↓reduceIte]
      exact ⟨hwMax, hrMax, hPq, hFp, hCv, hFin⟩
  · -- clientWaitConfirmation + recvClientConfirmation
    unfold Conn13State.inv; dsimp only
    refine ⟨hwMax, hrMax, ?_, ?_, ?_, ?_⟩
    · intro _ hpq; exact hPq ⟨by simp [hst], by simp [hst]⟩ hpq
    · intro _; exact hFp (by simp [hst])
    · intro _; exact hCv (by simp [hst])
    · intro _; exact hFin (by simp [hst])
  · -- serverWaitClientHello + recvClientHello
    rename_i hasHybrid
    by_cases hbad : (s.requireHybridPq && !hasHybrid) = true
    · simp only [hbad, ↓reduceIte]
      exact ⟨hwMax, hrMax, hPq, hFp, hCv, hFin⟩
    · simp only [hbad, Bool.false_eq_true, ↓reduceIte]
      unfold Conn13State.inv; dsimp only
      refine ⟨by omega, by omega, ?_, ?_, ?_, ?_⟩
      · intro _ hpq
        cases hasHybrid
        · simp [hpq] at hbad
        · rfl
      · intro h; simp at h
      · intro h; simp at h
      · intro h; simp at h
  · -- serverWaitCertificate + recvCertificate
    rename_i fpOk
    by_cases hfp : fpOk = true
    · simp only [hfp, ↓reduceIte]
      unfold Conn13State.inv; dsimp only
      refine ⟨hwMax, hrMax, ?_, ?_, ?_, ?_⟩
      · intro _ hpq; exact hPq ⟨by simp [hst], by simp [hst]⟩ hpq
      · intro _; rfl
      · intro h; simp at h
      · intro h; simp at h
    · simp only [hfp, ↓reduceIte]
      exact ⟨hwMax, hrMax, hPq, hFp, hCv, hFin⟩
  · -- serverWaitCertificateVerify + recvCertificateVerify
    rename_i sigOk
    by_cases hsig : sigOk = true
    · simp only [hsig, ↓reduceIte]
      unfold Conn13State.inv; dsimp only
      refine ⟨hwMax, hrMax, ?_, ?_, ?_, ?_⟩
      · intro _ hpq; exact hPq ⟨by simp [hst], by simp [hst]⟩ hpq
      · intro _; exact hFp (by simp [hst])
      · intro _; rfl
      · intro h; simp at h
    · simp only [hsig, ↓reduceIte]
      exact ⟨hwMax, hrMax, hPq, hFp, hCv, hFin⟩
  · -- serverWaitFinished + recvFinished
    rename_i macOk
    by_cases hmac : macOk = true
    · simp only [hmac, ↓reduceIte]
      unfold Conn13State.inv; dsimp only
      refine ⟨by omega, by omega, ?_, ?_, ?_, ?_⟩
      · intro _ hpq; exact hPq ⟨by simp [hst], by simp [hst]⟩ hpq
      · intro _; exact hFp (by simp [hst])
      · intro _; exact hCv (by simp [hst])
      · intro _; exact ⟨rfl, by omega, by omega⟩
    · simp only [hmac, ↓reduceIte]
      exact ⟨hwMax, hrMax, hPq, hFp, hCv, hFin⟩
  · -- established + sendKeyUpdate
    by_cases hlt : s.writeEpoch < maxSendEpoch
    · simp only [hlt, ↓reduceIte]
      unfold Conn13State.inv; dsimp only
      have ⟨hfinE, hwE, hrE⟩ := hFin (by simp [hst])
      refine ⟨by omega, hrMax, ?_, ?_, ?_, ?_⟩
      · intro _ hpq; exact hPq ⟨by simp [hst], by simp [hst]⟩ hpq
      · intro _; exact hFp (by simp [hst])
      · intro _; exact hCv (by simp [hst])
      · intro _; exact ⟨hfinE, by omega, hrE⟩
    · simp only [hlt, ↓reduceIte]
      exact ⟨hwMax, hrMax, hPq, hFp, hCv, hFin⟩
  · -- established + recvKeyUpdate
    by_cases hlt : s.readEpoch < maxSendEpoch
    · simp only [hlt, ↓reduceIte]
      unfold Conn13State.inv; dsimp only
      have ⟨hfinE, hwE, hrE⟩ := hFin (by simp [hst])
      refine ⟨hwMax, by omega, ?_, ?_, ?_, ?_⟩
      · intro _ hpq; exact hPq ⟨by simp [hst], by simp [hst]⟩ hpq
      · intro _; exact hFp (by simp [hst])
      · intro _; exact hCv (by simp [hst])
      · intro _; exact ⟨hfinE, hwE, by omega⟩
    · simp only [hlt, ↓reduceIte]
      exact ⟨hwMax, hrMax, hPq, hFp, hCv, hFin⟩

theorem Conn13State.inv_runTrace (s : Conn13State) (tr : List Event) (hinv : s.inv) :
    (s.runTrace tr).inv := by
  induction tr generalizing s with
  | nil => exact hinv
  | cons ev rest ih => exact ih (s.step ev) (s.inv_step ev hinv)

/-- **Epoch Monotonicity Theorem (RFC 9147 §6.1 & §8)**:
    A single step never decreases either `writeEpoch` or `readEpoch`. -/
theorem Conn13State.epoch_monotonic_step (s : Conn13State) (ev : Event) :
    s.writeEpoch ≤ (s.step ev).writeEpoch ∧ s.readEpoch ≤ (s.step ev).readEpoch := by
  cases hst : s.state <;> cases ev <;>
    simp only [Conn13State.step, hst]
  all_goals
    first
    | exact ⟨Nat.le_refl _, Nat.le_refl _⟩
    | (split <;> (try dsimp only) <;> exact ⟨by omega, by omega⟩)

theorem Conn13State.epoch_monotonic_trace (s : Conn13State) (tr : List Event) :
    s.writeEpoch ≤ (s.runTrace tr).writeEpoch ∧ s.readEpoch ≤ (s.runTrace tr).readEpoch := by
  induction tr generalizing s with
  | nil => exact ⟨Nat.le_refl _, Nat.le_refl _⟩
  | cons ev rest ih =>
      have ⟨hw1, hr1⟩ := s.epoch_monotonic_step ev
      have ⟨hw2, hr2⟩ := ih (s.step ev)
      exact ⟨Nat.le_trans hw1 hw2, Nat.le_trans hr1 hr2⟩

/-- **Zero Unauthenticated Key Export / App Data Theorem (RFC 5764 §4.2 / RFC 9147)**:
    From ANY valid starting state (`initClient` or `initServer`) and ANY finite
    event trace `tr`, reaching `Established` guarantees:
    - peer `Finished` MAC was verified,
    - peer certificate fingerprint matched SDP,
    - peer `CertificateVerify` signature was verified,
    - application epochs (`≥ 3`) are installed and bounded by `MAX_SEND_EPOCH`, and
    - if `requireHybridPq = true`, an ML-KEM hybrid share was bound in the transcript. -/
theorem established_implies_full_authentication (s0 : Conn13State) (tr : List Event)
    (hinit : s0.inv) (hest : (s0.runTrace tr).state = .established) :
    let sf := s0.runTrace tr
    sf.finishedVerified = true ∧
    sf.certFingerprintVerified = true ∧
    sf.certVerifyOk = true ∧
    sf.writeEpoch ≥ epochApplication ∧
    sf.readEpoch ≥ epochApplication ∧
    sf.writeEpoch ≤ maxSendEpoch ∧
    sf.readEpoch ≤ maxSendEpoch ∧
    (sf.requireHybridPq = true → sf.hybridKemBound = true) := by
  have ⟨hwMax, hrMax, hPq, hFp, hCv, hFin⟩ := s0.inv_runTrace tr hinit
  have ⟨hfinE, hwE, hrE⟩ := hFin (by simp [hest])
  exact ⟨hfinE, hFp (by simp [hest]), hCv (by simp [hest]), hwE, hrE, hwMax, hrMax,
    hPq ⟨by simp [hest], by simp [hest]⟩⟩

end RtciFormal.Dtls
