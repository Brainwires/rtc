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

/-! ## 2. Strictly Monotonic Key-Update Progression & Key Separation (RFC 9147 §6.1, §8) -/

inductive KeyDirection where
  | clientWrite
  | serverWrite
  deriving DecidableEq, Repr

/-- Key-schedule stage matching `rtci-dtls/src/dtls13/key_schedule.rs`. -/
inductive KeyStage where
  | early
  | handshake
  | application (generation : Nat)
  deriving DecidableEq, Repr

/-- Unique traffic-key identity indexed by direction and key-schedule stage. -/
structure TrafficKeyId where
  direction : KeyDirection
  stage     : KeyStage
  deriving DecidableEq, Repr

/-- Maps a DTLS 1.3 epoch number to its key-schedule stage (`epoch = 0` is plaintext). -/
def epochToStage (epoch : Nat) : Option KeyStage :=
  if epoch == epochPlaintext then none
  else if epoch == epochEarly then some .early
  else if epoch == epochHandshake then some .handshake
  else some (.application (epoch - epochApplication))

/-- Traffic key identity installed for `(dir, epoch)`. -/
def trafficKeyForEpoch (dir : KeyDirection) (epoch : Nat) : Option TrafficKeyId :=
  match epochToStage epoch with
  | none => none
  | some st => some { direction := dir, stage := st }

/-- **Strict Write-Epoch Progression on `sendKeyUpdate` (RFC 9147 §8)**:
    In `Established` below `MAX_SEND_EPOCH`, sending a `KeyUpdate` strictly
    advances `writeEpoch` by exactly 1. -/
theorem Conn13State.sendKeyUpdate_strictly_monotonic (s : Conn13State)
    (hest : s.state = .established) (hlt : s.writeEpoch < maxSendEpoch) :
    (s.step .sendKeyUpdate).writeEpoch = s.writeEpoch + 1 ∧
    s.writeEpoch < (s.step .sendKeyUpdate).writeEpoch := by
  simp [Conn13State.step, hest, hlt]

/-- **Strict Read-Epoch Progression on `recvKeyUpdate` (RFC 9147 §8)**:
    In `Established` below `MAX_SEND_EPOCH`, receiving a valid `KeyUpdate`
    strictly advances `readEpoch` by exactly 1. -/
theorem Conn13State.recvKeyUpdate_strictly_monotonic (s : Conn13State)
    (hest : s.state = .established) (hlt : s.readEpoch < maxSendEpoch) :
    (s.step .recvKeyUpdate).readEpoch = s.readEpoch + 1 ∧
    s.readEpoch < (s.step .recvKeyUpdate).readEpoch := by
  simp [Conn13State.step, hest, hlt]

/-- **Key-Update Separation / No Cross-Epoch Key Reuse**:
    For any protected epochs `e₁, e₂ ≥ 1` and directions `d₁, d₂`, equal traffic-key
    identities imply identical direction and identical epoch. Handshake keys (`epoch = 2`),
    early-data keys (`epoch = 1`), and every post-handshake `KeyUpdate` generation
    (`epoch = 3, 4, 5, ...`) are pairwise disjoint. -/
theorem trafficKeyForEpoch_injective (d₁ d₂ : KeyDirection) (e₁ e₂ : Nat)
    (h1 : 1 ≤ e₁) (h2 : 1 ≤ e₂)
    (heq : trafficKeyForEpoch d₁ e₁ = trafficKeyForEpoch d₂ e₂) :
    d₁ = d₂ ∧ e₁ = e₂ := by
  unfold trafficKeyForEpoch epochToStage epochPlaintext epochEarly epochHandshake epochApplication at heq
  by_cases he1_1 : e₁ = 1 <;> by_cases he2_1 : e₂ = 1
  · subst he1_1; subst he2_1
    simp only [beq_iff_eq, show (1 : Nat) ≠ 0 by omega, ↓reduceIte] at heq
    cases heq; exact ⟨rfl, rfl⟩
  · subst he1_1
    by_cases he2_2 : e₂ = 2
    · subst he2_2
      simp only [beq_iff_eq, show (1 : Nat) ≠ 0 by omega, show (2 : Nat) ≠ 0 by omega,
        show (2 : Nat) ≠ 1 by omega, ↓reduceIte] at heq
      cases heq
    · simp only [beq_iff_eq, show (1 : Nat) ≠ 0 by omega, show e₂ ≠ 0 by omega,
        he2_1, he2_2, ↓reduceIte] at heq
      cases heq
  · subst he2_1
    by_cases he1_2 : e₁ = 2
    · subst he1_2
      simp only [beq_iff_eq, show (1 : Nat) ≠ 0 by omega, show (2 : Nat) ≠ 0 by omega,
        show (2 : Nat) ≠ 1 by omega, ↓reduceIte] at heq
      cases heq
    · simp only [beq_iff_eq, show (1 : Nat) ≠ 0 by omega, show e₁ ≠ 0 by omega,
        he1_1, he1_2, ↓reduceIte] at heq
      cases heq
  · by_cases he1_2 : e₁ = 2 <;> by_cases he2_2 : e₂ = 2
    · subst he1_2; subst he2_2
      simp only [beq_iff_eq, show (2 : Nat) ≠ 0 by omega, show (2 : Nat) ≠ 1 by omega,
        ↓reduceIte] at heq
      cases heq; exact ⟨rfl, rfl⟩
    · subst he1_2
      simp only [beq_iff_eq, show (2 : Nat) ≠ 0 by omega, show (2 : Nat) ≠ 1 by omega,
        show e₂ ≠ 0 by omega, he2_1, he2_2, ↓reduceIte] at heq
      cases heq
    · subst he2_2
      simp only [beq_iff_eq, show (2 : Nat) ≠ 0 by omega, show (2 : Nat) ≠ 1 by omega,
        show e₁ ≠ 0 by omega, he1_1, he1_2, ↓reduceIte] at heq
      cases heq
    · simp only [beq_iff_eq, show e₁ ≠ 0 by omega, show e₂ ≠ 0 by omega,
        he1_1, he2_1, he1_2, he2_2, ↓reduceIte, Option.some.injEq, TrafficKeyId.mk.injEq,
        KeyStage.application.injEq] at heq
      exact ⟨heq.1, by omega⟩

/-- **Fresh Key on Every `KeyUpdate`**:
    After `sendKeyUpdate` in `Established`, the newly installed write traffic key is
    strictly distinct from EVERY earlier epoch's traffic key `e ≤ s.writeEpoch`. -/
theorem sendKeyUpdate_fresh_traffic_key (s : Conn13State) (dir : KeyDirection)
    (hinv : s.inv) (hest : s.state = .established) (hlt : s.writeEpoch < maxSendEpoch)
    (e : Nat) (he_le : e ≤ s.writeEpoch) :
    trafficKeyForEpoch dir (s.step .sendKeyUpdate).writeEpoch ≠ trafficKeyForEpoch dir e := by
  have ⟨hwEq, _⟩ := s.sendKeyUpdate_strictly_monotonic hest hlt
  rw [hwEq]
  intro heq
  by_cases he0 : e = 0
  · subst he0
    have ⟨_, _, _, _, _, hFin⟩ := hinv
    have ⟨_, hwApp, _⟩ := hFin (by simp [hest])
    unfold trafficKeyForEpoch epochToStage epochPlaintext epochEarly epochHandshake epochApplication at heq
    have hne0 : s.writeEpoch + 1 ≠ 0 := by omega
    have hne1 : s.writeEpoch + 1 ≠ 1 := by unfold epochApplication at hwApp; omega
    have hne2 : s.writeEpoch + 1 ≠ 2 := by unfold epochApplication at hwApp; omega
    simp only [beq_iff_eq, hne0, hne1, hne2, ↓reduceIte] at heq
    cases heq
  · have ⟨_, hEq⟩ := trafficKeyForEpoch_injective dir dir (s.writeEpoch + 1) e
      (by omega) (by omega) heq
    omega

/-! ## 3. Active Read-Epoch Window, Stale-Epoch Rejection & Replay Protection
    (`rtci-dtls/src/dtls13/conn.rs:2259-2357, 3245-3261, 3420-3425` & `record.rs:155-168`) -/

/-- Exact mirror of `conn.rs:2354-2356` & `conn.rs:3259-3260`:
    retains handshake/early epochs (`< 3`) and at most the two newest application
    epochs (`e + 1 ≥ newest`). -/
def pruneAppReadEpochs (epochs : List Nat) (newest : Nat) : List Nat :=
  epochs.filter (fun e => decide (e < epochApplication ∨ e + 1 ≥ newest))

/-- Exact mirror of `conn.rs:2259-2265` (RFC 9147 §4.2.2):
    selects the highest active read epoch whose low 2 bits match `epochBits`. -/
def selectReadEpoch (epochs : List Nat) (epochBits : Nat) : Option Nat :=
  let matching := epochs.filter (fun e => e % 4 == epochBits % 4)
  matching.foldl (fun acc e =>
    match acc with
    | none => some e
    | some best => some (max best e)) none

/-- Exact mirror of `conn.rs:3420` (security review F-2 / RFC 9147 §8):
    a `KeyUpdate` received under an epoch strictly older than the newest active read
    epoch MUST be refused (`Error::KeyUpdateUnderOldKeys`). -/
def rejectKeyUpdateUnderOldKeys (epochs : List Nat) (msgEpoch : Nat) : Bool :=
  epochs.any (fun e => decide (e > msgEpoch))

/-- Exact mirror of `on_post_handshake_message(KEY_UPDATE)` + `advance_read_keys`
    (`conn.rs:3420-3428`, `conn.rs:3245-3261`). Returns `none` when refused. -/
def advanceReadEpochWindow (epochs : List Nat) (msgEpoch : Nat) : Option (List Nat) :=
  if rejectKeyUpdateUnderOldKeys epochs msgEpoch then
    none
  else
    let newest := (epochs.foldl max epochApplication) + 1
    some (pruneAppReadEpochs (epochs ++ [newest]) newest)

/-- **Stale-Epoch Pruning Theorem (RFC 9147 §8)**:
    Any application epoch `e ≥ 3` strictly older than `newest - 1` (`e + 1 < newest`)
    is eliminated from the active read-epoch window. -/
theorem pruneAppReadEpochs_rejects_stale (epochs : List Nat) (newest e : Nat)
    (hApp : epochApplication ≤ e) (hStale : e + 1 < newest) :
    e ∉ pruneAppReadEpochs epochs newest := by
  unfold pruneAppReadEpochs
  intro hmem
  rw [List.mem_filter] at hmem
  have hcond := of_decide_eq_true hmem.2
  omega

/-- **Zero 2-Bit Epoch Ambiguity (RFC 9147 §4.2.2)**:
    Any two consecutive application epochs `E - 1` and `E` have strictly distinct
    2-bit wire epoch tags `(E - 1) % 4 ≠ E % 4`. -/
theorem consecutive_app_epochs_disjoint_bits (E : Nat) (hE : epochApplication + 1 ≤ E) :
    (E - 1) % 4 ≠ E % 4 := by
  unfold epochApplication at hE
  omega

/-- **Security Review F-2 (`KeyUpdateUnderOldKeys`) Rejection Theorem**:
    Whenever the connection already holds a read epoch strictly newer than `msgEpoch`,
    `advanceReadEpochWindow` strictly rejects the `KeyUpdate` (`none`) and installs
    zero new read epochs. -/
theorem advanceReadEpochWindow_rejects_old_keys (epochs : List Nat) (msgEpoch e : Nat)
    (he : e ∈ epochs) (hgt : e > msgEpoch) :
    advanceReadEpochWindow epochs msgEpoch = none := by
  unfold advanceReadEpochWindow rejectKeyUpdateUnderOldKeys
  have hany : epochs.any (fun x => decide (x > msgEpoch)) = true := by
    rw [List.any_eq_true]
    exact ⟨e, he, decide_eq_true hgt⟩
  simp [hany]

/-- Exact mirror of `reconstruct_sequence_number` (`rtci-dtls/src/dtls13/record.rs:155-168`,
    RFC 9147 §4.2.2) for `bits ∈ {8, 16}`. -/
def reconstructSequenceNumber (truncated bits expected : Nat) : Nat :=
  let window := 1 <<< bits
  let half := window / 2
  let candidate := (expected - (expected % window)) + (truncated % window)
  if candidate + half ≤ expected then
    candidate + window
  else if candidate > expected + half ∧ candidate ≥ window then
    candidate - window
  else
    candidate

private theorem pow2_pos (bits : Nat) : 0 < 1 <<< bits := by
  rw [Nat.shiftLeft_eq]
  simp only [Nat.one_mul]
  exact Nat.two_pow_pos bits

/-- **Sequence-Number Reconstruction Low-Bit Preservation (RFC 9147 §4.2.2)**:
    For any bit width `bits`, `reconstructSequenceNumber truncated bits expected`
    always agrees with `truncated` on its low `bits` bits. -/
theorem reconstructSequenceNumber_low_bits (truncated bits expected : Nat) :
    reconstructSequenceNumber truncated bits expected % (1 <<< bits) =
      truncated % (1 <<< bits) := by
  unfold reconstructSequenceNumber
  dsimp only
  have hw : 0 < 1 <<< bits := pow2_pos bits
  generalize (1 <<< bits) = w at hw ⊢
  let cand := (expected - expected % w) + truncated % w
  have hbase : (expected - expected % w) % w = 0 := by
    have hdiv : expected - expected % w = w * (expected / w) := by
      have := Nat.div_add_mod expected w
      omega
    rw [hdiv, Nat.mul_mod_right]
  have hcand : cand % w = truncated % w := by
    show ((expected - expected % w) + truncated % w) % w = truncated % w
    rw [Nat.add_mod, hbase, Nat.zero_add, Nat.mod_mod, Nat.mod_mod]
  change (if cand + w / 2 ≤ expected then cand + w
          else if cand > expected + w / 2 ∧ cand ≥ w then cand - w
          else cand) % w = truncated % w
  by_cases h1 : cand + w / 2 ≤ expected
  · simp only [h1, ↓reduceIte]
    rw [Nat.add_mod_right, hcand]
  · simp only [h1, ↓reduceIte]
    by_cases h2 : cand > expected + w / 2 ∧ cand ≥ w
    · rw [if_pos h2]
      have hsub : cand - w + w = cand := Nat.sub_add_cancel h2.2
      have hmod : (cand - w + w) % w = (cand - w) % w := Nat.add_mod_right (cand - w) w
      rw [← hmod, hsub, hcand]
    · rw [if_neg h2]
      exact hcand

/-- **Sequence-Number Reconstruction Exactness Within Half-Window (RFC 9147 §4.2.2)**:
    If `full` lies strictly within `(-2^(bits-1), +2^(bits-1)]` of `expected` (with `bits ≥ 1`),
    reconstructing from `full % 2^bits` recovers `full` identically. -/
theorem reconstructSequenceNumber_exact_in_window (full bits expected : Nat)
    (hbits : 1 ≤ bits)
    (hlo : expected < full + (1 <<< bits) / 2)
    (hhi : full ≤ expected + (1 <<< bits) / 2) :
    reconstructSequenceNumber (full % (1 <<< bits)) bits expected = full := by
  unfold reconstructSequenceNumber
  dsimp only
  have hw_even : 1 <<< bits = 2 * ((1 <<< bits) / 2) := by
    rw [Nat.shiftLeft_eq, Nat.one_mul]
    obtain ⟨k, rfl⟩ : ∃ k, bits = k + 1 := ⟨bits - 1, by omega⟩
    rw [Nat.pow_succ]
    omega
  have hw_pos : 0 < 1 <<< bits := pow2_pos bits
  generalize (1 <<< bits) = w at hw_even hw_pos hlo hhi ⊢
  rw [Nat.mod_mod]
  let base := expected - expected % w
  let cand := base + full % w
  have hbase_le : base ≤ expected := Nat.sub_le _ _
  have hbase_hi : expected < base + w := by
    have := Nat.mod_lt expected hw_pos
    omega
  have hfull_decomp : full = w * (full / w) + full % w := (Nat.div_add_mod full w).symm
  have hbase_decomp : base = w * (expected / w) := by
    have := Nat.div_add_mod expected w
    omega
  have hq_lo : expected / w ≤ full / w + 1 := by
    by_cases h : expected / w ≤ full / w + 1
    · exact h
    · have hge : full / w + 2 ≤ expected / w := by omega
      have hmul : w * (full / w + 2) ≤ w * (expected / w) := Nat.mul_le_mul_left w hge
      have hlt_mod : full % w < w := Nat.mod_lt full hw_pos
      have hexp : w * (full / w + 2) = w * (full / w) + 2 * w := by rw [Nat.mul_add]; omega
      omega
  have hq_hi : full / w ≤ expected / w + 1 := by
    by_cases h : full / w ≤ expected / w + 1
    · exact h
    · have hge : expected / w + 2 ≤ full / w := by omega
      have hmul : w * (expected / w + 2) ≤ w * (full / w) := Nat.mul_le_mul_left w hge
      have hlt_mod : expected % w < w := Nat.mod_lt expected hw_pos
      have hexp : w * (expected / w + 2) = w * (expected / w) + 2 * w := by rw [Nat.mul_add]; omega
      omega
  change (if cand + w / 2 ≤ expected then cand + w
          else if cand > expected + w / 2 ∧ cand ≥ w then cand - w
          else cand) = full
  by_cases hq_eq : full / w = expected / w
  · have hcf : cand = full := by
      show base + full % w = full
      rw [hbase_decomp, ← hq_eq]
      omega
    have hn1 : ¬ (cand + w / 2 ≤ expected) := by omega
    have hn2 : ¬ (cand > expected + w / 2 ∧ cand ≥ w) := by omega
    rw [if_neg hn1, if_neg hn2]
    exact hcf
  · by_cases hq_gt : full / w = expected / w + 1
    · have hcf : full = cand + w := by
        have h1 : w * (full / w) = w * (expected / w) + w := by
          rw [hq_gt, Nat.mul_succ]
        have h2 : cand = w * (expected / w) + full % w := by
          show base + full % w = _
          rw [hbase_decomp]
        omega
      have h1 : cand + w / 2 ≤ expected := by omega
      rw [if_pos h1]
      omega
    · have hq_lt : expected / w = full / w + 1 := by omega
      have hcf : cand = full + w := by
        have h1 : w * (expected / w) = w * (full / w) + w := by
          rw [hq_lt, Nat.mul_succ]
        have h2 : cand = w * (expected / w) + full % w := by
          show base + full % w = _
          rw [hbase_decomp]
        omega
      have hn1 : ¬ (cand + w / 2 ≤ expected) := by omega
      have h2 : cand > expected + w / 2 ∧ cand ≥ w := by omega
      rw [if_neg hn1, if_pos h2]
      omega

/-- Combined per-epoch replay & stale-epoch record guard (RFC 9147 §4.5.1 & §8). -/
structure RecordGuard where
  newestReadEpoch : Nat
  seen            : List (Nat × Nat)
  deriving DecidableEq, Repr

/-- Whether `(epoch, seq)` is accepted: epoch must not be stale and `(epoch, seq)` must
    not have been seen before. -/
def RecordGuard.accepts (g : RecordGuard) (epoch seq : Nat) : Bool :=
  decide (epoch < epochApplication ∨ epoch + 1 ≥ g.newestReadEpoch) &&
  !(g.seen.contains (epoch, seq))

inductive RecordGuardOp where
  | record (epoch seq : Nat)
  | advanceEpoch
  deriving DecidableEq, Repr

def RecordGuard.applyOp (g : RecordGuard) : RecordGuardOp → RecordGuard
  | .record e s  => { g with seen := (e, s) :: g.seen }
  | .advanceEpoch => { g with newestReadEpoch := g.newestReadEpoch + 1 }

def RecordGuard.runOps (g : RecordGuard) : List RecordGuardOp → RecordGuard
  | [] => g
  | op :: rest => (g.applyOp op).runOps rest

private theorem RecordGuard.seen_preserved (g : RecordGuard) (ops : List RecordGuardOp)
    (pair : Nat × Nat) (hmem : pair ∈ g.seen) :
    pair ∈ (g.runOps ops).seen := by
  induction ops generalizing g with
  | nil => exact hmem
  | cons op rest ih =>
      apply ih
      cases op with
      | record e s => exact List.mem_cons_of_mem _ hmem
      | advanceEpoch => exact hmem

/-- **Per-Epoch Replay Rejection Theorem (RFC 9147 §4.5.1)**:
    Once record `(epoch, seq)` has been deprotected and recorded, NO future sequence
    of records or key updates can ever allow `(epoch, seq)` to be accepted again. -/
theorem RecordGuard.no_replay_same_epoch (g : RecordGuard) (epoch seq : Nat)
    (future : List RecordGuardOp) :
    ((g.applyOp (.record epoch seq)).runOps future).accepts epoch seq = false := by
  have hmem : (epoch, seq) ∈ ((g.applyOp (.record epoch seq)).runOps future).seen :=
    RecordGuard.seen_preserved _ future (epoch, seq) (List.mem_cons_self ..)
  unfold RecordGuard.accepts
  have hcont : ((g.applyOp (.record epoch seq)).runOps future).seen.contains (epoch, seq) = true :=
    List.contains_iff_mem.mpr hmem
  rw [hcont]
  simp

/-- **Stale-Epoch Record Rejection Theorem (RFC 9147 §8)**:
    Any application record (`epoch ≥ 3`) strictly older than `newestReadEpoch - 1`
    is unconditionally rejected for every sequence number `seq`. -/
theorem RecordGuard.stale_epoch_always_rejected (g : RecordGuard) (epoch seq : Nat)
    (hApp : epochApplication ≤ epoch) (hStale : epoch + 1 < g.newestReadEpoch) :
    g.accepts epoch seq = false := by
  unfold RecordGuard.accepts
  have hfalse : decide (epoch < epochApplication ∨ epoch + 1 ≥ g.newestReadEpoch) = false :=
    decide_eq_false (by omega)
  simp [hfalse]

end RtciFormal.Dtls
