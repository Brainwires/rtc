import Std.Tactic.BVDecide

/-!
# Formal Verification of `rtci-srtp` (RFC 3711 / RFC 7714)

Machine-checked Lean 4 proofs (zero `sorry`) of the core cryptographic safety and
index-management invariants implemented in `rtci-srtp/src/context/mod.rs` and
`rtci-srtp/src/keying.rs`:

1. **`PackedSentSlot` bit-packing fidelity** (`rtci-srtp/src/context/mod.rs:140-176`):
   lossless packing/unpacking of 48-bit SRTP packet index, 15-bit send epoch,
   occupied tag bit, and 64-bit packet fingerprint.
2. **`SentIndexes` no-nonce-reuse invariant** (RFC 3711 §9.1, RFC 7714 §8.1;
   `rtci-srtp/src/context/mod.rs:184-258`): once an SRTP index has protected a
   packet, no subsequent sequence of sends can ever cause `check` to return `New`
   for that index again (preventing two-time-pad / AES-GCM nonce reuse).
3. **48-bit packet index / ROC estimation** (RFC 3711 §3.3.1 & Appendix A;
   `rtci-srtp/src/context/mod.rs:313-359`): rollover monotonicity, exact
   wraparound transitions (`0xFFFF -> 0x0000` and `0x0000 -> 0xFFFF`), and
   explicit detection of 32-bit ROC overflow (`MAX_ROC -> 0`).
4. **Key lifetime & Key Derivation Rate (KDR)** (RFC 3711 §4.3.1 & §9.2;
   `rtci-srtp/src/keying.rs`): epoch monotonicity and hard `2^48` SRTP / `2^31`
   SRTCP packet-count cutoffs.
-/

namespace RtciFormal.Srtp

/-! ## 1. `PackedSentSlot` bit-packing (`rtci-srtp/src/context/mod.rs:140-176`) -/

def occupiedBit : BitVec 64 := 1#64 <<< 63
def indexMask   : BitVec 64 := (1#64 <<< 48) - 1#64
def epochMask   : BitVec 64 := 0x7FFF#64

structure PackedSentSlot where
  tag         : BitVec 64
  fingerprint : BitVec 64
  deriving DecidableEq, Repr

def PackedSentSlot.pack (index : BitVec 64) (fingerprint : BitVec 64) (epoch : BitVec 32) :
    PackedSentSlot :=
  let ep64 := BitVec.zeroExtend 64 epoch
  let tag := occupiedBit ||| ((ep64 &&& epochMask) <<< 48) ||| (index &&& indexMask)
  { tag, fingerprint }

def PackedSentSlot.isOccupied (s : PackedSentSlot) : Bool :=
  s.tag != 0#64

def PackedSentSlot.unpackIndex (s : PackedSentSlot) : BitVec 64 :=
  s.tag &&& indexMask

def PackedSentSlot.unpackEpoch (s : PackedSentSlot) : BitVec 32 :=
  BitVec.truncate 32 ((s.tag >>> 48) &&& epochMask)

theorem packedSentSlot_isOccupied (index fp : BitVec 64) (epoch : BitVec 32) :
    (PackedSentSlot.pack index fp epoch).isOccupied = true := by
  simp only [PackedSentSlot.pack, PackedSentSlot.isOccupied, occupiedBit, indexMask, epochMask]
  bv_decide

theorem packedSentSlot_roundtrip_index (index fp : BitVec 64) (epoch : BitVec 32)
    (hidx : index < (1#64 <<< 48)) :
    (PackedSentSlot.pack index fp epoch).unpackIndex = index := by
  simp only [PackedSentSlot.pack, PackedSentSlot.unpackIndex, occupiedBit, indexMask, epochMask]
  bv_decide

theorem packedSentSlot_roundtrip_epoch (index fp : BitVec 64) (epoch : BitVec 32)
    (hep : epoch < (1#32 <<< 15)) :
    (PackedSentSlot.pack index fp epoch).unpackEpoch = epoch := by
  simp only [PackedSentSlot.pack, PackedSentSlot.unpackEpoch, occupiedBit, indexMask, epochMask]
  bv_decide

theorem packedSentSlot_roundtrip_fingerprint (index fp : BitVec 64) (epoch : BitVec 32) :
    (PackedSentSlot.pack index fp epoch).fingerprint = fp :=
  rfl

/-! ## 2. `SentIndexes` No-Nonce-Reuse Invariant (RFC 3711 §9.1 / RFC 7714 §8.1) -/

/-- Window size matching `SRTP_SEND_INDEX_WINDOW` (`rtci-srtp/src/context/mod.rs:86`). -/
def sendIndexWindow : Nat := 1024

structure SentSlot where
  index       : Nat
  fingerprint : Nat
  epoch       : Nat
  deriving DecidableEq, Repr

inductive SendIndexUse where
  | new
  | used (slot : SentSlot)
  | refused
  deriving DecidableEq, Repr

/-- Functional specification of `SentIndexes` over the live sliding window
    `(highest - sendIndexWindow, highest]`. Every index inside the window has its
    own unique slot (enforced by power-of-two `grow()` up to `SRTP_SEND_INDEX_WINDOW`). -/
structure SentIndexes where
  highest : Option Nat
  slots   : Nat → Option SentSlot

def SentIndexes.empty : SentIndexes :=
  { highest := none, slots := fun _ => none }

def SentIndexes.check (s : SentIndexes) (index : Nat) : SendIndexUse :=
  match s.slots index with
  | some slot =>
      if slot.index == index then .used slot else .refused
  | none =>
      match s.highest with
      | some h => if index + sendIndexWindow ≤ h then .refused else .new
      | none   => .new

def SentIndexes.record (s : SentIndexes) (index fingerprint epoch : Nat) : SentIndexes :=
  let nextHighest := match s.highest with
    | none   => index
    | some h => max h index
  let nextSlots := fun k =>
    if k == index then
      some { index, fingerprint, epoch }
    else
      match s.slots k with
      | some sl => if sl.index + sendIndexWindow ≤ nextHighest then none else some sl
      | none    => none
  { highest := some nextHighest, slots := nextSlots }

/-- Safe `record`: only records an index that `check` did not refuse
    (exactly matching `Context::encrypt_rtp_with_header`, which refuses before calling `record`). -/
def SentIndexes.recordAllowed (s : SentIndexes) (index fp ep : Nat) : SentIndexes :=
  match s.check index with
  | .refused => s
  | _        => s.record index fp ep

/-- Well-formedness invariant of `SentIndexes`: every stored slot at key `k` records
    `slot.index = k` and lies strictly within `sendIndexWindow` of `highest`. -/
def SentIndexes.wf (s : SentIndexes) : Prop :=
  ∀ k sl, s.slots k = some sl →
    sl.index = k ∧ ∃ h, s.highest = some h ∧ h < k + sendIndexWindow

theorem SentIndexes.wf_empty : SentIndexes.empty.wf := by
  intro k sl h
  simp [SentIndexes.empty] at h

private theorem SentIndexes.wf_record_of_bound (s : SentIndexes) (index fp ep : Nat)
    (hwf : s.wf)
    (hbound : ∀ h, s.highest = some h → h < index + sendIndexWindow) :
    (s.record index fp ep).wf := by
  have hW : sendIndexWindow = 1024 := rfl
  intro k sl hslot
  unfold SentIndexes.record at hslot
  dsimp only at hslot
  by_cases hk : k = index
  · subst hk
    simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hslot
    subst hslot
    refine ⟨rfl, ?_⟩
    cases hh : s.highest with
    | none =>
        refine ⟨k, ?_, by omega⟩
        simp [SentIndexes.record, hh]
    | some h =>
        have hb := hbound h hh
        refine ⟨max h k, ?_, by omega⟩
        simp [SentIndexes.record, hh]
  · have hne : (k == index) = false := beq_false_of_ne hk
    simp only [hne, Bool.false_eq_true, ↓reduceIte] at hslot
    cases hsk : s.slots k with
    | none =>
        rw [hsk] at hslot
        cases hslot
    | some old =>
        rw [hsk] at hslot
        have ⟨hidx, _⟩ := hwf k old hsk
        by_cases hevict : old.index + sendIndexWindow ≤
            match s.highest with | none => index | some h => max h index
        · simp [hevict] at hslot
        · simp only [hevict, ↓reduceIte, Option.some.injEq] at hslot
          subst hslot
          refine ⟨hidx, ?_⟩
          cases hh : s.highest with
          | none =>
              rw [hh] at hevict
              dsimp only at hevict
              refine ⟨index, ?_, by omega⟩
              simp [SentIndexes.record, hh]
          | some h =>
              rw [hh] at hevict
              dsimp only at hevict
              refine ⟨max h index, ?_, by omega⟩
              simp [SentIndexes.record, hh]

/-- `wf` is preserved by every `recordAllowed`. -/
theorem SentIndexes.wf_recordAllowed (s : SentIndexes) (index fp ep : Nat) (hwf : s.wf) :
    (s.recordAllowed index fp ep).wf := by
  unfold SentIndexes.recordAllowed
  cases hchk : s.check index with
  | refused => exact hwf
  | new =>
      dsimp only
      apply s.wf_record_of_bound index fp ep hwf
      intro h hh
      unfold SentIndexes.check at hchk
      cases hsl : s.slots index with
      | some sl =>
          rw [hsl] at hchk
          by_cases heq : (sl.index == index) = true <;> simp [heq] at hchk
      | none =>
          rw [hsl, hh] at hchk
          by_cases hle : index + sendIndexWindow ≤ h
          · simp [hle] at hchk
          · omega
  | used old =>
      dsimp only
      apply s.wf_record_of_bound index fp ep hwf
      intro h hh
      have hslot : s.slots index = some old := by
        unfold SentIndexes.check at hchk
        cases hsl : s.slots index with
        | none =>
            rw [hsl, hh] at hchk
            by_cases hle : index + sendIndexWindow ≤ h <;> simp [hle] at hchk
        | some sl =>
            rw [hsl] at hchk
            by_cases heq : (sl.index == index) = true
            · simp [heq] at hchk; subst hchk; rfl
            · simp [heq] at hchk
      have ⟨_, h0, hh0, hb0⟩ := hwf index old hslot
      rw [hh] at hh0
      cases hh0
      exact hb0

/-- Once an index is not `New` (either `Used` or `Refused`), a single `recordAllowed`
    of ANY index can NEVER turn `check` back into `New`. -/
theorem SentIndexes.never_new_step (s : SentIndexes) (idx idx' fp ep : Nat)
    (hwf : s.wf) (hnotNew : s.check idx ≠ .new) :
    (s.recordAllowed idx' fp ep).check idx ≠ .new := by
  unfold SentIndexes.recordAllowed
  cases hchk' : s.check idx' with
  | refused => exact hnotNew
  | new | used _ =>
      dsimp only
      unfold SentIndexes.check SentIndexes.record
      dsimp only
      by_cases hk : idx = idx'
      · subst hk
        simp
      · have hne : (idx == idx') = false := beq_false_of_ne hk
        simp only [hne, Bool.false_eq_true, ↓reduceIte]
        cases hsi : s.slots idx with
        | some sl =>
            dsimp only
            have ⟨hidx, _⟩ := hwf idx sl hsi
            by_cases hevict : sl.index + sendIndexWindow ≤
                match s.highest with | none => idx' | some h => max h idx'
            · simp only [hevict, ↓reduceIte]
              rw [hidx] at hevict
              simp only [hevict, ↓reduceIte]
              intro h; cases h
            · rw [hidx] at hevict
              simp [hevict, hidx]
        | none =>
            unfold SentIndexes.check at hnotNew
            rw [hsi] at hnotNew
            cases hh : s.highest with
            | none => simp [hh] at hnotNew
            | some h =>
                rw [hh] at hnotNew
                dsimp only at hnotNew
                have hle : idx + sendIndexWindow ≤ h := by
                  by_cases hlt : idx + sendIndexWindow ≤ h
                  · exact hlt
                  · simp [hlt] at hnotNew
                have hleMax : idx + sendIndexWindow ≤ max h idx' := by omega
                simp only [hh, hleMax, ↓reduceIte]
                intro h; cases h

/-- Immediately after recording `idx`, `check` is never `.new`. -/
theorem SentIndexes.check_after_record_not_new (s : SentIndexes) (idx fp ep : Nat) :
    (s.recordAllowed idx fp ep).check idx ≠ .new := by
  unfold SentIndexes.recordAllowed
  cases hchk : s.check idx with
  | refused => rw [hchk]; decide
  | new | used _ =>
      dsimp only
      unfold SentIndexes.check SentIndexes.record
      simp

/-- Run an arbitrary trace of `(index, fingerprint, epoch)` sends. -/
def SentIndexes.runTrace (s : SentIndexes) : List (Nat × Nat × Nat) → SentIndexes
  | [] => s
  | (i, fp, ep) :: rest => (s.recordAllowed i fp ep).runTrace rest

/-- **No-Nonce-Reuse Theorem (RFC 3711 §9.1 / RFC 7714 §8.1)**:
    Once `idx` has been recorded (protected once), for EVERY arbitrary finite trace
    of subsequent sends `trace`, `check` can NEVER return `.new` for `idx`. -/
theorem SentIndexes.no_nonce_reuse (s : SentIndexes) (idx fp ep : Nat)
    (trace : List (Nat × Nat × Nat)) (hwf : s.wf) :
    ((s.recordAllowed idx fp ep).runTrace trace).check idx ≠ .new := by
  suffices ∀ (st : SentIndexes) (tr : List (Nat × Nat × Nat)),
      st.wf → st.check idx ≠ .new → (st.runTrace tr).check idx ≠ .new by
    exact this (s.recordAllowed idx fp ep) trace
      (s.wf_recordAllowed idx fp ep hwf)
      (s.check_after_record_not_new idx fp ep)
  intro st tr
  induction tr generalizing st with
  | nil =>
      intro _ hne
      exact hne
  | cons head tail ih =>
      rcases head with ⟨i', fp', ep'⟩
      intro hst hne
      exact ih (st.recordAllowed i' fp' ep')
        (st.wf_recordAllowed i' fp' ep' hst)
        (st.never_new_step idx i' fp' ep' hst hne)

/-! ## 3. 48-Bit Packet Index & ROC Estimation (RFC 3711 §3.3.1 / Appendix A) -/

def maxRoc : Nat := 0xFFFFFFFF        -- u32::MAX = 2^32 - 1
def rocMod : Nat := 0x100000000       -- 2^32
def seqNumMedian : Nat := 32768       -- 1 << 15
def seqNumMod : Nat := 65536          -- 1 << 16

structure SrtpIndexState where
  index                : Nat   -- 48-bit index: roc * 65536 + seq
  rolloverHasProcessed : Bool
  deriving DecidableEq, Repr

/-- Exact mirror of `SrtpSsrcState::next_rollover_count` (`rtci-srtp/src/context/mod.rs:313-346`).
    Returns `(guessRoc, diff, rocWrappedToZero)`. -/
def nextRolloverCount (s : SrtpIndexState) (seq : Nat) : Nat × Int × Bool :=
  let localRoc := (s.index / seqNumMod) % rocMod
  let localSeq := s.index % seqNumMod
  let p :=
    if s.rolloverHasProcessed then
      let rawDiff : Int := (seq : Int) - (localSeq : Int)
      if s.index > seqNumMedian then
        if localSeq < seqNumMedian then
          if rawDiff > (seqNumMedian : Int) then
            ((localRoc + maxRoc) % rocMod, rawDiff - (seqNumMod : Int))
          else
            (localRoc, rawDiff)
        else if localSeq - seqNumMedian > seq then
          ((localRoc + 1) % rocMod, rawDiff + (seqNumMod : Int))
        else
          (localRoc, rawDiff)
      else
        (localRoc, rawDiff)
    else
      (localRoc, 0)
  (p.1, p.2, p.1 == 0 && localRoc == maxRoc)

/-- Exact mirror of `SrtpSsrcState::update_rollover_count` (`rtci-srtp/src/context/mod.rs:352-359`). -/
def updateRolloverCount (s : SrtpIndexState) (seq : Nat) (diff : Int) : SrtpIndexState :=
  if !s.rolloverHasProcessed then
    { index := (s.index / seqNumMod) * seqNumMod + (seq % seqNumMod), rolloverHasProcessed := true }
  else if diff > 0 then
    { index := s.index + diff.toNat, rolloverHasProcessed := true }
  else
    s

/-- **Monotonicity of highest received SRTP index (RFC 3711 §3.3.1)**:
    Once initialized, `updateRolloverCount` never decreases the stored 48-bit index. -/
theorem updateRolloverCount_monotonic (s : SrtpIndexState) (seq : Nat) (diff : Int)
    (hinit : s.rolloverHasProcessed = true) :
    s.index ≤ (updateRolloverCount s seq diff).index := by
  unfold updateRolloverCount
  rw [hinit]
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  split
  · exact Nat.le_add_right _ _
  · exact Nat.le_refl _

/-- **Forward sequence wraparound (`0xFFFF -> 0x0000`)**:
    When `s_l = 65535` and `seq = 0`, ROC increments by 1 and `diff = +1`. -/
theorem nextRolloverCount_forward_wrap (roc : Nat) (hroc : roc < maxRoc) :
    nextRolloverCount { index := roc * seqNumMod + 65535, rolloverHasProcessed := true } 0
      = (roc + 1, 1, false) := by
  unfold nextRolloverCount maxRoc rocMod seqNumMedian seqNumMod at *
  have h1 : (roc * 65536 + 65535) / 65536 = roc := by omega
  have h2 : (roc * 65536 + 65535) % 65536 = 65535 := by omega
  have h3 : roc % 4294967296 = roc := Nat.mod_eq_of_lt (by omega)
  have h4 : (roc + 1) % 4294967296 = roc + 1 := Nat.mod_eq_of_lt (by omega)
  have hgt : roc * 65536 + 65535 > 32768 := by omega
  have hnotlt : ¬ (65535 < 32768) := by omega
  have hsub : 65535 - 32768 > 0 := by omega
  have hne0 : (roc + 1 == 0) = false := by rw [beq_eq_false_iff_ne]; omega
  dsimp only
  rw [h1, h2, h3, if_pos rfl, if_pos hgt, if_neg hnotlt, if_pos hsub, h4, hne0, Bool.false_and]
  have hdiff : ((0 : Nat) : Int) - ((65535 : Nat) : Int) + ((65536 : Nat) : Int) = 1 := by omega
  rw [hdiff]

/-- **Backward sequence wraparound (`0x0000 -> 0xFFFF`, late packet from prior ROC)**:
    When `roc ≥ 1`, `s_l = 0`, and `seq = 65535`, ROC decrements by 1 and `diff = -1`. -/
theorem nextRolloverCount_backward_wrap (roc : Nat) (hpos : 1 ≤ roc) (hroc : roc ≤ maxRoc) :
    nextRolloverCount { index := roc * seqNumMod, rolloverHasProcessed := true } 65535
      = (roc - 1, -1, false) := by
  unfold nextRolloverCount maxRoc rocMod seqNumMedian seqNumMod at *
  have h1 : (roc * 65536) / 65536 = roc := by omega
  have h2 : (roc * 65536) % 65536 = 0 := by omega
  have h3 : roc % 4294967296 = roc := Nat.mod_eq_of_lt (by omega)
  have h4 : (roc + 4294967295) % 4294967296 = roc - 1 := by
    have : roc + 4294967295 = (roc - 1) + 4294967296 := by omega
    rw [this, Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
  have hgt : roc * 65536 > 32768 := by omega
  have hlt : 0 < 32768 := by omega
  have hraw : ((65535 : Nat) : Int) - ((0 : Nat) : Int) > ((32768 : Nat) : Int) := by omega
  have hflag : ((roc - 1 == 0) && (roc == 4294967295)) = false := by
    by_cases h1eq : roc = 1
    · subst h1eq
      have : (1 == 4294967295) = false := by rw [beq_eq_false_iff_ne]; omega
      simp [this]
    · have : (roc - 1 == 0) = false := by rw [beq_eq_false_iff_ne]; omega
      simp [this]
  dsimp only
  rw [h1, h2, h3, if_pos rfl, if_pos hgt, if_pos hlt, if_pos hraw, h4, hflag]
  have hdiff : ((65535 : Nat) : Int) - ((0 : Nat) : Int) - ((65536 : Nat) : Int) = -1 := by omega
  rw [hdiff]

/-- **32-bit ROC overflow detection (RFC 3711 §3.3.1)**:
    At `local_roc = u32::MAX` (`0xFFFFFFFF`), wrapping forward from `seq ≥ 32768`
    to `seq' < seq - 32768` always sets the wrap-overflow flag to `true`, so
    `rtci-srtp` refuses the packet rather than silently wrapping ROC to `0`. -/
theorem nextRolloverCount_detects_roc_overflow (localSeq seq : Nat)
    (hlseq_lo : seqNumMedian ≤ localSeq) (hlseq_hi : localSeq < seqNumMod)
    (hwrap : seq < localSeq - seqNumMedian) :
    (nextRolloverCount
      { index := maxRoc * seqNumMod + localSeq, rolloverHasProcessed := true } seq).2.2 = true := by
  unfold nextRolloverCount maxRoc rocMod seqNumMedian seqNumMod at *
  dsimp only
  have h1 : (4294967295 * 65536 + localSeq) / 65536 = 4294967295 := by omega
  have h2 : (4294967295 * 65536 + localSeq) % 65536 = localSeq := by omega
  have h3 : 4294967295 % 4294967296 = 4294967295 := Nat.mod_eq_of_lt (by omega)
  have h4 : (4294967295 + 1) % 4294967296 = 0 := by omega
  have hgt : 4294967295 * 65536 + localSeq > 32768 := by omega
  have hnotlt : ¬ localSeq < 32768 := by omega
  have hsub : localSeq - 32768 > seq := by omega
  simp only [h1, h2, h3, h4, hgt, hnotlt, hsub, ↓reduceIte, beq_self_eq_true, Bool.and_self]

/-! ## 4. Key Derivation Rate & Key Lifetime Bounds (`rtci-srtp/src/keying.rs`) -/

def maxSrtpPacketsPerKey  : Nat := 1 <<< 48
def maxSrtcpPacketsPerKey : Nat := 1 <<< 31

/-- Validated KDR: `none` means rate 0 (single derivation), `some s` (`s ≤ 24`) means `2^s`. -/
def kdrEpoch (shift : Option Nat) (index : Nat) : Nat :=
  match shift with
  | none   => 0
  | some s => index >>> s

theorem kdrEpoch_monotonic (shift : Option Nat) (i j : Nat) (hle : i ≤ j) :
    kdrEpoch shift i ≤ kdrEpoch shift j := by
  cases shift with
  | none => simp [kdrEpoch]
  | some s =>
      simp only [kdrEpoch, Nat.shiftRight_eq_div_pow]
      exact Nat.div_le_div_right hle

structure KeyLifetime where
  srtpPackets  : Nat
  srtcpPackets : Nat
  deriving DecidableEq, Repr

def KeyLifetime.valid (kl : KeyLifetime) : Prop :=
  1 ≤ kl.srtpPackets ∧ kl.srtpPackets ≤ maxSrtpPacketsPerKey ∧
  1 ≤ kl.srtcpPackets ∧ kl.srtcpPackets ≤ maxSrtcpPacketsPerKey

def canProtectPacket (limit used : Nat) : Bool :=
  used < limit

/-- Under any valid `KeyLifetime`, the context never protects more than `2^48` SRTP packets
    (or `2^31` SRTCP packets) under one master key (RFC 3711 §9.2 / RFC 7714 §10). -/
theorem keyLifetime_enforces_srtp_ceiling (kl : KeyLifetime) (used : Nat)
    (hvalid : kl.valid) (hallow : canProtectPacket kl.srtpPackets used = true) :
    used < maxSrtpPacketsPerKey := by
  unfold canProtectPacket at hallow
  have hlt : used < kl.srtpPackets := of_decide_eq_true hallow
  exact Nat.lt_of_lt_of_le hlt hvalid.2.1

theorem keyLifetime_enforces_srtcp_ceiling (kl : KeyLifetime) (used : Nat)
    (hvalid : kl.valid) (hallow : canProtectPacket kl.srtcpPackets used = true) :
    used < maxSrtcpPacketsPerKey := by
  unfold canProtectPacket at hallow
  have hlt : used < kl.srtcpPackets := of_decide_eq_true hallow
  exact Nat.lt_of_lt_of_le hlt hvalid.2.2.2

end RtciFormal.Srtp
