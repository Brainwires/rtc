import Std.Tactic.BVDecide

/-!
# Formal Verification of `rtci-record` RTP Clock & Sequence Unwrapping (RFC 3550)

Machine-checked Lean 4 proofs (zero `sorry`, zero custom axioms) of the RTP
32-bit timestamp unwrapping, 16-bit sequence number unwrapping, and rational
tick-to-nanosecond/millisecond conversion implemented in `rtci-record/src/sync.rs`:

1. **32-Bit RTP Timestamp Unwrapping (`RtpClockState`, `rtpClockUpdate`)**
   (`rtci-record/src/sync.rs:32-122`):
   - First observed timestamp always anchors at unwrapped offset `0`.
   - High-water mark `highestUnwrapped` is monotonically non-decreasing across
     every packet (including arbitrarily reordered/out-of-order packets) and
     every trace starting from `RtpClockState.init`.
   - Forward steps (`0 ≤ delta < 2^31`) advance `highestUnwrapped` by exact
     `delta` and update `highestRtp`.
   - Wraparound continuity: crossing `0xFFFF_FFFF -> 0` advances unwrapped ticks
     by exactly `+1` (and more generally crossing `0xFFFF_FFFF -> m` from
     `0xFFFF_FFFF - k` with `k + m + 1 < 2^31` advances by `k + m + 1`).
   - Out-of-order packets (`-2^31 ≤ delta < 0`) leave `highestRtp` and
     `highestUnwrapped` untouched and return `highestUnwrapped - |delta|`
     clamped at `0`.
2. **16-Bit RTP Sequence Number Unwrapping (`RtpSeqState`, `rtpSeqUnwrap`)**:
   signed half-space `2^15` unwrapping with first-packet zero anchor, monotonic
   high-water mark, exact `0xFFFF -> 0x0000` (`+1`) wraparound continuity, and
   out-of-order preservation.
3. **Tick-to-Time Conversion Monotonicity (`ticksToNs`, `ticksToMs`, `nsToTicks`)**
   (`rtci-record/src/sync.rs:149-172`):
   order-preserving conversion for every positive clock rate (`clockRate > 0`,
   including 90 kHz video and 48 kHz Opus audio).
-/

namespace RtciFormal.RtpSync

/-! ## 1. Standard Constants (`rtci-record/src/sync.rs:15-24`) -/

def videoRtpClockRate : Nat := 90_000
def audioRtpClockRate : Nat := 48_000
def nsPerSec          : Nat := 1_000_000_000
def msPerSec          : Nat := 1_000

/-! ## 2. 32-Bit RTP Clock Unwrapping (`rtci-record/src/sync.rs:32-122`) -/

/-- Pure state mirror of `rtci_record::sync::RtpClock`. -/
structure RtpClockState where
  clockRate        : Nat
  highestRtp       : Option (BitVec 32)
  highestUnwrapped : Nat
  deriving DecidableEq, Repr

def RtpClockState.init (clockRate : Nat) : RtpClockState :=
  { clockRate, highestRtp := none, highestUnwrapped := 0 }

/-- Well-formedness invariant: before the first RTP packet is observed, the
    unwrapped high-water mark is `0` (enforced by `RtpClock::new`). -/
def RtpClockState.wf (st : RtpClockState) : Prop :=
  st.highestRtp = none → st.highestUnwrapped = 0

theorem RtpClockState.wf_init (clockRate : Nat) :
    (RtpClockState.init clockRate).wf := by
  intro _
  rfl

/-- Exact pure mirror of `RtpClock::update` (`rtci-record/src/sync.rs:99-122`),
    using signed 32-bit serial-number difference `delta = (ts - highest).toInt`
    and saturating `Nat` subtraction for out-of-order packets. -/
def rtpClockUpdate (st : RtpClockState) (ts : BitVec 32) : RtpClockState × Nat :=
  match st.highestRtp with
  | none =>
      ({ st with highestRtp := some ts, highestUnwrapped := 0 }, 0)
  | some highest =>
      let delta : Int := (ts - highest).toInt
      if delta ≥ 0 then
        let unwrapped := st.highestUnwrapped + delta.toNat
        ({ st with highestRtp := some ts, highestUnwrapped := unwrapped }, unwrapped)
      else
        let behind := delta.natAbs
        (st, st.highestUnwrapped - behind)

/-- Runs a sequence of 32-bit RTP timestamps through `rtpClockUpdate`. -/
def rtpClockRunTrace (st : RtpClockState) (trace : List (BitVec 32)) : RtpClockState :=
  trace.foldl (fun acc ts => (rtpClockUpdate acc ts).1) st

theorem signed32_bounds (x : BitVec 32) :
    -(2 ^ 31 : Int) ≤ x.toInt ∧ x.toInt < (2 ^ 31 : Int) := by
  constructor
  · have h := BitVec.le_toInt x
    simpa using h
  · have h := BitVec.toInt_lt (x := x)
    simpa using h

theorem rtpClockUpdate_wf (st : RtpClockState) (ts : BitVec 32) :
    (rtpClockUpdate st ts).1.wf := by
  unfold rtpClockUpdate RtpClockState.wf
  cases h : st.highestRtp with
  | none =>
      simp
  | some highest =>
      dsimp only
      split
      · simp
      · intro hnone
        rw [h] at hnone
        cases hnone

theorem rtpClockUpdate_clockRate_preserved (st : RtpClockState) (ts : BitVec 32) :
    (rtpClockUpdate st ts).1.clockRate = st.clockRate := by
  unfold rtpClockUpdate
  cases st.highestRtp with
  | none => rfl
  | some _ =>
      dsimp only
      split <;> rfl

/-- **Headline Theorem (First Timestamp Anchors at Zero):**
    The first RTP timestamp observed by an uninitialized clock always produces
    unwrapped offset `0`, sets `highestRtp := some ts`, and sets `highestUnwrapped := 0`. -/
theorem rtpClockUpdate_first_is_zero (clockRate : Nat) (ts : BitVec 32) :
    rtpClockUpdate (RtpClockState.init clockRate) ts =
      ({ clockRate, highestRtp := some ts, highestUnwrapped := 0 }, 0) :=
  rfl

/-- **Headline Theorem (High-Water Mark Monotonicity):**
    On any well-formed clock state, `highestUnwrapped` never decreases on any
    incoming timestamp (including forward jumps, wraparounds, and out-of-order packets). -/
theorem rtpClockUpdate_highwater_monotonic (st : RtpClockState) (ts : BitVec 32)
    (hwf : st.wf) :
    st.highestUnwrapped ≤ (rtpClockUpdate st ts).1.highestUnwrapped := by
  unfold rtpClockUpdate
  cases h : st.highestRtp with
  | none =>
      have h0 : st.highestUnwrapped = 0 := hwf h
      simp [h0]
  | some highest =>
      dsimp only
      split
      · exact Nat.le_add_right st.highestUnwrapped _
      · exact Nat.le_refl st.highestUnwrapped

/-- Trace-level monotonicity: across any arbitrary sequence of 32-bit timestamps
    starting from any well-formed state, `highestUnwrapped` never decreases. -/
theorem rtpClockUpdate_trace_highwater_monotonic
    (st : RtpClockState) (trace : List (BitVec 32)) (hwf : st.wf) :
    st.highestUnwrapped ≤ (rtpClockRunTrace st trace).highestUnwrapped := by
  induction trace generalizing st with
  | nil => exact Nat.le_refl st.highestUnwrapped
  | cons ts rest ih =>
      unfold rtpClockRunTrace
      simp only [List.foldl]
      have hstep := rtpClockUpdate_highwater_monotonic st ts hwf
      have hwf' := rtpClockUpdate_wf st ts
      have hrest := ih (rtpClockUpdate st ts).1 hwf'
      exact Nat.le_trans hstep hrest

/-- Every returned unwrapped offset is bounded above by the resulting high-water mark. -/
theorem rtpClockUpdate_returned_le_highwater (st : RtpClockState) (ts : BitVec 32) :
    (rtpClockUpdate st ts).2 ≤ (rtpClockUpdate st ts).1.highestUnwrapped := by
  unfold rtpClockUpdate
  cases st.highestRtp with
  | none => exact Nat.le_refl 0
  | some highest =>
      dsimp only
      split
      · exact Nat.le_refl _
      · exact Nat.sub_le st.highestUnwrapped _

/-- **Headline Theorem (Forward Step Exactness):**
    Whenever `0 ≤ delta < 2^31` (where `delta = (ts - highest).toInt`), `rtpClockUpdate`
    advances `highestUnwrapped` by exact `delta.toNat`, updates `highestRtp := some ts`,
    and returns the new high-water mark. -/
theorem rtpClockUpdate_forward_step
    (clockRate : Nat) (highest ts : BitVec 32) (highestUnwrapped : Nat)
    (hge : 0 ≤ (ts - highest).toInt) :
    (ts - highest).toInt < (2 ^ 31 : Int) ∧
    rtpClockUpdate { clockRate, highestRtp := some highest, highestUnwrapped } ts =
      ({ clockRate,
         highestRtp := some ts,
         highestUnwrapped := highestUnwrapped + (ts - highest).toInt.toNat },
       highestUnwrapped + (ts - highest).toInt.toNat) := by
  refine ⟨(signed32_bounds (ts - highest)).2, ?_⟩
  unfold rtpClockUpdate
  simp only [ge_iff_le, hge, ↓reduceIte]

/-- **Headline Theorem (32-Bit Wraparound Continuity):**
    Crossing the `0xFFFF_FFFF -> 0` boundary advances the unwrapped tick counter by
    exactly `+1` without any backward jump or rollover discontinuity. -/
theorem rtpClockUpdate_wraparound_continuity
    (clockRate highestUnwrapped : Nat) :
    rtpClockUpdate { clockRate, highestRtp := some 0xFFFF_FFFF#32, highestUnwrapped } 0#32 =
      ({ clockRate, highestRtp := some 0#32, highestUnwrapped := highestUnwrapped + 1 },
       highestUnwrapped + 1) := by
  unfold rtpClockUpdate
  have hdelta : ((0#32 : BitVec 32) - 0xFFFF_FFFF#32).toInt = 1 := by decide
  simp [hdelta]

/-- Generalized 32-bit wraparound continuity: advancing by any `step < 2^31` across
    `u32::MAX` (i.e. `ts = highest + BitVec.ofNat 32 step`) increases `highestUnwrapped`
    by exact `step`. -/
theorem rtpClockUpdate_wraparound_step
    (clockRate highestUnwrapped step : Nat) (highest : BitVec 32)
    (hstep : step < 2 ^ 31) :
    rtpClockUpdate
        { clockRate, highestRtp := some highest, highestUnwrapped }
        (highest + BitVec.ofNat 32 step) =
      ({ clockRate,
         highestRtp := some (highest + BitVec.ofNat 32 step),
         highestUnwrapped := highestUnwrapped + step },
       highestUnwrapped + step) := by
  have hsub : (highest + BitVec.ofNat 32 step) - highest = BitVec.ofNat 32 step := by
    bv_decide
  have htoInt : (BitVec.ofNat 32 step).toInt = (step : Int) := by
    rw [BitVec.toInt_eq_toNat_cond]
    have hlt32 : step < 2 ^ 32 := by omega
    have htoNat : (BitVec.ofNat 32 step).toNat = step := by
      simp [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hlt32]
    rw [htoNat]
    have hcond : 2 * step < 2 ^ 32 := by omega
    simp [hcond]
  unfold rtpClockUpdate
  dsimp only
  rw [hsub, htoInt]
  have hge : (step : Int) ≥ 0 := Int.natCast_nonneg step
  simp only [ge_iff_le, hge, ↓reduceIte, Int.toNat_natCast]

/-- **Headline Theorem (Out-of-Order Packet High-Water Preservation):**
    Whenever `-2^31 ≤ delta < 0` (where `delta = (ts - highest).toInt`), `rtpClockUpdate`
    leaves `highestRtp` and `highestUnwrapped` unchanged and returns
    `highestUnwrapped - |delta|` (clamped at `0` by saturating `Nat` subtraction). -/
theorem rtpClockUpdate_out_of_order_preserves_highwater
    (clockRate : Nat) (highest ts : BitVec 32) (highestUnwrapped : Nat)
    (hlt : (ts - highest).toInt < 0) :
    -(2 ^ 31 : Int) ≤ (ts - highest).toInt ∧
    rtpClockUpdate { clockRate, highestRtp := some highest, highestUnwrapped } ts =
      ({ clockRate, highestRtp := some highest, highestUnwrapped },
       highestUnwrapped - (ts - highest).toInt.natAbs) := by
  refine ⟨(signed32_bounds (ts - highest)).1, ?_⟩
  unfold rtpClockUpdate
  dsimp only
  have hnge : ¬ (0 ≤ (ts - highest).toInt) := by omega
  simp only [ge_iff_le, hnge, ↓reduceIte]

/-! ## 3. 16-Bit RTP Sequence Number Unwrapping (Half-Space `2^15`) -/

/-- State for 16-bit RTP sequence number unwrapping (RFC 3550). -/
structure RtpSeqState where
  highestSeq       : Option (BitVec 16)
  highestUnwrapped : Nat
  deriving DecidableEq, Repr

def RtpSeqState.init : RtpSeqState :=
  { highestSeq := none, highestUnwrapped := 0 }

def RtpSeqState.wf (st : RtpSeqState) : Prop :=
  st.highestSeq = none → st.highestUnwrapped = 0

/-- 16-bit RTP sequence number unwrapping using signed 16-bit half-space `2^15`
    (`delta = (seq - highest).toInt ∈ [-2^15, 2^15 - 1]`). -/
def rtpSeqUnwrap (st : RtpSeqState) (seq : BitVec 16) : RtpSeqState × Nat :=
  match st.highestSeq with
  | none =>
      ({ highestSeq := some seq, highestUnwrapped := 0 }, 0)
  | some highest =>
      let delta : Int := (seq - highest).toInt
      if delta ≥ 0 then
        let unwrapped := st.highestUnwrapped + delta.toNat
        ({ highestSeq := some seq, highestUnwrapped := unwrapped }, unwrapped)
      else
        let behind := delta.natAbs
        (st, st.highestUnwrapped - behind)

theorem signed16_bounds (x : BitVec 16) :
    -(2 ^ 15 : Int) ≤ x.toInt ∧ x.toInt < (2 ^ 15 : Int) := by
  constructor
  · have h := BitVec.le_toInt x
    simpa using h
  · have h := BitVec.toInt_lt (x := x)
    simpa using h

theorem rtpSeqUnwrap_first_is_zero (seq : BitVec 16) :
    rtpSeqUnwrap RtpSeqState.init seq =
      ({ highestSeq := some seq, highestUnwrapped := 0 }, 0) :=
  rfl

theorem rtpSeqUnwrap_highwater_monotonic (st : RtpSeqState) (seq : BitVec 16)
    (hwf : st.wf) :
    st.highestUnwrapped ≤ (rtpSeqUnwrap st seq).1.highestUnwrapped := by
  unfold rtpSeqUnwrap
  cases h : st.highestSeq with
  | none =>
      have h0 : st.highestUnwrapped = 0 := hwf h
      simp [h0]
  | some highest =>
      dsimp only
      split
      · exact Nat.le_add_right st.highestUnwrapped _
      · exact Nat.le_refl st.highestUnwrapped

theorem rtpSeqUnwrap_wraparound_continuity (highestUnwrapped : Nat) :
    rtpSeqUnwrap { highestSeq := some 0xFFFF#16, highestUnwrapped } 0#16 =
      ({ highestSeq := some 0#16, highestUnwrapped := highestUnwrapped + 1 },
       highestUnwrapped + 1) := by
  unfold rtpSeqUnwrap
  have hdelta : ((0#16 : BitVec 16) - 0xFFFF#16).toInt = 1 := by decide
  simp [hdelta]

theorem rtpSeqUnwrap_out_of_order_preserves_highwater
    (highest seq : BitVec 16) (highestUnwrapped : Nat)
    (hlt : (seq - highest).toInt < 0) :
    -(2 ^ 15 : Int) ≤ (seq - highest).toInt ∧
    rtpSeqUnwrap { highestSeq := some highest, highestUnwrapped } seq =
      ({ highestSeq := some highest, highestUnwrapped },
       highestUnwrapped - (seq - highest).toInt.natAbs) := by
  refine ⟨(signed16_bounds (seq - highest)).1, ?_⟩
  unfold rtpSeqUnwrap
  dsimp only
  have hnge : ¬ (0 ≤ (seq - highest).toInt) := by omega
  simp only [ge_iff_le, hnge, ↓reduceIte]

/-! ## 4. Rational Tick-to-Nanosecond & Tick-to-Millisecond Conversion (`sync.rs:149-172`) -/

/-- Exact pure mirror of `RtpClock::ticks_to_ns` (`rtci-record/src/sync.rs:149-152`). -/
def ticksToNs (ticks clockRate : Nat) : Nat :=
  (ticks * nsPerSec) / clockRate

/-- Exact pure mirror of `RtpClock::ticks_to_ms` (`rtci-record/src/sync.rs:159-162`). -/
def ticksToMs (ticks clockRate : Nat) : Nat :=
  (ticks * msPerSec) / clockRate

/-- Exact pure mirror of `RtpClock::ns_to_ticks` (`rtci-record/src/sync.rs:169-172`). -/
def nsToTicks (ns clockRate : Nat) : Nat :=
  (ns * clockRate) / nsPerSec

/-- **Headline Theorem (`ticksToNs` Monotonicity):**
    Converting unwrapped RTP ticks to nanoseconds is monotonically non-decreasing
    in `ticks` for any positive `clockRate > 0`. -/
theorem ticksToNs_monotonic (t1 t2 clockRate : Nat) (h : t1 ≤ t2) (_hr : 0 < clockRate) :
    ticksToNs t1 clockRate ≤ ticksToNs t2 clockRate := by
  unfold ticksToNs
  exact Nat.div_le_div_right (Nat.mul_le_mul_right nsPerSec h)

/-- **Headline Theorem (`ticksToMs` Monotonicity):**
    Converting unwrapped RTP ticks to milliseconds is monotonically non-decreasing
    in `ticks` for any positive `clockRate > 0`. -/
theorem ticksToMs_monotonic (t1 t2 clockRate : Nat) (h : t1 ≤ t2) (_hr : 0 < clockRate) :
    ticksToMs t1 clockRate ≤ ticksToMs t2 clockRate := by
  unfold ticksToMs
  exact Nat.div_le_div_right (Nat.mul_le_mul_right msPerSec h)

theorem nsToTicks_monotonic (n1 n2 clockRate : Nat) (h : n1 ≤ n2) :
    nsToTicks n1 clockRate ≤ nsToTicks n2 clockRate := by
  unfold nsToTicks
  exact Nat.div_le_div_right (Nat.mul_le_mul_right clockRate h)

theorem ticksToNs_zero (clockRate : Nat) : ticksToNs 0 clockRate = 0 := by
  simp [ticksToNs]

theorem ticksToMs_zero (clockRate : Nat) : ticksToMs 0 clockRate = 0 := by
  simp [ticksToMs]

end RtciFormal.RtpSync
