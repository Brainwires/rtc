import Std.Tactic.BVDecide

/-!
# Formal Verification of `rtci-turn-ebpf` (RFC 1071 / RFC 1624 / RFC 768 / RFC 8656)

Machine-checked Lean 4 proofs (zero `sorry`, zero custom axioms) of the eBPF
TURN ChannelData fast-path checksum and framing invariants implemented in
`rtci-turn-ebpf/src/rewrite.rs`, `rtci-turn-ebpf/src/abi.rs`, and
`rtci-turn-ebpf/bpf/turn_offload.c`:

1. **RFC 1071 One's-Complement Arithmetic & Endian Independence**:
   exact bit-accurate models of `csum_fold_16`, `csum_partial_words`, and
   `csum_diff_be32`, proving commutativity, associativity, fold-invert
   idempotence, and endian-order independence on folded accumulators.
2. **RFC 1624 Incremental IPv4 Header Checksum Correctness**:
   `incrementalIpCsum` matches full RFC 791 recomputation over arbitrary
   unchanged header words (`rest ≠ 0#16`, guaranteed by IPv4 `version/IHL = 0x45`)
   and arbitrary old/new `tot_len`, `saddr`, `daddr` fields — plus unconditional
   equivalence modulo `+0 ≡ -0` (`0x0000` vs `0xFFFF`).
3. **RFC 1624 / RFC 768 Incremental UDP Checksum Correctness**:
   - Zero checksum preservation (`oldCheck == 0` or `TURN_FLAG_ZERO_UDP_CSUM` -> `0`).
   - Non-zero preservation (`oldCheck != 0` and flag unset -> never `0x0000`,
     mapping `0x0000` to `0xFFFF` per RFC 768).
   - Unconditional bit-exact equivalence between `incrementalUdpCsum` and full
     RFC 768 recomputation across all `saddr`, `daddr`, `sport`, `dport`,
     dual pseudo-header + UDP `len`, and 4-byte ChannelData words.
4. **RFC 8656 ChannelData Bounds & 4-Byte Length Conservation**:
   channel number range `0x4000..=0x7FFF` (top two bits `0b01`, disjoint from
   STUN `0b00` and RTP `0b10`), exact `-4` / `+4` IP and UDP length adjustments
   without overflow/underflow, and lossless C2P ↔ P2C round-trip length
   conservation.
-/

namespace RtciFormal.TurnEbpf

/-! ## 1. ABI & Framing Constants (`rtci-turn-ebpf/src/abi.rs`, `rewrite.rs`) -/

def turnFlagStaticL2    : BitVec 16 := 1#16 <<< 0
def turnFlagZeroUdpCsum : BitVec 16 := 1#16 <<< 1

def channelMin : BitVec 16 := 0x4000#16
def channelMax : BitVec 16 := 0x7FFF#16

def ethLenBytes : Nat := 14
def ipLenBytes  : Nat := 20
def udpLenBytes : Nat := 8
def cdLenBytes  : Nat := 4

/-! ## 2. RFC 1071 One's-Complement Primitives (`rtci-turn-ebpf/src/rewrite.rs:23-59`) -/

def lo16 (w : BitVec 32) : BitVec 16 :=
  BitVec.truncate 16 w

def hi16 (w : BitVec 32) : BitVec 16 :=
  BitVec.truncate 16 (w >>> 16)

def pack16 (lo hi : BitVec 16) : BitVec 32 :=
  BitVec.zeroExtend 32 lo ||| (BitVec.zeroExtend 32 hi <<< 16)

/-- Exact mirror of `csum_fold_16` (`rtci-turn-ebpf/src/rewrite.rs:23-27`). -/
def csumFold16 (acc : BitVec 32) : BitVec 16 :=
  let c1 := (acc &&& 0xFFFF#32) + (acc >>> 16)
  let c2 := (c1 &&& 0xFFFF#32) + (c1 >>> 16)
  ~~~(BitVec.truncate 16 c2)

/-- Single-step 16-bit one's-complement addition with end-around carry. -/
def onesAdd16 (a b : BitVec 16) : BitVec 16 :=
  let s : BitVec 32 := BitVec.zeroExtend 32 a + BitVec.zeroExtend 32 b
  BitVec.truncate 16 ((s &&& 0xFFFF#32) + (s >>> 16))

/-- One 16-bit word iteration of `csum_partial_words` (`rewrite.rs:34-38`). -/
def csumAddWord16 (acc : BitVec 32) (word : BitVec 16) : BitVec 32 :=
  let s := acc + BitVec.zeroExtend 32 word
  (s &&& 0xFFFF#32) + (s >>> 16)

/-- Exact mirror of `csum_partial_words(&word.to_ne_bytes(), acc)` on little-endian
    hosts (low 16-bit half then high 16-bit half; proven equal to big-endian order
    on any folded accumulator by `csumAdd32_order_independent`). -/
def csumAdd32 (acc word : BitVec 32) : BitVec 32 :=
  csumAddWord16 (csumAddWord16 acc (lo16 word)) (hi16 word)

/-- Exact mirror of `csum_diff_be32` (`rtci-turn-ebpf/src/rewrite.rs:49-59`). -/
def csumDiffBe32 (fromWords toWords : List (BitVec 32)) (seed : BitVec 32) : BitVec 32 :=
  let acc1 := fromWords.foldl (fun acc w => csumAdd32 acc (~~~w)) seed
  toWords.foldl csumAdd32 acc1

/-! ### Algebraic Laws of One's-Complement Arithmetic -/

theorem csumFold16_zeroExtend (a : BitVec 16) :
    csumFold16 (BitVec.zeroExtend 32 a) = ~~~a := by
  simp only [csumFold16]
  bv_decide

/-- Folding the RFC 1624 seed `(!u32::from(csum_fold_16(acc))) & 0xFFFF` reproduces
    the exact 16-bit checksum `csum_fold_16(acc)`. -/
theorem csumFold16_idempotent_inv (acc : BitVec 32) :
    csumFold16 ((~~~(BitVec.zeroExtend 32 (csumFold16 acc))) &&& 0xFFFF#32) =
      csumFold16 acc := by
  simp only [csumFold16]
  bv_decide

theorem onesAdd16_comm (a b : BitVec 16) :
    onesAdd16 a b = onesAdd16 b a := by
  simp only [onesAdd16]
  bv_decide

theorem onesAdd16_assoc (a b c : BitVec 16) :
    onesAdd16 (onesAdd16 a b) c = onesAdd16 a (onesAdd16 b c) := by
  simp only [onesAdd16]
  bv_decide

theorem onesAdd16_zero_right (a : BitVec 16) :
    onesAdd16 a 0#16 = a := by
  simp only [onesAdd16]
  bv_decide

theorem onesAdd16_zero_left (a : BitVec 16) :
    onesAdd16 0#16 a = a := by
  simp only [onesAdd16]
  bv_decide

theorem onesAdd16_inv_self (a : BitVec 16) :
    onesAdd16 a (~~~a) = 0xFFFF#16 := by
  simp only [onesAdd16]
  bv_decide

theorem onesAdd16_ffff_right (a : BitVec 16) :
    onesAdd16 a 0xFFFF#16 = if a == 0#16 then 0xFFFF#16 else a := by
  simp only [onesAdd16]
  bv_decide

theorem onesAdd16_ffff_ffff :
    onesAdd16 0xFFFF#16 0xFFFF#16 = 0xFFFF#16 := by
  decide

theorem onesAdd16_ne_zero_left (a b : BitVec 16) (ha : a ≠ 0#16) :
    onesAdd16 a b ≠ 0#16 := by
  simp only [onesAdd16] at *
  bv_decide

private theorem csumAddWord16_zeroExtend (a b : BitVec 16) :
    csumAddWord16 (BitVec.zeroExtend 32 a) b = BitVec.zeroExtend 32 (onesAdd16 a b) := by
  simp only [csumAddWord16, onesAdd16]
  bv_decide

private theorem csumAdd32_zeroExtend (a : BitVec 16) (w : BitVec 32) :
    csumAdd32 (BitVec.zeroExtend 32 a) w =
      BitVec.zeroExtend 32 (onesAdd16 (onesAdd16 a (lo16 w)) (hi16 w)) := by
  simp only [csumAdd32, csumAddWord16_zeroExtend]

/-- Endian-order independence of `csumAdd32`: summing `(lo16, hi16)` vs `(hi16, lo16)`
    yields the exact same 32-bit accumulator on any 16-bit-folded seed. -/
theorem csumAdd32_order_independent (a : BitVec 16) (w : BitVec 32) :
    csumAddWord16 (csumAddWord16 (BitVec.zeroExtend 32 a) (lo16 w)) (hi16 w) =
      csumAddWord16 (csumAddWord16 (BitVec.zeroExtend 32 a) (hi16 w)) (lo16 w) := by
  simp only [csumAddWord16_zeroExtend, onesAdd16_assoc, onesAdd16_comm (lo16 w) (hi16 w)]

private theorem seed_eq_zeroExtend_inv (x : BitVec 16) :
    (~~~(BitVec.zeroExtend 32 x)) &&& 0xFFFF#32 = BitVec.zeroExtend 32 (~~~x) := by
  bv_decide

private theorem lo16_inv (w : BitVec 32) : lo16 (~~~w) = ~~~(lo16 w) := by
  simp only [lo16]
  bv_decide

private theorem hi16_inv (w : BitVec 32) : hi16 (~~~w) = ~~~(hi16 w) := by
  simp only [hi16]
  bv_decide

private theorem lo16_zeroExtend (x : BitVec 16) : lo16 (BitVec.zeroExtend 32 x) = x := by
  simp only [lo16]
  bv_decide

private theorem hi16_zeroExtend (x : BitVec 16) : hi16 (BitVec.zeroExtend 32 x) = 0#16 := by
  simp only [hi16]
  bv_decide

private theorem lo16_pack16 (a b : BitVec 16) : lo16 (pack16 a b) = a := by
  simp only [lo16, pack16]
  bv_decide

private theorem hi16_pack16 (a b : BitVec 16) : hi16 (pack16 a b) = b := by
  simp only [hi16, pack16]
  bv_decide

private theorem not_not_bv16 (x : BitVec 16) : ~~~(~~~x) = x := by
  bv_decide

private theorem onesAdd16_cancel_right (a x : BitVec 16) :
    onesAdd16 (onesAdd16 a x) (~~~x) = onesAdd16 a 0xFFFF#16 := by
  rw [onesAdd16_assoc, onesAdd16_inv_self]

private theorem onesAdd16_add32_cancel (a : BitVec 16) (w : BitVec 32) :
    onesAdd16 (onesAdd16 (onesAdd16 (onesAdd16 a (lo16 w)) (hi16 w)) (~~~(lo16 w))) (~~~(hi16 w)) =
      onesAdd16 a 0xFFFF#16 := by
  calc
    onesAdd16 (onesAdd16 (onesAdd16 (onesAdd16 a (lo16 w)) (hi16 w)) (~~~(lo16 w))) (~~~(hi16 w))
        = onesAdd16 (onesAdd16 (onesAdd16 (onesAdd16 a (hi16 w)) (lo16 w)) (~~~(lo16 w))) (~~~(hi16 w)) := by
          rw [onesAdd16_assoc a (lo16 w) (hi16 w), onesAdd16_comm (lo16 w) (hi16 w), ← onesAdd16_assoc]
    _   = onesAdd16 (onesAdd16 (onesAdd16 a (hi16 w)) 0xFFFF#16) (~~~(hi16 w)) := by
          rw [onesAdd16_cancel_right]
    _   = onesAdd16 (onesAdd16 (onesAdd16 a (hi16 w)) (~~~(hi16 w))) 0xFFFF#16 := by
          rw [onesAdd16_assoc, onesAdd16_comm 0xFFFF#16 (~~~(hi16 w)), ← onesAdd16_assoc]
    _   = onesAdd16 (onesAdd16 a 0xFFFF#16) 0xFFFF#16 := by
          rw [onesAdd16_cancel_right]
    _   = onesAdd16 a 0xFFFF#16 := by
          rw [onesAdd16_assoc, onesAdd16_ffff_ffff]

/-! ### General `csumDiffBe32` Algebraic Cancellation Lemma -/

private def addWords16 (init : BitVec 16) (ws : List (BitVec 32)) : BitVec 16 :=
  ws.foldl (fun acc w => onesAdd16 (onesAdd16 acc (lo16 w)) (hi16 w)) init

private def subWords16 (init : BitVec 16) (ws : List (BitVec 32)) : BitVec 16 :=
  ws.foldl (fun acc w => onesAdd16 (onesAdd16 acc (~~~(lo16 w))) (~~~(hi16 w))) init

private theorem foldl_csumAdd32_eq (init : BitVec 16) (ws : List (BitVec 32)) :
    ws.foldl csumAdd32 (BitVec.zeroExtend 32 init) =
      BitVec.zeroExtend 32 (addWords16 init ws) := by
  induction ws generalizing init with
  | nil => rfl
  | cons w tl ih =>
      simp only [List.foldl, addWords16, csumAdd32_zeroExtend]
      exact ih (onesAdd16 (onesAdd16 init (lo16 w)) (hi16 w))

private theorem foldl_csumAdd32_inv_eq (init : BitVec 16) (ws : List (BitVec 32)) :
    ws.foldl (fun acc w => csumAdd32 acc (~~~w)) (BitVec.zeroExtend 32 init) =
      BitVec.zeroExtend 32 (subWords16 init ws) := by
  induction ws generalizing init with
  | nil => rfl
  | cons w tl ih =>
      simp only [List.foldl, subWords16, csumAdd32_zeroExtend, lo16_inv, hi16_inv]
      exact ih (onesAdd16 (onesAdd16 init (~~~(lo16 w))) (~~~(hi16 w)))

private theorem csumDiffBe32_zeroExtend (init : BitVec 16) (fromWs toWs : List (BitVec 32)) :
    csumDiffBe32 fromWs toWs (BitVec.zeroExtend 32 init) =
      BitVec.zeroExtend 32 (addWords16 (subWords16 init fromWs) toWs) := by
  unfold csumDiffBe32
  rw [foldl_csumAdd32_inv_eq, foldl_csumAdd32_eq]

private theorem addWords16_pull_head (init : BitVec 16) (w : BitVec 32) (ws : List (BitVec 32)) :
    addWords16 (onesAdd16 (onesAdd16 init (lo16 w)) (hi16 w)) ws =
      onesAdd16 (onesAdd16 (addWords16 init ws) (lo16 w)) (hi16 w) := by
  induction ws generalizing init with
  | nil => rfl
  | cons hd tl ih =>
      simp only [addWords16, List.foldl]
      have hcomm :
          onesAdd16 (onesAdd16 (onesAdd16 (onesAdd16 init (lo16 w)) (hi16 w)) (lo16 hd)) (hi16 hd) =
          onesAdd16 (onesAdd16 (onesAdd16 (onesAdd16 init (lo16 hd)) (hi16 hd)) (lo16 w)) (hi16 w) := by
        simp only [onesAdd16_assoc]
        congr 1
        rw [onesAdd16_comm (lo16 w), onesAdd16_comm (hi16 w)]
        simp only [onesAdd16_assoc]
        congr 1
        rw [onesAdd16_comm (hi16 w) (lo16 w)]
      rw [hcomm]
      exact ih (onesAdd16 (onesAdd16 init (lo16 hd)) (hi16 hd))

private theorem addWords16_ffff (init : BitVec 16) (ws : List (BitVec 32)) :
    addWords16 (onesAdd16 init 0xFFFF#16) ws =
      onesAdd16 (addWords16 init ws) 0xFFFF#16 := by
  induction ws generalizing init with
  | nil => rfl
  | cons hd tl ih =>
      simp only [addWords16, List.foldl]
      have hpull :
          onesAdd16 (onesAdd16 (onesAdd16 init 0xFFFF#16) (lo16 hd)) (hi16 hd) =
          onesAdd16 (onesAdd16 (onesAdd16 init (lo16 hd)) (hi16 hd)) 0xFFFF#16 := by
        simp only [onesAdd16_assoc]
        congr 1
        rw [onesAdd16_comm 0xFFFF#16]
        simp only [onesAdd16_assoc]
      rw [hpull]
      exact ih (onesAdd16 (onesAdd16 init (lo16 hd)) (hi16 hd))

private theorem subWords16_ffff (init : BitVec 16) (ws : List (BitVec 32)) :
    subWords16 (onesAdd16 init 0xFFFF#16) ws =
      onesAdd16 (subWords16 init ws) 0xFFFF#16 := by
  induction ws generalizing init with
  | nil => rfl
  | cons hd tl ih =>
      simp only [subWords16, List.foldl]
      have hpull :
          onesAdd16 (onesAdd16 (onesAdd16 init 0xFFFF#16) (~~~(lo16 hd))) (~~~(hi16 hd)) =
          onesAdd16 (onesAdd16 (onesAdd16 init (~~~(lo16 hd))) (~~~(hi16 hd))) 0xFFFF#16 := by
        simp only [onesAdd16_assoc]
        congr 1
        rw [onesAdd16_comm 0xFFFF#16]
        simp only [onesAdd16_assoc]
      rw [hpull]
      exact ih (onesAdd16 (onesAdd16 init (~~~(lo16 hd))) (~~~(hi16 hd)))

private theorem addWords16_cons (init : BitVec 16) (w : BitVec 32) (tl : List (BitVec 32)) :
    addWords16 init (w :: tl) = addWords16 (onesAdd16 (onesAdd16 init (lo16 w)) (hi16 w)) tl :=
  rfl

private theorem subWords16_cons (init : BitVec 16) (w : BitVec 32) (tl : List (BitVec 32)) :
    subWords16 init (w :: tl) =
      subWords16 (onesAdd16 (onesAdd16 init (~~~(lo16 w))) (~~~(hi16 w))) tl :=
  rfl

private theorem subWords16_addWords16 (r : BitVec 16) (ws : List (BitVec 32)) (hne : ws ≠ []) :
    subWords16 (addWords16 r ws) ws = onesAdd16 r 0xFFFF#16 := by
  induction ws generalizing r with
  | nil => exact absurd rfl hne
  | cons w tl ih =>
      rw [addWords16_cons, subWords16_cons, addWords16_pull_head, onesAdd16_add32_cancel,
        subWords16_ffff]
      cases tl with
      | nil =>
          simp only [addWords16, subWords16, List.foldl]
      | cons w2 tl2 =>
          rw [ih r (by simp), onesAdd16_assoc, onesAdd16_ffff_ffff]

/-- General RFC 1624 substitution theorem for `csumDiffBe32`: replacing any non-empty
    list of 32-bit words `oldWs` by `newWs` on top of `addWords16 rest oldWs` yields
    `onesAdd16 (addWords16 rest newWs) 0xFFFF#16`. -/
private theorem csumDiffBe32_subst_general
    (rest : BitVec 16) (oldWs newWs : List (BitVec 32)) (hne : oldWs ≠ []) :
    csumDiffBe32 oldWs newWs (BitVec.zeroExtend 32 (addWords16 rest oldWs)) =
      BitVec.zeroExtend 32 (onesAdd16 (addWords16 rest newWs) 0xFFFF#16) := by
  rw [csumDiffBe32_zeroExtend, subWords16_addWords16 rest oldWs hne, addWords16_ffff]

/-! ## 3. IPv4 Incremental Checksum (`rtci-turn-ebpf/src/rewrite.rs:96-109`) -/

/-- Full RFC 791 IPv4 header one's-complement sum over unchanged header sum `rest`
    plus `totLen`, `saddr`, and `daddr`. -/
def fullIpSum (rest totLen : BitVec 16) (saddr daddr : BitVec 32) : BitVec 16 :=
  let s1 := onesAdd16 rest totLen
  let s2 := onesAdd16 (onesAdd16 s1 (lo16 saddr)) (hi16 saddr)
  onesAdd16 (onesAdd16 s2 (lo16 daddr)) (hi16 daddr)

/-- Full RFC 791 IPv4 header checksum over unchanged header sum `rest` plus
    `totLen`, `saddr`, and `daddr`. -/
def fullIpCsum (rest totLen : BitVec 16) (saddr daddr : BitVec 32) : BitVec 16 :=
  csumFold16 (BitVec.zeroExtend 32 (fullIpSum rest totLen saddr daddr))

/-- Exact mirror of `incremental_ip_csum_be` (`rtci-turn-ebpf/src/rewrite.rs:96-109`). -/
def incrementalIpCsum
    (oldCheckBe oldTotLenBe newTotLenBe : BitVec 16)
    (oldSaddrBe newSaddrBe oldDaddrBe newDaddrBe : BitVec 32) : BitVec 16 :=
  let oldVals := [BitVec.zeroExtend 32 oldTotLenBe, oldSaddrBe, oldDaddrBe]
  let newVals := [BitVec.zeroExtend 32 newTotLenBe, newSaddrBe, newDaddrBe]
  let seed := (~~~(BitVec.zeroExtend 32 oldCheckBe)) &&& 0xFFFF#32
  csumFold16 (csumDiffBe32 oldVals newVals seed)

private theorem addWords16_ip (rest totLen : BitVec 16) (saddr daddr : BitVec 32) :
    addWords16 rest [BitVec.zeroExtend 32 totLen, saddr, daddr] =
      fullIpSum rest totLen saddr daddr := by
  simp only [addWords16, fullIpSum, List.foldl, lo16_zeroExtend, hi16_zeroExtend,
    onesAdd16_zero_right]

private theorem incrementalIpCsum_acc
    (rest oldTotLen newTotLen : BitVec 16)
    (oldSaddr newSaddr oldDaddr newDaddr : BitVec 32) :
    incrementalIpCsum
        (fullIpCsum rest oldTotLen oldSaddr oldDaddr)
        oldTotLen newTotLen oldSaddr newSaddr oldDaddr newDaddr =
      ~~~(onesAdd16 (fullIpSum rest newTotLen newSaddr newDaddr) 0xFFFF#16) := by
  unfold incrementalIpCsum fullIpCsum
  dsimp only
  rw [csumFold16_zeroExtend, seed_eq_zeroExtend_inv, not_not_bv16, ← addWords16_ip]
  rw [csumDiffBe32_subst_general rest
        [BitVec.zeroExtend 32 oldTotLen, oldSaddr, oldDaddr]
        [BitVec.zeroExtend 32 newTotLen, newSaddr, newDaddr]
        (by simp)]
  rw [csumFold16_zeroExtend, addWords16_ip]

/-- **Headline Theorem (RFC 1624 IPv4 Incremental Checksum Exactness):**
    For any IPv4 header with non-zero unchanged header sum `rest` (always satisfied
    by every IPv4 packet since byte 0 is `version/IHL = 0x45`) and arbitrary old/new
    `tot_len`, `saddr`, `daddr`, `incrementalIpCsum` equals full RFC 791 recomputation
    bit-for-bit. -/
theorem incrementalIpCsum_eq_full
    (rest oldTotLen newTotLen : BitVec 16)
    (oldSaddr newSaddr oldDaddr newDaddr : BitVec 32)
    (hrest : rest ≠ 0#16) :
    incrementalIpCsum
        (fullIpCsum rest oldTotLen oldSaddr oldDaddr)
        oldTotLen newTotLen oldSaddr newSaddr oldDaddr newDaddr =
      fullIpCsum rest newTotLen newSaddr newDaddr := by
  rw [incrementalIpCsum_acc]
  unfold fullIpCsum
  rw [csumFold16_zeroExtend, onesAdd16_ffff_right]
  have hnz : fullIpSum rest newTotLen newSaddr newDaddr ≠ 0#16 := by
    unfold fullIpSum
    apply onesAdd16_ne_zero_left
    apply onesAdd16_ne_zero_left
    apply onesAdd16_ne_zero_left
    apply onesAdd16_ne_zero_left
    apply onesAdd16_ne_zero_left
    exact hrest
  have hbeq : (fullIpSum rest newTotLen newSaddr newDaddr == 0#16) = false :=
    beq_false_of_ne hnz
  rw [hbeq]
  rfl

/-- Canonical one's-complement normalization mapping `-0` (`0xFFFF`) to `+0` (`0x0000`). -/
def onesNorm16 (x : BitVec 16) : BitVec 16 :=
  if x == 0xFFFF#16 then 0#16 else x

/-- Unconditional RFC 1624 IPv4 equivalence for ALL `rest : BitVec 16` (even the
    all-zero degenerate header), modulo one's-complement `+0 ≡ -0`. -/
theorem incrementalIpCsum_eq_full_mod_zero
    (rest oldTotLen newTotLen : BitVec 16)
    (oldSaddr newSaddr oldDaddr newDaddr : BitVec 32) :
    onesNorm16
        (incrementalIpCsum
          (fullIpCsum rest oldTotLen oldSaddr oldDaddr)
          oldTotLen newTotLen oldSaddr newSaddr oldDaddr newDaddr) =
      onesNorm16 (fullIpCsum rest newTotLen newSaddr newDaddr) := by
  rw [incrementalIpCsum_acc]
  unfold fullIpCsum
  rw [csumFold16_zeroExtend]
  generalize fullIpSum rest newTotLen newSaddr newDaddr = s
  simp only [onesNorm16, onesAdd16]
  bv_decide

/-! ## 4. UDP Incremental Checksum (`rtci-turn-ebpf/src/rewrite.rs:74-92, 114-154`) -/

/-- Full RFC 768 UDP-over-IPv4 one's-complement sum over unchanged pseudo-header/payload
    sum `rest` plus `saddr`, `daddr`, `sport`, `dport`, dual `len` (pseudo-header + UDP
    header), and the two 16-bit ChannelData words `cd0`, `cd1` (`0, 0` when stripped). -/
def fullUdpSum
    (rest : BitVec 16)
    (saddr daddr : BitVec 32)
    (sport dport len cd0 cd1 : BitVec 16) : BitVec 16 :=
  let s1 := onesAdd16 (onesAdd16 rest (lo16 saddr)) (hi16 saddr)
  let s2 := onesAdd16 (onesAdd16 s1 (lo16 daddr)) (hi16 daddr)
  let s3 := onesAdd16 (onesAdd16 s2 sport) dport
  let s4 := onesAdd16 (onesAdd16 s3 len) len
  onesAdd16 (onesAdd16 s4 cd0) cd1

/-- Full RFC 768 UDP-over-IPv4 checksum with `0x0000 -> 0xFFFF` mapping. -/
def fullUdpCsum
    (rest : BitVec 16)
    (saddr daddr : BitVec 32)
    (sport dport len cd0 cd1 : BitVec 16) : BitVec 16 :=
  let res := csumFold16 (BitVec.zeroExtend 32 (fullUdpSum rest saddr daddr sport dport len cd0 cd1))
  if res == 0#16 then 0xFFFF#16 else res

/-- Exact mirror of `incremental_udp_csum_be` (`rtci-turn-ebpf/src/rewrite.rs:114-154`). -/
def incrementalUdpCsum
    (oldCheckBe flags : BitVec 16)
    (oldSaddrBe newSaddrBe oldDaddrBe newDaddrBe : BitVec 32)
    (oldSportBe newSportBe oldDportBe newDportBe : BitVec 16)
    (oldLenBe newLenBe : BitVec 16)
    (oldCd0Be newCd0Be oldCd1Be newCd1Be : BitVec 16) : BitVec 16 :=
  if oldCheckBe == 0#16 || (flags &&& turnFlagZeroUdpCsum) != 0#16 then
    0#16
  else
    let oldVals := [
      oldSaddrBe,
      oldDaddrBe,
      pack16 oldSportBe oldDportBe,
      pack16 oldLenBe oldLenBe,
      pack16 oldCd0Be oldCd1Be
    ]
    let newVals := [
      newSaddrBe,
      newDaddrBe,
      pack16 newSportBe newDportBe,
      pack16 newLenBe newLenBe,
      pack16 newCd0Be newCd1Be
    ]
    let seed := (~~~(BitVec.zeroExtend 32 oldCheckBe)) &&& 0xFFFF#32
    let res := csumFold16 (csumDiffBe32 oldVals newVals seed)
    if res == 0#16 then 0xFFFF#16 else res

/-- **Headline Theorem (RFC 768 Zero UDP Checksum Preservation & Zeroing Flag):**
    When the incoming UDP checksum is `0` or `TURN_FLAG_ZERO_UDP_CSUM` is set,
    `incrementalUdpCsum` always returns `0`. -/
theorem incrementalUdpCsum_zero_preserved
    (oldCheckBe flags : BitVec 16)
    (oldSaddrBe newSaddrBe oldDaddrBe newDaddrBe : BitVec 32)
    (oldSportBe newSportBe oldDportBe newDportBe : BitVec 16)
    (oldLenBe newLenBe : BitVec 16)
    (oldCd0Be newCd0Be oldCd1Be newCd1Be : BitVec 16)
    (h : oldCheckBe = 0#16 ∨ (flags &&& turnFlagZeroUdpCsum) ≠ 0#16) :
    incrementalUdpCsum oldCheckBe flags
        oldSaddrBe newSaddrBe oldDaddrBe newDaddrBe
        oldSportBe newSportBe oldDportBe newDportBe
        oldLenBe newLenBe oldCd0Be newCd0Be oldCd1Be newCd1Be = 0#16 := by
  unfold incrementalUdpCsum
  cases h with
  | inl hz =>
      subst hz
      simp
  | inr hf =>
      have hne : ((flags &&& turnFlagZeroUdpCsum) != 0#16) = true := by
        simp [bne_iff_ne, hf]
      simp [hne]

/-- **Headline Theorem (RFC 768 Non-Zero UDP Checksum Invariant):**
    When the incoming UDP checksum is non-zero and `TURN_FLAG_ZERO_UDP_CSUM` is unset,
    `incrementalUdpCsum` never produces `0x0000` (mapping `0x0000` to `0xFFFF`). -/
theorem incrementalUdpCsum_never_zero_when_nonzero
    (oldCheckBe flags : BitVec 16)
    (oldSaddrBe newSaddrBe oldDaddrBe newDaddrBe : BitVec 32)
    (oldSportBe newSportBe oldDportBe newDportBe : BitVec 16)
    (oldLenBe newLenBe : BitVec 16)
    (oldCd0Be newCd0Be oldCd1Be newCd1Be : BitVec 16)
    (hchk : oldCheckBe ≠ 0#16)
    (hflg : (flags &&& turnFlagZeroUdpCsum) = 0#16) :
    incrementalUdpCsum oldCheckBe flags
        oldSaddrBe newSaddrBe oldDaddrBe newDaddrBe
        oldSportBe newSportBe oldDportBe newDportBe
        oldLenBe newLenBe oldCd0Be newCd0Be oldCd1Be newCd1Be ≠ 0#16 := by
  unfold incrementalUdpCsum
  have h1 : (oldCheckBe == 0#16) = false := beq_false_of_ne hchk
  have h2 : ((flags &&& turnFlagZeroUdpCsum) != 0#16) = false := by
    simp [hflg]
  simp only [h1, h2, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
  split
  · decide
  · rename_i hne
    intro heq
    exact hne (beq_iff_eq.mpr heq)

private theorem fullUdpCsum_ne_zero
    (rest : BitVec 16)
    (saddr daddr : BitVec 32)
    (sport dport len cd0 cd1 : BitVec 16) :
    fullUdpCsum rest saddr daddr sport dport len cd0 cd1 ≠ 0#16 := by
  unfold fullUdpCsum
  dsimp only
  split
  · decide
  · rename_i hne
    intro heq
    exact hne (beq_iff_eq.mpr heq)

private theorem addWords16_udp
    (rest : BitVec 16)
    (saddr daddr : BitVec 32)
    (sport dport len cd0 cd1 : BitVec 16) :
    addWords16 rest [saddr, daddr, pack16 sport dport, pack16 len len, pack16 cd0 cd1] =
      fullUdpSum rest saddr daddr sport dport len cd0 cd1 := by
  simp only [addWords16, fullUdpSum, List.foldl, lo16_pack16, hi16_pack16]

private theorem udp_seed_inv_ffff (s : BitVec 16) :
    onesAdd16 (~~~(if ~~~s == 0#16 then 0xFFFF#16 else ~~~s)) 0xFFFF#16 =
      onesAdd16 s 0xFFFF#16 := by
  simp only [onesAdd16]
  bv_decide

private theorem udp_final_map_ffff (s : BitVec 16) :
    (if ~~~(onesAdd16 s 0xFFFF#16) == 0#16 then 0xFFFF#16 else ~~~(onesAdd16 s 0xFFFF#16)) =
      (if ~~~s == 0#16 then 0xFFFF#16 else ~~~s) := by
  simp only [onesAdd16]
  bv_decide

/-- **Headline Theorem (RFC 1624 / RFC 768 UDP Incremental Checksum Exactness):**
    For ALL unchanged payload/pseudo-header sums `rest : BitVec 16` and ALL old/new
    IPv4 addresses, UDP ports, UDP lengths, and 4-byte ChannelData words, whenever
    `TURN_FLAG_ZERO_UDP_CSUM` is unset, `incrementalUdpCsum` equals full RFC 768
    recomputation bit-for-bit (including the `0x0000 -> 0xFFFF` mapping). -/
theorem incrementalUdpCsum_eq_full
    (rest flags : BitVec 16)
    (oldSaddr newSaddr oldDaddr newDaddr : BitVec 32)
    (oldSport newSport oldDport newDport : BitVec 16)
    (oldLen newLen oldCd0 newCd0 oldCd1 newCd1 : BitVec 16)
    (hflg : (flags &&& turnFlagZeroUdpCsum) = 0#16) :
    incrementalUdpCsum
        (fullUdpCsum rest oldSaddr oldDaddr oldSport oldDport oldLen oldCd0 oldCd1)
        flags
        oldSaddr newSaddr oldDaddr newDaddr
        oldSport newSport oldDport newDport
        oldLen newLen oldCd0 newCd0 oldCd1 newCd1 =
      fullUdpCsum rest newSaddr newDaddr newSport newDport newLen newCd0 newCd1 := by
  let oldVals := [oldSaddr, oldDaddr, pack16 oldSport oldDport, pack16 oldLen oldLen, pack16 oldCd0 oldCd1]
  let newVals := [newSaddr, newDaddr, pack16 newSport newDport, pack16 newLen newLen, pack16 newCd0 newCd1]
  have hchk : fullUdpCsum rest oldSaddr oldDaddr oldSport oldDport oldLen oldCd0 oldCd1 ≠ 0#16 :=
    fullUdpCsum_ne_zero rest oldSaddr oldDaddr oldSport oldDport oldLen oldCd0 oldCd1
  unfold incrementalUdpCsum
  have h1 : (fullUdpCsum rest oldSaddr oldDaddr oldSport oldDport oldLen oldCd0 oldCd1 == 0#16) = false :=
    beq_false_of_ne hchk
  have h2 : ((flags &&& turnFlagZeroUdpCsum) != 0#16) = false := by
    simp [hflg]
  simp only [h1, h2, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
  rw [seed_eq_zeroExtend_inv, csumDiffBe32_zeroExtend, csumFold16_zeroExtend]
  -- Normalize both sides with `onesAdd16 _ 0xFFFF#16` via `udp_final_map_ffff`.
  rw [← udp_final_map_ffff]
  rw [← addWords16_ffff, ← subWords16_ffff]
  -- Simplify `onesAdd16 (~~~(fullUdpCsum ...)) 0xFFFF#16` to `onesAdd16 (fullUdpSum ...) 0xFFFF#16`.
  have hseed :
      onesAdd16 (~~~(fullUdpCsum rest oldSaddr oldDaddr oldSport oldDport oldLen oldCd0 oldCd1)) 0xFFFF#16 =
        onesAdd16 (fullUdpSum rest oldSaddr oldDaddr oldSport oldDport oldLen oldCd0 oldCd1) 0xFFFF#16 := by
    unfold fullUdpCsum
    rw [csumFold16_zeroExtend]
    exact udp_seed_inv_ffff (fullUdpSum rest oldSaddr oldDaddr oldSport oldDport oldLen oldCd0 oldCd1)
  rw [hseed, subWords16_ffff, addWords16_ffff]
  rw [← addWords16_udp rest oldSaddr oldDaddr oldSport oldDport oldLen oldCd0 oldCd1]
  rw [subWords16_addWords16 rest oldVals (by simp [oldVals])]
  rw [addWords16_ffff, onesAdd16_assoc, onesAdd16_ffff_ffff]
  rw [addWords16_udp rest newSaddr newDaddr newSport newDport newLen newCd0 newCd1]
  rw [udp_final_map_ffff]
  unfold fullUdpCsum
  rw [csumFold16_zeroExtend]

/-! ## 5. RFC 8656 ChannelData Bounds & 4-Byte Length Conservation -/

/-- RFC 8656 §12 valid TURN ChannelData channel number (`0x4000..=0x7FFF`). -/
def isValidChannelNumber (ch : BitVec 16) : Bool :=
  channelMin ≤ ch && ch ≤ channelMax

/-- Validates ChannelData header bounds and exact UDP payload framing
    (`rtci-turn-ebpf/src/rewrite.rs:175-180`). -/
def channelDataHeaderValid (cdCh udpLen cdLen : BitVec 16) : Bool :=
  isValidChannelNumber cdCh &&
    udpLen.toNat == udpLenBytes + cdLenBytes + cdLen.toNat

/-- Client-to-peer length rewrite: strips the 4-byte ChannelData header, returning
    `(newIpTotLen, newUdpLen, payloadLen)`. -/
def rewriteLengthsC2P (ipTotLen udpLen cdCh cdLen : BitVec 16) :
    Option (BitVec 16 × BitVec 16 × BitVec 16) :=
  if channelDataHeaderValid cdCh udpLen cdLen && ipTotLen.toNat ≥ ipLenBytes + udpLen.toNat then
    some (ipTotLen - 4#16, udpLen - 4#16, cdLen)
  else
    none

/-- Peer-to-client length rewrite: prepends the 4-byte ChannelData header, returning
    `(newIpTotLen, newUdpLen, cdLen)`. -/
def rewriteLengthsP2C (ipTotLen udpLen cdCh : BitVec 16) :
    Option (BitVec 16 × BitVec 16 × BitVec 16) :=
  if isValidChannelNumber cdCh &&
     udpLen.toNat ≥ udpLenBytes &&
     ipTotLen.toNat ≥ ipLenBytes + udpLen.toNat &&
     ipTotLen.toNat ≤ 65531 &&
     udpLen.toNat ≤ 65531 then
    some (ipTotLen + 4#16, udpLen + 4#16, udpLen - 8#16)
  else
    none

/-- **Headline Theorem (RFC 8656 Channel Number Bounds & RFC 7983 Demux Disjointness):**
    `isValidChannelNumber ch = true` iff `0x4000 ≤ ch ≤ 0x7FFF`, equivalently the top two
    bits equal `0b01` (strictly disjoint from STUN `0b00` and RTP/RTCP `0b10`). -/
theorem channelNumber_valid_bounds (ch : BitVec 16) :
    (isValidChannelNumber ch = true ↔ (0x4000#16 ≤ ch ∧ ch ≤ 0x7FFF#16)) ∧
    (isValidChannelNumber ch = true ↔ ch >>> 14 = 1#16) := by
  constructor
  · simp only [isValidChannelNumber, channelMin, channelMax, Bool.and_eq_true, decide_eq_true_eq]
  · simp only [isValidChannelNumber, channelMin, channelMax]
    bv_decide

/-- Client-to-peer rewrite strictly reduces both IP `tot_len` and UDP `len` by 4 bytes
    without 16-bit underflow, and preserves the media payload length `cdLen`. -/
theorem rewriteLengthsC2P_reduces_by_four
    (ipTotLen udpLen cdCh cdLen newIp newUdp payloadLen : BitVec 16)
    (h : rewriteLengthsC2P ipTotLen udpLen cdCh cdLen = some (newIp, newUdp, payloadLen)) :
    newIp.toNat + 4 = ipTotLen.toNat ∧
    newUdp.toNat + 4 = udpLen.toNat ∧
    payloadLen = cdLen ∧
    newUdp.toNat = udpLenBytes + payloadLen.toNat := by
  unfold rewriteLengthsC2P at h
  split at h
  · rename_i hcond
    injection h with hpair
    injection hpair with hip hrest
    injection hrest with hudp hpay
    subst hip; subst hudp; subst hpay
    simp only [channelDataHeaderValid, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq,
      ipLenBytes, udpLenBytes, cdLenBytes] at hcond
    have h1 : udpLen.toNat = 8 + 4 + cdLen.toNat := hcond.1.2
    have h2 : ipTotLen.toNat ≥ 20 + udpLen.toNat := hcond.2
    have hip_lt : ipTotLen.toNat < 65536 := ipTotLen.isLt
    have hudp_lt : udpLen.toNat < 65536 := udpLen.isLt
    have hsub_ip : (ipTotLen - 4#16).toNat = ipTotLen.toNat - 4 := by
      rw [BitVec.toNat_sub]
      change (65536 - 4 + ipTotLen.toNat) % 65536 = ipTotLen.toNat - 4
      omega
    have hsub_udp : (udpLen - 4#16).toNat = udpLen.toNat - 4 := by
      rw [BitVec.toNat_sub]
      change (65536 - 4 + udpLen.toNat) % 65536 = udpLen.toNat - 4
      omega
    dsimp only [udpLenBytes]
    refine ⟨by omega, by omega, rfl, by omega⟩
  · cases h

/-- Peer-to-client rewrite strictly increases both IP `tot_len` and UDP `len` by 4 bytes
    without 16-bit overflow, and sets `cdLen` to the exact media payload length `udpLen - 8`. -/
theorem rewriteLengthsP2C_increases_by_four
    (ipTotLen udpLen cdCh newIp newUdp cdLen : BitVec 16)
    (h : rewriteLengthsP2C ipTotLen udpLen cdCh = some (newIp, newUdp, cdLen)) :
    newIp.toNat = ipTotLen.toNat + 4 ∧
    newUdp.toNat = udpLen.toNat + 4 ∧
    cdLen.toNat + udpLenBytes = udpLen.toNat ∧
    newUdp.toNat = udpLenBytes + cdLenBytes + cdLen.toNat := by
  unfold rewriteLengthsP2C at h
  split at h
  · rename_i hcond
    injection h with hpair
    injection hpair with hip hrest
    injection hrest with hudp hcd
    subst hip; subst hudp; subst hcd
    simp only [Bool.and_eq_true, decide_eq_true_eq, ipLenBytes, udpLenBytes, cdLenBytes] at hcond
    rcases hcond with ⟨⟨⟨⟨_, hudp_ge⟩, hip_ge⟩, hip_le⟩, hudp_le⟩
    have hadd_ip : (ipTotLen + 4#16).toNat = ipTotLen.toNat + 4 := by
      rw [BitVec.toNat_add]
      change (ipTotLen.toNat + 4) % 65536 = ipTotLen.toNat + 4
      omega
    have hadd_udp : (udpLen + 4#16).toNat = udpLen.toNat + 4 := by
      rw [BitVec.toNat_add]
      change (udpLen.toNat + 4) % 65536 = udpLen.toNat + 4
      omega
    have hsub_cd : (udpLen - 8#16).toNat = udpLen.toNat - 8 := by
      rw [BitVec.toNat_sub]
      change (65536 - 8 + udpLen.toNat) % 65536 = udpLen.toNat - 8
      omega
    simp only [udpLenBytes, cdLenBytes]
    refine ⟨by omega, by omega, by omega, by omega⟩
  · cases h

/-- **Headline Theorem (C2P -> P2C Round-Trip Length Conservation):**
    Stripping a 4-byte ChannelData header (`rewriteLengthsC2P`) and re-adding it
    (`rewriteLengthsP2C`) restores the exact original IP length, UDP length, and
    payload length. -/
theorem rewriteLengths_c2p_p2c_roundtrip
    (ipTotLen udpLen cdCh cdLen newIp newUdp payloadLen : BitVec 16)
    (h : rewriteLengthsC2P ipTotLen udpLen cdCh cdLen = some (newIp, newUdp, payloadLen)) :
    rewriteLengthsP2C newIp newUdp cdCh = some (ipTotLen, udpLen, cdLen) := by
  have hred := rewriteLengthsC2P_reduces_by_four ipTotLen udpLen cdCh cdLen newIp newUdp payloadLen h
  unfold rewriteLengthsC2P at h
  split at h
  · rename_i hcond
    injection h with hpair
    injection hpair with hip hrest
    injection hrest with hudp hpay
    subst hip; subst hudp; subst hpay
    simp only [channelDataHeaderValid, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq,
      ipLenBytes, udpLenBytes, cdLenBytes] at hcond
    have hch : isValidChannelNumber cdCh = true := hcond.1.1
    have hip_lt : ipTotLen.toNat < 65536 := ipTotLen.isLt
    have hudp_lt : udpLen.toNat < 65536 := udpLen.isLt
    unfold rewriteLengthsP2C
    have hp2c_cond :
        (isValidChannelNumber cdCh &&
          (udpLen - 4#16).toNat ≥ udpLenBytes &&
          (ipTotLen - 4#16).toNat ≥ ipLenBytes + (udpLen - 4#16).toNat &&
          (ipTotLen - 4#16).toNat ≤ 65531 &&
          (udpLen - 4#16).toNat ≤ 65531) = true := by
      simp only [hch, Bool.true_and, Bool.and_eq_true, decide_eq_true_eq, ipLenBytes, udpLenBytes]
      omega
    rw [hp2c_cond]
    simp only [↓reduceIte, Option.some.injEq, Prod.mk.injEq]
    refine ⟨?_, ?_, ?_⟩
    · apply BitVec.eq_of_toNat_eq
      rw [BitVec.toNat_add]
      change ((ipTotLen - 4#16).toNat + 4) % 65536 = ipTotLen.toNat
      omega
    · apply BitVec.eq_of_toNat_eq
      rw [BitVec.toNat_add]
      change ((udpLen - 4#16).toNat + 4) % 65536 = udpLen.toNat
      omega
    · apply BitVec.eq_of_toNat_eq
      rw [BitVec.toNat_sub]
      change (65536 - 8 + (udpLen - 4#16).toNat) % 65536 = cdLen.toNat
      have := cdLen.isLt
      omega
  · cases h

/-- **Headline Theorem (P2C -> C2P Round-Trip Length Conservation):**
    Prepending a 4-byte ChannelData header (`rewriteLengthsP2C`) and stripping it
    (`rewriteLengthsC2P`) restores the exact original IP length, UDP length, and
    payload length. -/
theorem rewriteLengths_p2c_c2p_roundtrip
    (ipTotLen udpLen cdCh newIp newUdp cdLen : BitVec 16)
    (h : rewriteLengthsP2C ipTotLen udpLen cdCh = some (newIp, newUdp, cdLen)) :
    rewriteLengthsC2P newIp newUdp cdCh cdLen = some (ipTotLen, udpLen, cdLen) := by
  have hinc := rewriteLengthsP2C_increases_by_four ipTotLen udpLen cdCh newIp newUdp cdLen h
  unfold rewriteLengthsP2C at h
  split at h
  · rename_i hcond
    injection h with hpair
    injection hpair with hip hrest
    injection hrest with hudp hcd
    subst hip; subst hudp; subst hcd
    simp only [Bool.and_eq_true, decide_eq_true_eq, ipLenBytes, udpLenBytes] at hcond
    rcases hcond with ⟨⟨⟨⟨hch, hudp_ge⟩, hip_ge⟩, hip_le⟩, hudp_le⟩
    unfold rewriteLengthsC2P
    have hc2p_cond :
        (channelDataHeaderValid cdCh (udpLen + 4#16) (udpLen - 8#16) &&
          (ipTotLen + 4#16).toNat ≥ ipLenBytes + (udpLen + 4#16).toNat) = true := by
      simp only [channelDataHeaderValid, hch, Bool.true_and, Bool.and_eq_true,
        beq_iff_eq, decide_eq_true_eq, ipLenBytes, udpLenBytes, cdLenBytes] at hinc ⊢
      omega
    rw [hc2p_cond]
    simp only [↓reduceIte, Option.some.injEq, Prod.mk.injEq, and_true]
    refine ⟨?_, ?_⟩
    · apply BitVec.eq_of_toNat_eq
      rw [BitVec.toNat_sub]
      change (65536 - 4 + (ipTotLen + 4#16).toNat) % 65536 = ipTotLen.toNat
      omega
    · apply BitVec.eq_of_toNat_eq
      rw [BitVec.toNat_sub]
      change (65536 - 4 + (udpLen + 4#16).toNat) % 65536 = udpLen.toNat
      omega
  · cases h

end RtciFormal.TurnEbpf
