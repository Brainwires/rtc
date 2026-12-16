import Std.Tactic.BVDecide

/-!
# Formal Verification of `rtci-sframe` (RFC 9605)

Machine-checked Lean 4 proofs (zero `sorry`) of the wire-format and anti-replay
security invariants implemented in `rtci-sframe/src/header.rs` and
`rtci-sframe/src/replay.rs`:

1. **RFC 9605 §4.3 Header Encode/Decode Bijectivity & Canonicality**:
   - Length bound: every encoded header is between `1` and `17` bytes.
   - Round-trip soundness: `decode (encode h ++ suffix) = .ok (h, (encode h).length)`
     for every 64-bit `(kid, ctr)` and arbitrary trailing AEAD ciphertext `suffix`.
   - Canonical non-malleability: if `decode bytes = .ok (h, len)`, then
     `bytes.take len = encode h` (no two distinct wire encodings ever decode to the
     same header under strict `decode`, preventing AAD malleability).
2. **RFC 9605 §9.3 Sliding-Window Anti-Replay Soundness**:
   - Well-formedness preservation across `accept`.
   - **No-replay theorem**: once a counter `ctr` is accepted, for EVERY arbitrary
     trace of future `accept` calls, `isFresh` can NEVER return `true` for `ctr` again.
   - Freshness completeness: any counter strictly above `top` is always fresh.
-/

namespace RtciFormal.Sframe

/-! ## 1. RFC 9605 §4.3 Header Codec (`rtci-sframe/src/header.rs`) -/

def maxU64 : Nat := 1 <<< 64

structure Header where
  kid : Nat
  ctr : Nat
  deriving DecidableEq, Repr

def Header.valid (h : Header) : Prop :=
  h.kid < maxU64 ∧ h.ctr < maxU64

/-- Number of extension bytes after the config byte (`rtci-sframe/src/header.rs:32-38`).
    `0` for values `< 8`; otherwise the shortest big-endian byte width `1..=8`. -/
def extensionLen (v : Nat) : Nat :=
  if v < 8 then 0
  else if v < 256 then 1
  else if v < 65536 then 2
  else if v < 16777216 then 3
  else if v < 4294967296 then 4
  else if v < 1099511627776 then 5
  else if v < 281474976710656 then 6
  else if v < 72057594037927936 then 7
  else 8

theorem extensionLen_le_8 (v : Nat) : extensionLen v ≤ 8 := by
  unfold extensionLen
  repeat (split <;> try omega)

theorem extensionLen_zero_iff (v : Nat) : extensionLen v = 0 ↔ v < 8 := by
  unfold extensionLen
  repeat (split <;> try omega)

theorem extensionLen_upper_bound (v : Nat) (hv : v < maxU64) :
    v < 256 ^ (extensionLen v) ∨ v < 8 := by
  unfold extensionLen maxU64 at *
  by_cases h0 : v < 8
  · exact Or.inr h0
  · simp only [h0, ↓reduceIte]
    by_cases h1 : v < 256
    · left; rw [if_pos h1]; omega
    · rw [if_neg h1]
      by_cases h2 : v < 65536
      · left; rw [if_pos h2]; omega
      · rw [if_neg h2]
        by_cases h3 : v < 16777216
        · left; rw [if_pos h3]; omega
        · rw [if_neg h3]
          by_cases h4 : v < 4294967296
          · left; rw [if_pos h4]; omega
          · rw [if_neg h4]
            by_cases h5 : v < 1099511627776
            · left; rw [if_pos h5]; omega
            · rw [if_neg h5]
              by_cases h6 : v < 281474976710656
              · left; rw [if_pos h6]; omega
              · rw [if_neg h6]
                by_cases h7 : v < 72057594037927936
                · left; rw [if_pos h7]; omega
                · left; rw [if_neg h7]; omega

/-- Config-byte nibble: value itself below 8, else `0x08 | (len - 1)`. -/
def nibble (v : Nat) : UInt8 :=
  if v < 8 then
    UInt8.ofNat v
  else
    UInt8.ofNat (8 + (extensionLen v - 1))

/-- Encode `v` in big-endian using exactly `len` bytes. -/
def encodeBE (len : Nat) (v : Nat) : List UInt8 :=
  match len with
  | 0 => []
  | n + 1 => encodeBE n (v / 256) ++ [UInt8.ofNat (v % 256)]

/-- Decode big-endian byte list into a natural number. -/
def decodeBE : List UInt8 → Nat
  | [] => 0
  | b :: bs => decodeBEGo (b.toNat) bs
where
  decodeBEGo (acc : Nat) : List UInt8 → Nat
    | [] => acc
    | b :: bs => decodeBEGo (acc * 256 + b.toNat) bs

private theorem decodeBEGo_append (acc : Nat) (xs ys : List UInt8) :
    decodeBE.decodeBEGo acc (xs ++ ys) =
      decodeBE.decodeBEGo (decodeBE.decodeBEGo acc xs) ys := by
  induction xs generalizing acc with
  | nil => rfl
  | cons b bs ih =>
      simp only [List.cons_append, decodeBE.decodeBEGo]
      exact ih (acc * 256 + b.toNat)

theorem decodeBE_append_singleton (xs : List UInt8) (b : UInt8) :
    decodeBE (xs ++ [b]) = decodeBE xs * 256 + b.toNat := by
  cases xs with
  | nil => simp [decodeBE, decodeBE.decodeBEGo]
  | cons x xs' =>
      simp only [List.cons_append, decodeBE, decodeBE.decodeBEGo]
      rw [decodeBEGo_append]
      simp [decodeBE.decodeBEGo]

theorem encodeBE_length (len v : Nat) : (encodeBE len v).length = len := by
  induction len generalizing v with
  | zero => rfl
  | succ n ih =>
      simp [encodeBE, ih]

private theorem uint8_ofNat_toNat (n : Nat) (hn : n < 256) : (UInt8.ofNat n).toNat = n := by
  change n % 256 = n
  exact Nat.mod_eq_of_lt hn

theorem decodeBE_encodeBE (len v : Nat) (hv : v < 256 ^ len) :
    decodeBE (encodeBE len v) = v := by
  induction len generalizing v with
  | zero =>
      simp only [Nat.pow_zero] at hv
      simp [encodeBE, decodeBE]
      omega
  | succ n ih =>
      simp only [encodeBE]
      rw [decodeBE_append_singleton]
      have hdiv : v / 256 < 256 ^ n := by
        rw [Nat.pow_succ, Nat.mul_comm] at hv
        exact Nat.div_lt_of_lt_mul hv
      rw [ih (v / 256) hdiv]
      rw [uint8_ofNat_toNat (v % 256) (Nat.mod_lt v (by decide))]
      omega

private theorem list_snoc_decomp {α : Type} : ∀ (bs : List α), bs ≠ [] → ∃ xs b, bs = xs ++ [b]
  | [], h => absurd rfl h
  | [b], _ => ⟨[], b, rfl⟩
  | a :: c :: rest, _ => by
      have ⟨xs, b, h⟩ := list_snoc_decomp (c :: rest) (by intro h; cases h)
      exact ⟨a :: xs, b, by rw [h]; rfl⟩

private theorem encodeBE_decodeBE_len : ∀ (n : Nat) (bs : List UInt8),
    bs.length = n → encodeBE n (decodeBE bs) = bs
  | 0, [], _ => rfl
  | n + 1, bs, hlen => by
      have hne : bs ≠ [] := by intro h; subst h; simp at hlen
      rcases list_snoc_decomp bs hne with ⟨xs, b, hsplit⟩
      have hxlen : xs.length = n := by
        have := congrArg List.length hsplit
        simp only [List.length_append, List.length_singleton] at this
        omega
      rw [hsplit, decodeBE_append_singleton]
      simp only [encodeBE]
      have hb : b.toNat < 256 := b.toNat_lt
      have hdiv : (decodeBE xs * 256 + b.toNat) / 256 = decodeBE xs := by omega
      have hmod : (decodeBE xs * 256 + b.toNat) % 256 = b.toNat := by omega
      rw [hdiv, hmod, encodeBE_decodeBE_len n xs hxlen, UInt8.ofNat_toNat]

theorem encodeBE_decodeBE (bs : List UInt8) :
    encodeBE bs.length (decodeBE bs) = bs :=
  encodeBE_decodeBE_len bs.length bs rfl

/-- Minimal wire encoding of an SFrame header (`rtci-sframe/src/header.rs:64-72`). -/
def encodeHeader (h : Header) : List UInt8 :=
  let kl := extensionLen h.kid
  let cl := extensionLen h.ctr
  let cfg : UInt8 := (nibble h.kid <<< 4) ||| nibble h.ctr
  cfg :: (encodeBE kl h.kid ++ encodeBE cl h.ctr)

theorem encodeHeader_length (h : Header) :
    (encodeHeader h).length = 1 + extensionLen h.kid + extensionLen h.ctr := by
  simp only [encodeHeader, List.length_cons, List.length_append, encodeBE_length]
  omega

/-- **Length Bound Theorem (RFC 9605 §4.3)**: every encoded header is 1 to 17 bytes. -/
theorem encodeHeader_length_bounds (h : Header) :
    1 ≤ (encodeHeader h).length ∧ (encodeHeader h).length ≤ 17 := by
  rw [encodeHeader_length]
  have hk := extensionLen_le_8 h.kid
  have hc := extensionLen_le_8 h.ctr
  omega

inductive DecodeError where
  | truncatedHeader
  | nonMinimalHeader
  deriving DecidableEq, Repr

/-- Parse one KID or CTR field (`rtci-sframe/src/header.rs:121-132`). -/
def decodeField (extended : Bool) (bits : Nat) (rest : List UInt8) :
    Except DecodeError (Nat × Nat) :=
  if !extended then
    .ok (bits, 0)
  else
    let len := bits + 1
    if rest.length < len then
      .error .truncatedHeader
    else
      .ok (decodeBE (rest.take len), len)

/-- Strict RFC 9605 §4.3 decoder (`rtci-sframe/src/header.rs:88-116`). -/
def decodeHeader (data : List UInt8) : Except DecodeError (Header × Nat) :=
  match data with
  | [] => .error .truncatedHeader
  | cfg :: rest =>
      let c := cfg.toNat
      let extKid := c / 128 == 1
      let kidBits := (c / 16) % 8
      let extCtr := (c / 8) % 2 == 1
      let ctrBits := c % 8
      match decodeField extKid kidBits rest with
      | .error e => .error e
      | .ok (kid, kidLen) =>
          match decodeField extCtr ctrBits (rest.drop kidLen) with
          | .error e => .error e
          | .ok (ctr, ctrLen) =>
              if extensionLen kid == kidLen && extensionLen ctr == ctrLen then
                .ok ({ kid, ctr }, 1 + kidLen + ctrLen)
              else
                .error .nonMinimalHeader

private theorem nibble_toNat (v : Nat) :
    (nibble v).toNat = if v < 8 then v else 8 + (extensionLen v - 1) := by
  unfold nibble
  have hle := extensionLen_le_8 v
  by_cases h : v < 8
  · simp only [h, ↓reduceIte]
    exact uint8_ofNat_toNat v (by omega)
  · simp only [h, ↓reduceIte]
    exact uint8_ofNat_toNat (8 + (extensionLen v - 1)) (by omega)

private theorem bv8_shift4_or (a b : BitVec 8) (ha : a < 16#8) (hb : b < 16#8) :
    (a <<< 4#8) ||| b = a * 16#8 + b := by
  bv_decide

private theorem cfg_byte_decomp (a b : UInt8) (ha : a.toNat < 16) (hb : b.toNat < 16) :
    (((a <<< 4) ||| b).toNat) = a.toNat * 16 + b.toNat := by
  have ha8 : a.toBitVec < 16#8 := by
    show a.toBitVec.toNat < (16#8).toNat
    exact ha
  have hb8 : b.toBitVec < 16#8 := by
    show b.toBitVec.toNat < (16#8).toNat
    exact hb
  have hsh : ((a <<< 4) ||| b).toBitVec = (a.toBitVec <<< 4#8) ||| b.toBitVec := rfl
  have heq : ((a <<< 4) ||| b).toBitVec = a.toBitVec * 16#8 + b.toBitVec := by
    rw [hsh]
    exact bv8_shift4_or a.toBitVec b.toBitVec ha8 hb8
  change ((a <<< 4) ||| b).toBitVec.toNat = a.toBitVec.toNat * 16 + b.toBitVec.toNat
  rw [heq, BitVec.toNat_add, BitVec.toNat_mul]
  change (a.toNat * 16 % 256 + b.toNat) % 256 = a.toNat * 16 + b.toNat
  omega

private theorem nibble_lt_16 (v : Nat) : (nibble v).toNat < 16 := by
  rw [nibble_toNat]
  have hle := extensionLen_le_8 v
  by_cases h : v < 8
  · simp only [h, ↓reduceIte]; omega
  · simp only [h, ↓reduceIte]; omega

private theorem decodeField_encodeField (v : Nat) (hv : v < maxU64) (suffix : List UInt8) :
    let nib := (nibble v).toNat
    decodeField (nib / 8 == 1) (nib % 8) (encodeBE (extensionLen v) v ++ suffix) =
      .ok (v, extensionLen v) := by
  dsimp only
  rw [nibble_toNat]
  by_cases hlt : v < 8
  · have hlen : extensionLen v = 0 := (extensionLen_zero_iff v).mpr hlt
    have hdiv : v / 8 = 0 := Nat.div_eq_of_lt hlt
    have hmod : v % 8 = v := Nat.mod_eq_of_lt hlt
    simp [hlt, hlen, hdiv, hmod, decodeField]
  · have hpos : 1 ≤ extensionLen v := by
      by_cases h0 : extensionLen v = 0
      · exact absurd ((extensionLen_zero_iff v).mp h0) hlt
      · omega
    have hle : extensionLen v ≤ 8 := extensionLen_le_8 v
    have hdiv : (8 + (extensionLen v - 1)) / 8 = 1 := by omega
    have hmod : (8 + (extensionLen v - 1)) % 8 = extensionLen v - 1 := by omega
    have hpow : v < 256 ^ (extensionLen v) := by
      rcases extensionLen_upper_bound v hv with h1 | h2
      · exact h1
      · exact absurd h2 hlt
    have htake : (encodeBE (extensionLen v) v ++ suffix).take (extensionLen v) =
        encodeBE (extensionLen v) v := by
      rw [List.take_left' (encodeBE_length _ _)]
    have hlenge : ¬ (encodeBE (extensionLen v) v ++ suffix).length < extensionLen v := by
      rw [List.length_append, encodeBE_length]
      omega
    simp only [hlt, ↓reduceIte, hdiv, hmod, beq_self_eq_true, decodeField, Bool.not_true,
      Bool.false_eq_true, show extensionLen v - 1 + 1 = extensionLen v by omega,
      hlenge, htake, decodeBE_encodeBE _ _ hpow]

/-- **Header Round-Trip Theorem (RFC 9605 §4.3)**:
    Decoding any encoded valid 64-bit `(kid, ctr)` header followed by arbitrary AEAD
    ciphertext `suffix` recovers the exact header and its encoded byte length. -/
theorem decodeHeader_encodeHeader (h : Header) (hvalid : h.valid) (suffix : List UInt8) :
    decodeHeader (encodeHeader h ++ suffix) = .ok (h, (encodeHeader h).length) := by
  rcases hvalid with ⟨hk, hc⟩
  unfold encodeHeader
  simp only [List.cons_append, List.append_assoc, decodeHeader]
  have hcfg := cfg_byte_decomp (nibble h.kid) (nibble h.ctr) (nibble_lt_16 h.kid) (nibble_lt_16 h.ctr)
  have hnk := nibble_lt_16 h.kid
  have hnc := nibble_lt_16 h.ctr
  rw [hcfg]
  have hextK : ((nibble h.kid).toNat * 16 + (nibble h.ctr).toNat) / 128 = (nibble h.kid).toNat / 8 := by omega
  have hbitK : (((nibble h.kid).toNat * 16 + (nibble h.ctr).toNat) / 16) % 8 = (nibble h.kid).toNat % 8 := by omega
  have hextC : (((nibble h.kid).toNat * 16 + (nibble h.ctr).toNat) / 8) % 2 = (nibble h.ctr).toNat / 8 := by omega
  have hbitC : ((nibble h.kid).toNat * 16 + (nibble h.ctr).toNat) % 8 = (nibble h.ctr).toNat % 8 := by omega
  rw [hextK, hbitK, hextC, hbitC]
  have hfk := decodeField_encodeField h.kid hk (encodeBE (extensionLen h.ctr) h.ctr ++ suffix)
  dsimp only at hfk
  rw [hfk]
  dsimp only
  have hdrop :
      (encodeBE (extensionLen h.kid) h.kid ++ (encodeBE (extensionLen h.ctr) h.ctr ++ suffix)).drop
        (extensionLen h.kid) = encodeBE (extensionLen h.ctr) h.ctr ++ suffix := by
    rw [List.drop_left' (encodeBE_length _ _)]
  rw [hdrop]
  have hfc := decodeField_encodeField h.ctr hc suffix
  dsimp only at hfc
  rw [hfc]
  dsimp only
  simp only [beq_self_eq_true, Bool.and_self, ↓reduceIte, List.length_cons, List.length_append,
    encodeBE_length]
  congr 1
  congr 1
  omega

/-- **Canonical Non-Malleability Theorem (RFC 9605 §4.3)**:
    If strict `decodeHeader` accepts a byte slice returning `(h, len)`, then the
    consumed `len` bytes are byte-for-byte equal to `encodeHeader h`.
    No two distinct byte prefixes can ever decode to the same `(kid, ctr)`. -/
theorem decodeHeader_canonical (data : List UInt8) (h : Header) (len : Nat)
    (hdec : decodeHeader data = .ok (h, len)) :
    data.take len = encodeHeader h := by
  cases data with
  | nil => simp [decodeHeader] at hdec
  | cons cfg rest =>
      unfold decodeHeader at hdec
      dsimp only at hdec
      let c := cfg.toNat
      let extKid := c / 128 == 1
      let kidBits := (c / 16) % 8
      let extCtr := (c / 8) % 2 == 1
      let ctrBits := c % 8
      change (match decodeField extKid kidBits rest with
        | Except.error e => Except.error e
        | Except.ok (kid, kidLen) =>
            match decodeField extCtr ctrBits (rest.drop kidLen) with
            | Except.error e => Except.error e
            | Except.ok (ctr, ctrLen) =>
                if extensionLen kid == kidLen && extensionLen ctr == ctrLen then
                  Except.ok ({ kid, ctr }, 1 + kidLen + ctrLen)
                else
                  Except.error DecodeError.nonMinimalHeader) = Except.ok (h, len) at hdec
      cases hfk : decodeField extKid kidBits rest with
      | error e => rw [hfk] at hdec; cases hdec
      | ok p1 =>
          rcases p1 with ⟨kid, kidLen⟩
          rw [hfk] at hdec
          dsimp only at hdec
          cases hfc : decodeField extCtr ctrBits (rest.drop kidLen) with
          | error e => rw [hfc] at hdec; cases hdec
          | ok p2 =>
              rcases p2 with ⟨ctr, ctrLen⟩
              rw [hfc] at hdec
              dsimp only at hdec
              by_cases hmin : (extensionLen kid == kidLen && extensionLen ctr == ctrLen) = true
              · simp only [hmin, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at hdec
                rcases hdec with ⟨rfl, rfl⟩
                have hminK : extensionLen kid = kidLen := by
                  have := (Bool.and_eq_true _ _).mp hmin
                  exact eq_of_beq this.1
                have hminC : extensionLen ctr = ctrLen := by
                  have := (Bool.and_eq_true _ _).mp hmin
                  exact eq_of_beq this.2
                have hkidSpec : rest.take kidLen = encodeBE kidLen kid ∧
                    (nibble kid).toNat = c / 16 := by
                  unfold decodeField at hfk
                  cases hexK : extKid with
                  | false =>
                      simp only [hexK, Bool.not_false, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at hfk
                      rcases hfk with ⟨rfl, rfl⟩
                      have hlt8 : kidBits < 8 := Nat.mod_lt _ (by decide)
                      have hcLo : c / 128 = 0 := by
                        have hcLt : c < 256 := cfg.toNat_lt
                        have : ¬ (c / 128 = 1) := by
                          intro h1; simp [extKid, h1] at hexK
                        omega
                      refine ⟨by simp [encodeBE], ?_⟩
                      rw [nibble_toNat]; simp only [hlt8, ↓reduceIte, kidBits]; omega
                  | true =>
                      simp only [hexK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hfk
                      split at hfk
                      · cases hfk
                      · rename_i hge
                        simp only [Except.ok.injEq, Prod.mk.injEq] at hfk
                        rcases hfk with ⟨rfl, rfl⟩
                        have htlen : (rest.take (kidBits + 1)).length = kidBits + 1 := by
                          rw [List.length_take]; omega
                        have hnotlt8 : ¬ decodeBE (rest.take (kidBits + 1)) < 8 := by
                          intro h8
                          have := (extensionLen_zero_iff _).mpr h8
                          omega
                        have hcHi : c / 128 = 1 := by
                          have : (c / 128 == 1) = true := hexK
                          exact eq_of_beq this
                        refine ⟨?_, ?_⟩
                        · have hinv := (encodeBE_decodeBE (rest.take (kidBits + 1))).symm
                          rw [htlen] at hinv
                          exact hinv
                        · rw [nibble_toNat]
                          simp only [hnotlt8, ↓reduceIte, hminK]
                          have hcLt : c < 256 := cfg.toNat_lt
                          simp only [kidBits]; omega
                have hctrSpec : (rest.drop kidLen).take ctrLen = encodeBE ctrLen ctr ∧
                    (nibble ctr).toNat = c % 16 := by
                  unfold decodeField at hfc
                  cases hexC : extCtr with
                  | false =>
                      simp only [hexC, Bool.not_false, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at hfc
                      rcases hfc with ⟨rfl, rfl⟩
                      have hlt8 : ctrBits < 8 := Nat.mod_lt _ (by decide)
                      have hcLo : (c / 8) % 2 = 0 := by
                        have : ¬ ((c / 8) % 2 = 1) := by
                          intro h1; simp [extCtr, h1] at hexC
                        omega
                      refine ⟨by simp [encodeBE], ?_⟩
                      rw [nibble_toNat]; simp only [hlt8, ↓reduceIte, ctrBits]; omega
                  | true =>
                      simp only [hexC, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hfc
                      split at hfc
                      · cases hfc
                      · rename_i hge
                        simp only [Except.ok.injEq, Prod.mk.injEq] at hfc
                        rcases hfc with ⟨rfl, rfl⟩
                        have htlen : ((rest.drop kidLen).take (ctrBits + 1)).length = ctrBits + 1 := by
                          rw [List.length_take]; omega
                        have hnotlt8 : ¬ decodeBE ((rest.drop kidLen).take (ctrBits + 1)) < 8 := by
                          intro h8
                          have := (extensionLen_zero_iff _).mpr h8
                          omega
                        have hcHi : (c / 8) % 2 = 1 := by
                          have : ((c / 8) % 2 == 1) = true := hexC
                          exact eq_of_beq this
                        refine ⟨?_, ?_⟩
                        · have hinv := (encodeBE_decodeBE ((rest.drop kidLen).take (ctrBits + 1))).symm
                          rw [htlen] at hinv
                          exact hinv
                        · rw [nibble_toNat]
                          simp only [hnotlt8, ↓reduceIte, hminC]
                          simp only [ctrBits]; omega
                have hcfgEq : cfg = ((nibble kid <<< 4) ||| nibble ctr) := by
                  apply UInt8.eq_of_toBitVec_eq
                  apply BitVec.eq_of_toNat_eq
                  change cfg.toNat = ((nibble kid <<< 4) ||| nibble ctr).toNat
                  rw [cfg_byte_decomp (nibble kid) (nibble ctr) (nibble_lt_16 kid) (nibble_lt_16 ctr)]
                  rw [hkidSpec.2, hctrSpec.2]
                  change c = c / 16 * 16 + c % 16
                  omega
                have htakeSum : rest.take (kidLen + ctrLen) =
                    rest.take kidLen ++ (rest.drop kidLen).take ctrLen := by
                  rw [List.take_add]
                have hlenEq : 1 + kidLen + ctrLen = (kidLen + ctrLen) + 1 := by omega
                rw [hlenEq, List.take_succ_cons, htakeSum, hkidSpec.1, hctrSpec.1]
                unfold encodeHeader
                rw [hminK, hminC, ← hcfgEq]
              · simp [hmin] at hdec

theorem decodeHeader_rejects_empty : decodeHeader [] = .error .truncatedHeader := rfl

/-! ## 2. RFC 9605 §9.3 Sliding-Window Anti-Replay (`rtci-sframe/src/replay.rs`) -/

/-- Exact specification of `ReplayWindow` (`rtci-sframe/src/replay.rs:13-75`).
    `size` is the window width in counters (multiple of 64 in `64..=65536`).
    `seen` is the bitmap of accepted counters within `(top - size, top]`. -/
structure ReplayWindow where
  size    : Nat
  hsize   : 0 < size
  started : Bool
  top     : Nat
  seen    : Nat → Bool

def ReplayWindow.empty (size : Nat) (hsize : 0 < size) : ReplayWindow :=
  { size, hsize, started := false, top := 0, seen := fun _ => false }

def ReplayWindow.isFresh (w : ReplayWindow) (ctr : Nat) : Bool :=
  if !w.started || ctr > w.top then
    true
  else if w.top - ctr ≥ w.size then
    false
  else
    !w.seen ctr

def ReplayWindow.accept (w : ReplayWindow) (ctr : Nat) : ReplayWindow :=
  if !w.started then
    { w with started := true, top := ctr, seen := fun k => k == ctr }
  else if ctr > w.top then
    let nextSeen := fun k =>
      if k == ctr then true
      else if ctr - w.top ≥ w.size then false
      else if ctr - k ≥ w.size then false
      else w.seen k
    { w with top := ctr, seen := nextSeen }
  else if w.top - ctr < w.size then
    { w with seen := fun k => if k == ctr then true else w.seen k }
  else
    w

/-- Invariant: `seen k = true` only for counters inside the active window `(top - size, top]`. -/
def ReplayWindow.wf (w : ReplayWindow) : Prop :=
  ∀ k, w.seen k = true → w.started = true ∧ k ≤ w.top ∧ w.top < k + w.size

theorem ReplayWindow.wf_empty (size : Nat) (hsize : 0 < size) :
    (ReplayWindow.empty size hsize).wf := by
  intro k hk
  simp [ReplayWindow.empty] at hk

theorem ReplayWindow.wf_accept (w : ReplayWindow) (ctr : Nat) (hwf : w.wf) :
    (w.accept ctr).wf := by
  intro k hk
  unfold ReplayWindow.accept at hk ⊢
  have hsz := w.hsize
  by_cases hst : w.started = false
  · simp only [hst, Bool.not_false, ↓reduceIte] at hk ⊢
    have hkeq : k = ctr := eq_of_beq hk
    subst hkeq
    exact ⟨trivial, Nat.le_refl _, by omega⟩
  · have hstT : w.started = true := by cases h : w.started <;> simp_all
    by_cases hgt : ctr > w.top
    · simp only [hstT, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hgt] at hk ⊢
      by_cases hkeq : k = ctr
      · subst hkeq; exact ⟨trivial, Nat.le_refl _, by omega⟩
      · have hne : (k == ctr) = false := beq_false_of_ne hkeq
        simp only [hne, Bool.false_eq_true, ↓reduceIte] at hk
        split at hk
        · cases hk
        · split at hk
          · cases hk
          · have ⟨_, hle, _⟩ := hwf k hk
            exact ⟨trivial, by omega, by omega⟩
    · by_cases hwin : w.top - ctr < w.size
      · simp only [hstT, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hgt, hwin] at hk ⊢
        by_cases hkeq : k = ctr
        · subst hkeq
          exact ⟨trivial, by omega, by omega⟩
        · have hne : (k == ctr) = false := beq_false_of_ne hkeq
          simp only [hne, Bool.false_eq_true, ↓reduceIte] at hk
          have ⟨_, hle, hlt⟩ := hwf k hk
          exact ⟨trivial, hle, hlt⟩
      · simp only [hstT, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hgt, hwin] at hk ⊢
        have ⟨_, hle, hlt⟩ := hwf k hk
        exact ⟨trivial, hle, hlt⟩

/-- Monotonicity of `not fresh`: once a counter is rejected as non-fresh (already seen or
    below the window), no subsequent `accept` of any counter `ctr'` can ever make it fresh again. -/
theorem ReplayWindow.not_fresh_preserved (w : ReplayWindow) (ctr ctr' : Nat)
    (hnot : w.isFresh ctr = false) :
    (w.accept ctr').isFresh ctr = false := by
  have hst : w.started = true := by
    unfold ReplayWindow.isFresh at hnot
    cases hs : w.started
    · simp [hs] at hnot
    · rfl
  have hle : ctr ≤ w.top := by
    unfold ReplayWindow.isFresh at hnot
    rw [hst] at hnot
    by_cases hgt : ctr > w.top
    · simp [hgt] at hnot
    · omega
  unfold ReplayWindow.accept ReplayWindow.isFresh
  rw [hst]
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  by_cases hgt' : ctr' > w.top
  · simp only [hgt', ↓reduceIte, Bool.not_true, Bool.false_eq_true]
    have hnotgt : ¬ ctr > ctr' := by omega
    simp only [hnotgt, decide_false, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
    by_cases hfar : ctr' - ctr ≥ w.size
    · simp [hfar]
    · simp only [hfar, ↓reduceIte]
      have hfar' : ¬ ctr' - w.top ≥ w.size := by omega
      have hne : (ctr == ctr') = false := beq_false_of_ne (by omega)
      have hwin : ¬ w.top - ctr ≥ w.size := by omega
      unfold ReplayWindow.isFresh at hnot
      rw [hst] at hnot
      have hnotgt0 : ¬ ctr > w.top := by omega
      simp only [Bool.not_true, hnotgt0, decide_false, Bool.or_self, Bool.false_eq_true,
        ↓reduceIte, hwin, Bool.not_eq_false'] at hnot
      simp [hne, hfar', hfar, hnot]
  · by_cases hwin' : w.top - ctr' < w.size
    · simp only [hgt', hwin', ↓reduceIte, Bool.not_true, Bool.false_eq_true]
      have hnotgt0 : ¬ ctr > w.top := by omega
      simp only [hnotgt0, decide_false, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
      by_cases hfar : w.top - ctr ≥ w.size
      · simp [hfar]
      · simp only [hfar, ↓reduceIte]
        unfold ReplayWindow.isFresh at hnot
        rw [hst] at hnot
        simp only [Bool.not_true, hnotgt0, decide_false, Bool.or_self, Bool.false_eq_true,
          ↓reduceIte, hfar, Bool.not_eq_false'] at hnot
        by_cases hkeq : (ctr == ctr') = true <;> simp [hkeq, hnot]
    · simp only [hgt', hwin', ↓reduceIte]
      exact hnot

/-- Immediately after accepting `ctr`, `isFresh` returns `false`. -/
theorem ReplayWindow.not_fresh_after_accept (w : ReplayWindow) (ctr : Nat) :
    (w.accept ctr).isFresh ctr = false := by
  unfold ReplayWindow.accept ReplayWindow.isFresh
  have hsz := w.hsize
  by_cases hst : w.started = false
  · simp [hst, Nat.sub_self, Nat.not_le.mpr hsz]
  · have hstT : w.started = true := by cases h : w.started <;> simp_all
    by_cases hgt : ctr > w.top
    · simp [hstT, hgt, Nat.sub_self, Nat.not_le.mpr hsz]
    · by_cases hwin : w.top - ctr < w.size
      · have hnotfar : ¬ w.top - ctr ≥ w.size := by omega
        simp [hstT, hgt, hwin, hnotfar]
      · have hfar : w.top - ctr ≥ w.size := by omega
        simp [hstT, hgt, hwin, hfar]

def ReplayWindow.acceptAll (w : ReplayWindow) : List Nat → ReplayWindow
  | [] => w
  | c :: cs => (w.accept c).acceptAll cs

/-- **Anti-Replay Soundness Theorem (RFC 9605 §9.3)**:
    Once counter `ctr` has been accepted, for EVERY arbitrary sequence of future
    accepted counters `trace`, `isFresh` is `false` FOREVER. -/
theorem ReplayWindow.no_replay_ever (w : ReplayWindow) (ctr : Nat) (trace : List Nat) :
    ((w.accept ctr).acceptAll trace).isFresh ctr = false := by
  suffices ∀ (st : ReplayWindow) (tr : List Nat),
      st.isFresh ctr = false → (st.acceptAll tr).isFresh ctr = false by
    exact this (w.accept ctr) trace (w.not_fresh_after_accept ctr)
  intro st tr
  induction tr generalizing st with
  | nil => intro h; exact h
  | cons c cs ih =>
      intro h
      exact ih (st.accept c) (st.not_fresh_preserved ctr c h)

/-- Any counter strictly above `top` (or any counter before the first packet) is always fresh. -/
theorem ReplayWindow.above_top_fresh (w : ReplayWindow) (ctr : Nat)
    (h : w.started = false ∨ ctr > w.top) :
    w.isFresh ctr = true := by
  unfold ReplayWindow.isFresh
  rcases h with hs | hgt
  · simp [hs]
  · simp [hgt]

end RtciFormal.Sframe
