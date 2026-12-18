/-!
# Formal Verification of Multi-Region SFU Federation Routing (`rtci-sfu`)

Machine-checked Lean 4 proofs (zero `sorry`, zero custom axioms) of the split-horizon
loop prevention, finite-horizon termination, and health-weighted shortest-path routing
invariants implemented in `rtci-sfu/src/federation.rs`:

1. **Hop-Path Split-Horizon & Cycle Prevention (`HopPath`)** (`rtci-sfu/src/federation.rs:429-500`):
   - `HopPath.new origin` starts duplicate-free (`Nodup`).
   - `HopPath.extend` rejects any region already present in `hops` (`r ∈ p.hops → p.extend r = none`).
   - Successful `HopPath.extend` preserves `Nodup` and increments `hops.length` by exactly `1`.
   - Any arbitrary finite trace of `extend` operations starting from `HopPath.new origin`
     remains duplicate-free — guaranteeing zero routing loops across arbitrary federation
     topologies (triangles, diamonds, meshes).
2. **Finite Forwarding Termination Bound**:
   - Every duplicate-free `HopPath` whose regions belong to a finite universe `U` satisfies
     `p.hops.length ≤ U.length`, proving strict termination of multi-hop federation broadcast.
3. **Health-Weighted Shortest-Path Relaxation & Down-Link Exclusion**
   (`rtci-sfu/src/federation.rs:92-99, 387-411, 700-775`):
   - `RegionHealthState.down` links have infinite cost (`compositeCost = none`).
   - Dijkstra edge relaxation (`relaxDistance`) is monotonically non-increasing in route
     cost and treats `down` links as strict no-ops.
   - `selectBestLink` never selects a `down` link and always chooses a minimum-cost
     routable candidate.
-/

namespace RtciFormal.SfuFederation

/-! ## 1. Region Identifiers & `HopPath` (`rtci-sfu/src/federation.rs:429-500`) -/

/-- Region identifier modeled as `Nat` (isomorphic to finite `RegionId` sets). -/
abbrev RegionId := Nat

/-- Exact mirror of `HopPath` (`rtci-sfu/src/federation.rs:430-432`). -/
structure HopPath where
  hops : List RegionId
  deriving DecidableEq, Repr

/-- Exact mirror of `HopPath::new` (`rtci-sfu/src/federation.rs:437-439`). -/
def HopPath.new (origin : RegionId) : HopPath :=
  { hops := [origin] }

/-- Exact mirror of `HopPath::from_hops` (`rtci-sfu/src/federation.rs:443-445`). -/
def HopPath.fromHops (hops : List RegionId) : HopPath :=
  { hops }

/-- Exact mirror of `HopPath::contains` (`rtci-sfu/src/federation.rs:449-451`). -/
def HopPath.contains (p : HopPath) (region : RegionId) : Bool :=
  p.hops.any (fun r => r == region)

/-- Exact mirror of `HopPath::extend` (`rtci-sfu/src/federation.rs:456-463`):
    returns `none` if `region` already appears in `p.hops`, otherwise appends `region`. -/
def HopPath.extend (p : HopPath) (region : RegionId) : Option HopPath :=
  if p.contains region then
    none
  else
    some { hops := p.hops ++ [region] }

/-- Single split-horizon forwarding step: forwarding along `p` to `neighbor` is
    allowed iff `p.extend neighbor` succeeds (`!p.contains neighbor`). -/
def forwardStep (p : HopPath) (neighbor : RegionId) : Option HopPath :=
  p.extend neighbor

/-- Executes a sequence of `HopPath.extend` steps starting from `p`.
    Returns `none` as soon as any step would introduce a cycle. -/
def HopPath.extendTrace (p : HopPath) : List RegionId → Option HopPath
  | [] => some p
  | r :: rs =>
      match p.extend r with
      | none => none
      | some p' => p'.extendTrace rs

/-! ## 2. Auxiliary List Lemmas (Zero Mathlib) -/

private theorem hopPath_contains_iff (p : HopPath) (r : RegionId) :
    p.contains r = true ↔ r ∈ p.hops := by
  unfold HopPath.contains
  simp [List.any_eq_true]

private theorem nodup_append_singleton {α : Type} {l : List α} {a : α}
    (hl : l.Nodup) (hnot : a ∉ l) :
    (l ++ [a]).Nodup := by
  induction l with
  | nil =>
      simp [List.Nodup]
  | cons hd tl ih =>
      rw [List.nodup_cons] at hl
      have hhd_ne : hd ≠ a := by
        intro heq
        apply hnot
        rw [heq]
        exact List.Mem.head tl
      have hnot_tl : a ∉ tl := by
        intro hmem
        exact hnot (List.Mem.tail hd hmem)
      rw [List.cons_append, List.nodup_cons]
      refine ⟨?_, ih hl.2 hnot_tl⟩
      intro hmem
      rw [List.mem_append] at hmem
      cases hmem with
      | inl htl => exact hl.1 htl
      | inr hsingle =>
          simp only [List.mem_singleton] at hsingle
          exact hhd_ne hsingle

private theorem mem_erase_of_ne {α : Type} [DecidableEq α] {a x : α} {l : List α}
    (hne : x ≠ a) (hmem : x ∈ l) : x ∈ l.erase a := by
  induction l with
  | nil => cases hmem
  | cons hd tl ih =>
      simp only [List.erase_cons]
      by_cases h : hd == a
      · have hda : hd = a := eq_of_beq h
        simp only [h, ↓reduceIte]
        cases hmem with
        | head => exact absurd hda hne
        | tail _ htl => exact htl
      · simp only [h, Bool.false_eq_true, ↓reduceIte]
        cases hmem with
        | head => exact List.Mem.head _
        | tail _ htl => exact List.Mem.tail _ (ih htl)

private theorem length_erase_of_mem {α : Type} [DecidableEq α] {a : α} {l : List α}
    (hmem : a ∈ l) : (l.erase a).length + 1 = l.length := by
  induction l with
  | nil => cases hmem
  | cons hd tl ih =>
      simp only [List.erase_cons]
      by_cases h : hd == a
      · simp [h]
      · have hne : hd ≠ a := fun heq => h (beq_iff_eq.mpr heq)
        simp only [h, Bool.false_eq_true, ↓reduceIte, List.length_cons]
        cases hmem with
        | head => exact absurd rfl hne
        | tail _ htl =>
            have hrec := ih htl
            omega

private theorem nodup_length_le_of_subset {α : Type} [DecidableEq α] :
    ∀ (l U : List α), l.Nodup → (∀ x ∈ l, x ∈ U) → l.length ≤ U.length
  | [], U, _, _ => Nat.zero_le U.length
  | a :: tl, U, hnodup, hsub => by
      rw [List.nodup_cons] at hnodup
      have haU : a ∈ U := hsub a (List.Mem.head tl)
      have htl_sub : ∀ x ∈ tl, x ∈ U.erase a := by
        intro x hx
        have hne : x ≠ a := fun heq => hnodup.1 (heq ▸ hx)
        exact mem_erase_of_ne hne (hsub x (List.Mem.tail a hx))
      have hrec := nodup_length_le_of_subset tl (U.erase a) hnodup.2 htl_sub
      have hlen := length_erase_of_mem haU
      simp only [List.length_cons]
      omega

/-! ## 3. Hop-Path Loop-Freedom & Finite Termination Theorems -/

/-- A newly created `HopPath` seeded with a single origin region is duplicate-free. -/
theorem hopPath_new_nodup (r : RegionId) : (HopPath.new r).hops.Nodup := by
  simp [HopPath.new, List.Nodup]

/-- Extending a duplicate-free `HopPath` preserves duplicate-freedom. -/
theorem hopPath_extend_preserves_nodup (p p' : HopPath) (r : RegionId)
    (hnodup : p.hops.Nodup) (hext : p.extend r = some p') :
    p'.hops.Nodup := by
  unfold HopPath.extend at hext
  by_cases hc : p.contains r = true
  · simp [hc] at hext
  · simp only [hc, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hext
    have hnot : r ∉ p.hops := by
      intro hmem
      exact hc ((hopPath_contains_iff p r).mpr hmem)
    rw [← hext]
    exact nodup_append_singleton hnodup hnot

/-- Split-horizon cycle rejection: if `r` is already in `p.hops`, `p.extend r` returns `none`. -/
theorem hopPath_extend_rejects_cycle (p : HopPath) (r : RegionId) (hmem : r ∈ p.hops) :
    p.extend r = none := by
  unfold HopPath.extend
  have hc : p.contains r = true := (hopPath_contains_iff p r).mpr hmem
  simp [hc]

/-- Successful `HopPath.extend` increases the hop count by exactly `1`. -/
theorem hopPath_extend_len_succ (p p' : HopPath) (r : RegionId)
    (hext : p.extend r = some p') :
    p'.hops.length = p.hops.length + 1 := by
  unfold HopPath.extend at hext
  by_cases hc : p.contains r = true
  · simp [hc] at hext
  · simp only [hc, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hext
    rw [← hext]
    simp

/-- Multi-hop loop-freedom invariant: ANY sequence of `extend` operations starting from
    `HopPath.new origin` remains duplicate-free across arbitrary federation topologies. -/
theorem hopPath_trace_nodup (origin : RegionId) (trace : List RegionId) (p' : HopPath)
    (h : (HopPath.new origin).extendTrace trace = some p') :
    p'.hops.Nodup := by
  suffices ∀ (p : HopPath) (tr : List RegionId) (out : HopPath),
      p.hops.Nodup → p.extendTrace tr = some out → out.hops.Nodup by
    exact this (HopPath.new origin) trace p' (hopPath_new_nodup origin) h
  intro p tr
  induction tr generalizing p with
  | nil =>
      intro out hnd htr
      simp only [HopPath.extendTrace, Option.some.injEq] at htr
      rw [← htr]
      exact hnd
  | cons r rs ih =>
      intro out hnd htr
      simp only [HopPath.extendTrace] at htr
      cases hext : p.extend r with
      | none => simp [hext] at htr
      | some pMid =>
          simp only [hext] at htr
          exact ih pMid out (hopPath_extend_preserves_nodup p pMid r hnd hext) htr

/-- Finite termination bound: if every region in a duplicate-free `HopPath` belongs to
    a finite region universe `U`, then `p.hops.length ≤ U.length`. -/
theorem hopPath_bounded_by_universe (p : HopPath) (U : List RegionId)
    (hnodup : p.hops.Nodup) (hsub : ∀ r ∈ p.hops, r ∈ U) :
    p.hops.length ≤ U.length :=
  nodup_length_le_of_subset p.hops U hnodup hsub

/-! ## 4. Link Health, Composite Cost, Relaxation & Best-Link Selection
        (`rtci-sfu/src/federation.rs:92-99, 387-411, 700-775`) -/

/-- Exact mirror of `RegionHealthState` (`rtci-sfu/src/federation.rs:92-99`). -/
inductive RegionHealthState where
  | healthy
  | degraded
  | down
  deriving DecidableEq, Repr

/-- Directed inter-region link with integer-scaled non-negative cost components,
    mirroring `RegionLink` / `LinkHealth::composite_cost` (`rtci-sfu/src/federation.rs:387-423`). -/
structure DirectedLink where
  target          : RegionId
  state           : RegionHealthState
  rttCost         : Nat
  lossPenalty     : Nat
  loadPenalty     : Nat
  hopPenalty      : Nat
  degradedPenalty : Nat
  deriving DecidableEq, Repr

/-- Composite Dijkstra edge cost (`none` = `+∞` when `state = .down`), matching
    `LinkHealth::composite_cost` (`rtci-sfu/src/federation.rs:393-411`). -/
def DirectedLink.compositeCost (link : DirectedLink) : Option Nat :=
  match link.state with
  | .down => none
  | .healthy =>
      some (link.rttCost + link.lossPenalty + link.loadPenalty + link.hopPenalty)
  | .degraded =>
      some (link.rttCost + link.lossPenalty + link.loadPenalty + link.hopPenalty + link.degradedPenalty)

/-- Distance ordering on `Option Nat` where `none` represents `+∞` (unreachable). -/
def distLe (a b : Option Nat) : Bool :=
  match a, b with
  | _, none => true
  | none, some _ => false
  | some x, some y => x ≤ y

/-- Deterministic Dijkstra edge relaxation step (`rtci-sfu/src/federation.rs:740-772`):
    ignores `down` links (`compositeCost = none`) and updates `curDist` only when
    `srcDist + edgeCost` is strictly smaller. -/
def relaxDistance (curDist : Option Nat) (srcDist : Nat) (link : DirectedLink) : Option Nat :=
  match link.compositeCost with
  | none => curDist
  | some edgeCost =>
      let candidate := srcDist + edgeCost
      match curDist with
      | none => some candidate
      | some existing => if candidate < existing then some candidate else some existing

/-- Deterministic comparison step used by `selectBestLink`: keeps the routable link
    with lowest composite cost, breaking ties by smaller `target` region ID. -/
private def betterLink (best : Option DirectedLink) (cand : DirectedLink) : Option DirectedLink :=
  match cand.compositeCost with
  | none => best
  | some cc =>
      match best with
      | none => some cand
      | some b =>
          match b.compositeCost with
          | none => some cand
          | some bc =>
              if cc < bc || (cc == bc && cand.target < b.target) then some cand
              else some b

/-- Selects the lowest-cost routable directed link from `links`, skipping all `down` links
    and breaking ties deterministically by smaller `target` region ID. -/
def selectBestLink (links : List DirectedLink) : Option DirectedLink :=
  links.foldl betterLink none

/-- Split-horizon + health-aware next-hop selection: excludes both `down` links and
    any link whose target already appears in `path`. -/
def selectNextHop (path : HopPath) (links : List DirectedLink) : Option DirectedLink :=
  selectBestLink (links.filter (fun l => !path.contains l.target))

/-! ## 5. Routing Cost Monotonicity & Down-Link Exclusion Theorems -/

/-- A `down` link always has infinite composite cost (`none`). -/
theorem compositeCost_down_none (link : DirectedLink) (h : link.state = .down) :
    link.compositeCost = none := by
  simp [DirectedLink.compositeCost, h]

/-- Dijkstra edge relaxation never increases the known route cost. -/
theorem relaxDistance_monotonic (curDist : Option Nat) (srcDist : Nat) (link : DirectedLink) :
    distLe (relaxDistance curDist srcDist link) curDist = true := by
  unfold relaxDistance
  cases hc : link.compositeCost with
  | none =>
      cases curDist <;> simp [distLe]
  | some edgeCost =>
      cases curDist with
      | none => simp [distLe]
      | some existing =>
          by_cases hlt : srcDist + edgeCost < existing
          · simp only [hlt, ↓reduceIte, distLe, decide_eq_true_eq]
            omega
          · simp [hlt, distLe]

/-- A `down` link is always a no-op during Dijkstra edge relaxation. -/
theorem relaxDistance_down_noop (curDist : Option Nat) (srcDist : Nat) (link : DirectedLink)
    (h : link.state = .down) :
    relaxDistance curDist srcDist link = curDist := by
  simp [relaxDistance, compositeCost_down_none link h]

private theorem betterLink_preserves_not_down (best : Option DirectedLink) (cand : DirectedLink)
    (hbest : ∀ b, best = some b → b.state ≠ .down) :
    ∀ chosen, betterLink best cand = some chosen → chosen.state ≠ .down := by
  intro chosen hchosen
  unfold betterLink at hchosen
  cases hcc : cand.compositeCost with
  | none =>
      simp only [hcc] at hchosen
      exact hbest chosen hchosen
  | some cc =>
      have hcand_up : cand.state ≠ .down := by
        intro hdown
        rw [compositeCost_down_none cand hdown] at hcc
        cases hcc
      simp only [hcc] at hchosen
      cases best with
      | none =>
          simp only [Option.some.injEq] at hchosen
          rw [← hchosen]
          exact hcand_up
      | some b =>
          cases hbc : b.compositeCost with
          | none =>
              simp only [hbc, Option.some.injEq] at hchosen
              rw [← hchosen]
              exact hcand_up
          | some bc =>
              simp only [hbc] at hchosen
              by_cases hcmp : (cc < bc || (cc == bc && cand.target < b.target)) = true
              · simp only [hcmp, ↓reduceIte, Option.some.injEq] at hchosen
                rw [← hchosen]
                exact hcand_up
              · simp only [hcmp, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hchosen
                rw [← hchosen]
                exact hbest b rfl

/-- **`down` links are never routed**: if `selectBestLink` returns `some chosen`,
    then `chosen.state ≠ .down`. -/
theorem down_link_never_routed (links : List DirectedLink) (chosen : DirectedLink)
    (h : selectBestLink links = some chosen) :
    chosen.state ≠ .down := by
  suffices ∀ (acc : Option DirectedLink) (ls : List DirectedLink),
      (∀ b, acc = some b → b.state ≠ .down) →
      ∀ c, ls.foldl betterLink acc = some c → c.state ≠ .down by
    exact this none links (fun _ hnone => by cases hnone) chosen h
  intro acc ls
  induction ls generalizing acc with
  | nil =>
      intro hacc c hc
      exact hacc c hc
  | cons hd tl ih =>
      intro hacc c hc
      simp only [List.foldl_cons] at hc
      exact ih (betterLink acc hd) (betterLink_preserves_not_down acc hd hacc) c hc

private theorem betterLink_mem_or_acc (best : Option DirectedLink) (cand : DirectedLink)
    (chosen : DirectedLink) (h : betterLink best cand = some chosen) :
    best = some chosen ∨ chosen = cand := by
  unfold betterLink at h
  cases hcc : cand.compositeCost with
  | none =>
      simp only [hcc] at h
      exact Or.inl h
  | some cc =>
      simp only [hcc] at h
      cases best with
      | none =>
          simp only [Option.some.injEq] at h
          exact Or.inr h.symm
      | some b =>
          cases hbc : b.compositeCost with
          | none =>
              simp only [hbc, Option.some.injEq] at h
              exact Or.inr h.symm
          | some bc =>
              simp only [hbc] at h
              by_cases hcmp : (cc < bc || (cc == bc && cand.target < b.target)) = true
              · simp only [hcmp, ↓reduceIte, Option.some.injEq] at h
                exact Or.inr h.symm
              · simp only [hcmp, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at h
                exact Or.inl (congrArg some h)

/-- Any link returned by `selectBestLink` belongs to the input candidate list. -/
theorem selectBestLink_mem (links : List DirectedLink) (chosen : DirectedLink)
    (h : selectBestLink links = some chosen) :
    chosen ∈ links := by
  suffices ∀ (acc : Option DirectedLink) (ls : List DirectedLink) (c : DirectedLink),
      ls.foldl betterLink acc = some c → acc = some c ∨ c ∈ ls by
    cases this none links chosen h with
    | inl hnone => cases hnone
    | inr hmem => exact hmem
  intro acc ls
  induction ls generalizing acc with
  | nil =>
      intro c hc
      exact Or.inl hc
  | cons hd tl ih =>
      intro c hc
      simp only [List.foldl_cons] at hc
      cases ih (betterLink acc hd) c hc with
      | inl hbetter =>
          cases betterLink_mem_or_acc acc hd c hbetter with
          | inl hacc => exact Or.inl hacc
          | inr heq => exact Or.inr (heq ▸ List.Mem.head tl)
      | inr htl => exact Or.inr (List.Mem.tail hd htl)

private theorem betterLink_le_both (best : Option DirectedLink) (cand : DirectedLink)
    (hbest_up : ∀ b, best = some b → b.compositeCost.isSome) :
    (∀ c, betterLink best cand = some c → c.compositeCost.isSome) ∧
    (∀ b cb, best = some b → b.compositeCost = some cb →
      ∃ c cc, betterLink best cand = some c ∧ c.compositeCost = some cc ∧ cc ≤ cb) ∧
    (∀ ccand, cand.compositeCost = some ccand →
      ∃ c cc, betterLink best cand = some c ∧ c.compositeCost = some cc ∧ cc ≤ ccand) := by
  refine ⟨?_, ?_, ?_⟩
  · intro c hc
    unfold betterLink at hc
    cases hcc : cand.compositeCost with
    | none =>
        simp only [hcc] at hc
        exact hbest_up c hc
    | some cc =>
        simp only [hcc] at hc
        cases best with
        | none =>
            simp only [Option.some.injEq] at hc
            rw [← hc, hcc]
            rfl
        | some b =>
            cases hbc : b.compositeCost with
            | none =>
                simp only [hbc, Option.some.injEq] at hc
                rw [← hc, hcc]
                rfl
            | some bc =>
                simp only [hbc] at hc
                by_cases hcmp : (cc < bc || (cc == bc && cand.target < b.target)) = true
                · simp only [hcmp, ↓reduceIte, Option.some.injEq] at hc
                  rw [← hc, hcc]
                  rfl
                · simp only [hcmp, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hc
                  rw [← hc, hbc]
                  rfl
  · intro b cb hb hbc
    unfold betterLink
    cases hcc : cand.compositeCost with
    | none =>
        exact ⟨b, cb, hb, hbc, Nat.le_refl cb⟩
    | some cc =>
        simp only [hb, hbc]
        by_cases hcmp : (cc < cb || (cc == cb && cand.target < b.target)) = true
        · refine ⟨cand, cc, by simp [hcmp], hcc, ?_⟩
          cases hlt : decide (cc < cb) with
          | true =>
              have := of_decide_eq_true hlt
              omega
          | false =>
              simp only [hlt, Bool.false_or, Bool.and_eq_true, beq_iff_eq] at hcmp
              omega
        · exact ⟨b, cb, by simp [hcmp], hbc, Nat.le_refl cb⟩
  · intro ccand hcc
    unfold betterLink
    simp only [hcc]
    cases hb : best with
    | none =>
        exact ⟨cand, ccand, rfl, hcc, Nat.le_refl ccand⟩
    | some b =>
        cases hbc : b.compositeCost with
        | none =>
            exact ⟨cand, ccand, by simp [hbc], hcc, Nat.le_refl ccand⟩
        | some bc =>
            by_cases hcmp : (ccand < bc || (ccand == bc && cand.target < b.target)) = true
            · exact ⟨cand, ccand, by simp [hbc, hcmp], hcc, Nat.le_refl ccand⟩
            · refine ⟨b, bc, by simp [hbc, hcmp], hbc, ?_⟩
              have hnotlt : ¬(ccand < bc) := by
                intro hlt
                have : (ccand < bc || (ccand == bc && cand.target < b.target)) = true := by
                  simp [hlt]
                exact hcmp this
              omega

/-- Optimality of `selectBestLink`: the selected link achieves the minimum composite
    cost among all routable (`state ≠ .down`) links in `links`. -/
theorem selectBestLink_optimal (links : List DirectedLink) (chosen : DirectedLink)
    (h : selectBestLink links = some chosen) :
    ∃ cChosen, chosen.compositeCost = some cChosen ∧
      ∀ l ∈ links, ∀ cL, l.compositeCost = some cL → cChosen ≤ cL := by
  suffices ∀ (acc : Option DirectedLink) (ls : List DirectedLink),
      (∀ b, acc = some b → b.compositeCost.isSome) →
      ∀ c, ls.foldl betterLink acc = some c →
        ∃ cc, c.compositeCost = some cc ∧
          (∀ b cb, acc = some b → b.compositeCost = some cb → cc ≤ cb) ∧
          (∀ l ∈ ls, ∀ cL, l.compositeCost = some cL → cc ≤ cL) by
    rcases this none links (fun _ hnone => by cases hnone) chosen h with ⟨cc, hcc, _, hopt⟩
    exact ⟨cc, hcc, hopt⟩
  intro acc ls
  induction ls generalizing acc with
  | nil =>
      intro hacc c hc
      simp only [List.foldl_nil] at hc
      have hisSome := hacc c hc
      cases hcc : c.compositeCost with
      | none => rw [hcc] at hisSome; cases hisSome
      | some cc =>
          refine ⟨cc, rfl, ?_, ?_⟩
          · intro b cb hb hcb
            rw [hc] at hb
            have heq := Option.some.inj hb
            rw [← heq, hcc] at hcb
            exact Nat.le_of_eq (Option.some.inj hcb)
          · intro l hl; cases hl
  | cons hd tl ih =>
      intro hacc c hc
      simp only [List.foldl_cons] at hc
      have ⟨hnext_up, hle_acc, hle_hd⟩ := betterLink_le_both acc hd hacc
      rcases ih (betterLink acc hd) hnext_up c hc with ⟨cc, hcc, hle_mid, hle_tl⟩
      refine ⟨cc, hcc, ?_, ?_⟩
      · intro b cb hb hcb
        rcases hle_acc b cb hb hcb with ⟨m, cm, hm, hcm, hcm_le⟩
        exact Nat.le_trans (hle_mid m cm hm hcm) hcm_le
      · intro l hl cL hcL
        cases hl with
        | head =>
            rcases hle_hd cL hcL with ⟨m, cm, hm, hcm, hcm_le⟩
            exact Nat.le_trans (hle_mid m cm hm hcm) hcm_le
        | tail _ hmem =>
            exact hle_tl l hmem cL hcL

/-- Combined safety theorem for `selectNextHop`: any selected next hop is guaranteed
    to be non-`down` AND loop-free with respect to `path` (i.e., `path.extend` succeeds). -/
theorem selectNextHop_loop_free_and_up (path : HopPath) (links : List DirectedLink)
    (chosen : DirectedLink) (h : selectNextHop path links = some chosen) :
    chosen.state ≠ .down ∧ (path.extend chosen.target).isSome = true := by
  unfold selectNextHop at h
  refine ⟨down_link_never_routed _ chosen h, ?_⟩
  have hmem := selectBestLink_mem _ chosen h
  rw [List.mem_filter] at hmem
  have hnotc : path.contains chosen.target = false := by
    cases hc : path.contains chosen.target
    · rfl
    · simp [hc] at hmem
  simp [HopPath.extend, hnotc]

end RtciFormal.SfuFederation
