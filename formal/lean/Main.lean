import RtciFormal

/-!
# `rtci-oracle`: Executable Differential-Testing Oracle

Exposes the formally verified Lean 4 specifications (`RtciFormal.*`) as a fast
line-oriented CLI so Rust `cargo test` suites can cross-check `rtci-srtp`,
`rtci-sframe`, `rtci-ice`, and `rtci-sctp` directly against the machine-checked
models.

Usage:
  `rtci-oracle batch`   — reads one command per line from stdin, writes one result per line
  `rtci-oracle <cmd> ...` — runs a single command
-/

open RtciFormal.Srtp
open RtciFormal.Sframe
open RtciFormal.Dtls
open RtciFormal.Ice
open RtciFormal.Sctp

private def hexDigit (n : Nat) : Char :=
  match n % 16 with
  | 0 => '0' | 1 => '1' | 2 => '2' | 3 => '3'
  | 4 => '4' | 5 => '5' | 6 => '6' | 7 => '7'
  | 8 => '8' | 9 => '9' | 10 => 'a' | 11 => 'b'
  | 12 => 'c' | 13 => 'd' | 14 => 'e' | _ => 'f'

private def bytesToHex (bs : List UInt8) : String :=
  bs.foldl (fun acc b =>
    let n := b.toNat
    acc.push (hexDigit (n / 16)) |>.push (hexDigit (n % 16))) ""

private def parseHexNibble (c : Char) : Option Nat :=
  if '0' ≤ c && c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c && c ≤ 'f' then some (10 + c.toNat - 'a'.toNat)
  else if 'A' ≤ c && c ≤ 'F' then some (10 + c.toNat - 'A'.toNat)
  else none

private def hexToBytes (s : String) : Option (List UInt8) :=
  let rec go : List Char → Option (List UInt8)
    | [] => some []
    | [_] => none
    | hi :: lo :: rest =>
        match parseHexNibble hi, parseHexNibble lo, go rest with
        | some h, some l, some tl => some (UInt8.ofNat (h * 16 + l) :: tl)
        | _, _, _ => none
  if s == "-" || s.isEmpty then some [] else go s.toList

private def parseRole (s : String) : Option IceRole :=
  match s with
  | "controlling" => some .controlling
  | "controlled"  => some .controlled
  | _             => none

private def fmtRole : IceRole → String
  | .controlling => "controlling"
  | .controlled  => "controlled"

private def boolBit (b : Bool) : String :=
  if b then "1" else "0"

private def parseNatList (ss : List String) : Option (List Nat) :=
  ss.foldr (fun s acc =>
    match s.toNat?, acc with
    | some n, some ns => some (n :: ns)
    | _, _ => none) (some [])

private def parseNominationPolicy (s : String) : Option NominationAcceptance :=
  match s with
  | "highest" => some .highestPriority
  | "latest"  => some .latest
  | _         => none

private def handleCommand (tokens : List String) : String :=
  match tokens with
  | ["sframe-encode", kidS, ctrS] =>
      match kidS.toNat?, ctrS.toNat? with
      | some kid, some ctr =>
          bytesToHex (encodeHeader { kid, ctr })
      | _, _ => "ERROR bad args"
  | ["sframe-decode", hexS] =>
      match hexToBytes hexS with
      | some bs =>
          match decodeHeader bs with
          | .ok (h, len) => s!"ok {h.kid} {h.ctr} {len}"
          | .error .truncatedHeader => "err truncated"
          | .error .nonMinimalHeader => "err non_minimal"
      | none => "ERROR bad hex"
  | "sframe-replay" :: sizeS :: ops =>
      match sizeS.toNat? with
      | some sz =>
          if hsz : 0 < sz then
            let init := ReplayWindow.empty sz hsz
            let (_, out) := ops.foldl (fun (acc : ReplayWindow × List String) op =>
              let (w, res) := acc
              if op.startsWith "c:" then
                match (op.drop 2).toNat? with
                | some c => (w, res ++ [boolBit (w.isFresh c)])
                | none   => (w, res ++ ["?"])
              else if op.startsWith "a:" then
                match (op.drop 2).toNat? with
                | some c => (w.accept c, res)
                | none   => (w, res ++ ["?"])
              else
                (w, res ++ ["?"])) (init, [])
            String.intercalate " " out
          else
            "ERROR size must be > 0"
      | none => "ERROR bad size"
  | ["srtp-pack", idxS, fpS, epS] =>
      match idxS.toNat?, fpS.toNat?, epS.toNat? with
      | some idx, some fp, some ep =>
          let slot := PackedSentSlot.pack (BitVec.ofNat 64 idx) (BitVec.ofNat 64 fp) (BitVec.ofNat 32 ep)
          s!"{boolBit slot.isOccupied} {slot.unpackIndex.toNat} {slot.unpackEpoch.toNat} {slot.fingerprint.toNat}"
      | _, _, _ => "ERROR bad args"
  | ["srtp-roc", idxS, procS, seqS] =>
      match idxS.toNat?, procS.toNat?, seqS.toNat? with
      | some idx, some proc, some seq =>
          let st : SrtpIndexState := { index := idx, rolloverHasProcessed := proc != 0 }
          let (roc, diff, wrapped) := nextRolloverCount st seq
          s!"{roc} {diff} {boolBit wrapped}"
      | _, _, _ => "ERROR bad args"
  | ["dtls-reconstruct-seq", truncS, bitsS, expS] =>
      match truncS.toNat?, bitsS.toNat?, expS.toNat? with
      | some trunc, some bits, some exp =>
          s!"{reconstructSequenceNumber trunc bits exp}"
      | _, _, _ => "ERROR bad args"
  | "dtls-epoch-advance" :: msgEpS :: epochStrs =>
      match msgEpS.toNat?, parseNatList epochStrs with
      | some msgEp, some epochs =>
          match advanceReadEpochWindow epochs msgEp with
          | none => "refuse"
          | some next => String.intercalate " " (next.map toString)
      | _, _ => "ERROR bad args"
  | "dtls-epoch-select" :: bitsS :: epochStrs =>
      match bitsS.toNat?, parseNatList epochStrs with
      | some bits, some epochs =>
          match selectReadEpoch epochs bits with
          | none => "none"
          | some ep => s!"{ep}"
      | _, _ => "ERROR bad args"
  | ["ice-role", lrS, ltbS, rrS, rtbS] =>
      match parseRole lrS, ltbS.toNat?, parseRole rrS, rtbS.toNat? with
      | some lr, some ltb, some rr, some rtb =>
          let out := detectRoleConflict lr ltb rr rtb
          s!"{fmtRole out.newRole} {boolBit out.send487}"
      | _, _, _, _ => "ERROR bad args"
  | ["ice-pair-priority", ctrlS, localS, remoteS] =>
      match ctrlS.toNat?, localS.toNat?, remoteS.toNat? with
      | some ctrl, some loc, some rem =>
          s!"{pairPriority (ctrl != 0) loc rem}"
      | _, _, _ => "ERROR bad args"
  | ["ice-nominate", polS, discS, curIdS, curPrioS, curNomS, offIdS, offPrioS, offNomS] =>
      match parseNominationPolicy polS, discS.toNat?, curIdS.toNat?, curPrioS.toNat?,
            curNomS.toNat?, offIdS.toNat?, offPrioS.toNat?, offNomS.toNat? with
      | some pol, some disc, some curId, some curPrio, some curNom,
        some offId, some offPrio, some offNom =>
          let cur : NominatedPair := { id := curId, priority := curPrio, remoteNomination := curNom }
          let off : NominatedPair := { id := offId, priority := offPrio, remoteNomination := offNom }
          let winner := acceptNomination pol (disc != 0) (some cur) off
          s!"{winner.id}"
      | _, _, _, _, _, _, _, _ => "ERROR bad args"
  | ["ice-consent-check", lastMsS, nowMsS] =>
      match lastMsS.toNat?, nowMsS.toNat? with
      | some lastMs, some nowMs =>
          let c : ConsentState := { lastAuthResponseMs := lastMs }
          boolBit (c.canSendMedia nowMs)
      | _, _ => "ERROR bad args"
  | ["sctp-sna32", aS, bS] =>
      match aS.toNat?, bS.toNat? with
      | some a, some b =>
          let av := BitVec.ofNat 32 a
          let bv := BitVec.ofNat 32 b
          let lt := sna32lt av bv
          let lte := sna32lte av bv
          let gt := sna32gt av bv
          let gte := av == bv || gt
          s!"{boolBit lt} {boolBit lte} {boolBit gt} {boolBit gte}"
      | _, _ => "ERROR bad args"
  | ["sctp-sna16", aS, bS] =>
      match aS.toNat?, bS.toNat? with
      | some a, some b =>
          let av := BitVec.ofNat 16 a
          let bv := BitVec.ofNat 16 b
          boolBit (sna16lt av bv)
      | _, _ => "ERROR bad args"
  | _ => "ERROR unknown command"

private partial def runBatch (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then
    return ()
  let trimmed := line.trim
  if !trimmed.isEmpty then
    let tokens := trimmed.splitOn " " |>.filter (fun s => !s.isEmpty)
    stdout.putStrLn (handleCommand tokens)
    stdout.flush
  runBatch stdin stdout

def main (args : List String) : IO UInt32 := do
  match args with
  | ["batch"] =>
      let stdin ← IO.getStdin
      let stdout ← IO.getStdout
      runBatch stdin stdout
      return 0
  | [] =>
      IO.eprintln "usage: rtci-oracle batch | rtci-oracle <command> [args...]"
      return 1
  | _ =>
      IO.println (handleCommand args)
      return 0
