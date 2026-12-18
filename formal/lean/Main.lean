import RtciFormal

/-!
# `rtci-oracle`: Executable Differential-Testing Oracle & Trace Monitor

Exposes the formally verified Lean 4 specifications (`RtciFormal.*`) as a fast
line-oriented CLI so Rust `cargo test` suites can cross-check `rtci-srtp`,
`rtci-sframe`, `rtci-dtls`, `rtci-ice`, `rtci-sctp`, `rtci-turn-ebpf`,
`rtci-record`, `rtci` (JSEP + end-to-end session trace monitor), `rtci-sfu`,
and `rtci-moq` directly against the machine-checked models.

Usage:
  `rtci-oracle batch`                     — reads one command per line from stdin, writes one result per line
  `rtci-oracle trace-check [sframeWin]`   — validates a multi-line WebRTC session trace from stdin
  `rtci-oracle <cmd> ...`                 — runs a single command
-/

open RtciFormal.Srtp
open RtciFormal.Sframe
open RtciFormal.Dtls
open RtciFormal.Ice
open RtciFormal.Sctp
open RtciFormal.TurnEbpf
open RtciFormal.RtpSync
open RtciFormal.Jsep
open RtciFormal.SfuFederation
open RtciFormal.Moq
open RtciFormal.TraceMonitor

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

private def parseJsepState (s : String) : Option SignalingState :=
  match s with
  | "stable"               => some .stable
  | "have-local-offer"     => some .haveLocalOffer
  | "have-remote-offer"    => some .haveRemoteOffer
  | "have-local-pranswer"  => some .haveLocalPranswer
  | "have-remote-pranswer" => some .haveRemotePranswer
  | "closed"               => some .closed
  | _                      => none

private def fmtJsepState : SignalingState → String
  | .stable             => "stable"
  | .haveLocalOffer     => "have-local-offer"
  | .haveRemoteOffer    => "have-remote-offer"
  | .haveLocalPranswer  => "have-local-pranswer"
  | .haveRemotePranswer => "have-remote-pranswer"
  | .closed             => "closed"

private def fmtMonitorSigState : SigState → String
  | .stable             => "stable"
  | .haveLocalOffer     => "have-local-offer"
  | .haveRemoteOffer    => "have-remote-offer"
  | .haveLocalPranswer  => "have-local-pranswer"
  | .haveRemotePranswer => "have-remote-pranswer"
  | .closed             => "closed"

private def parseJsepOp (s : String) : Option StateChangeOp :=
  match s with
  | "local"  => some .setLocal
  | "remote" => some .setRemote
  | _        => none

private def parseJsepSdpType (s : String) : Option SdpType :=
  match s with
  | "offer"    => some .offer
  | "pranswer" => some .pranswer
  | "answer"   => some .answer
  | "rollback" => some .rollback
  | _          => none

private def parseMoqInsert (s : String) : Option (Nat × Nat × Nat) :=
  match s.splitOn ":" with
  | [gS, oS, lS] =>
      match gS.toNat?, oS.toNat?, lS.toNat? with
      | some g, some o, some l => some (g, o, l)
      | _, _, _ => none
  | _ => none

private def parseHealthState (s : String) : Option RegionHealthState :=
  match s with
  | "healthy"  => some .healthy
  | "degraded" => some .degraded
  | "down"     => some .down
  | _          => none

private def parseDirectedLink (s : String) : Option DirectedLink :=
  match s.splitOn ":" with
  | [tS, stS, rttS, lossS, loadS, hopS, degS] =>
      match tS.toNat?, parseHealthState stS, rttS.toNat?, lossS.toNat?,
            loadS.toNat?, hopS.toNat?, degS.toNat? with
      | some target, some state, some rttCost, some lossPenalty,
        some loadPenalty, some hopPenalty, some degradedPenalty =>
          some { target, state, rttCost, lossPenalty, loadPenalty, hopPenalty, degradedPenalty }
      | _, _, _, _, _, _, _ => none
  | _ => none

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
  | ["turn-ip-csum", oldCS, oldLenS, newLenS, oldSrcS, newSrcS, oldDstS, newDstS] =>
      match oldCS.toNat?, oldLenS.toNat?, newLenS.toNat?,
            oldSrcS.toNat?, newSrcS.toNat?, oldDstS.toNat?, newDstS.toNat? with
      | some oldC, some oldLen, some newLen,
        some oldSrc, some newSrc, some oldDst, some newDst =>
          let res := incrementalIpCsum
            (BitVec.ofNat 16 oldC) (BitVec.ofNat 16 oldLen) (BitVec.ofNat 16 newLen)
            (BitVec.ofNat 32 oldSrc) (BitVec.ofNat 32 newSrc)
            (BitVec.ofNat 32 oldDst) (BitVec.ofNat 32 newDst)
          s!"{res.toNat}"
      | _, _, _, _, _, _, _ => "ERROR bad args"
  | ["turn-udp-csum", oldCS, flagsS, oldSrcS, newSrcS, oldDstS, newDstS,
      oldSpS, newSpS, oldDpS, newDpS, oldLenS, newLenS,
      oldCd0S, newCd0S, oldCd1S, newCd1S] =>
      match oldCS.toNat?, flagsS.toNat?, oldSrcS.toNat?, newSrcS.toNat?,
            oldDstS.toNat?, newDstS.toNat?, oldSpS.toNat?, newSpS.toNat?,
            oldDpS.toNat?, newDpS.toNat?, oldLenS.toNat?, newLenS.toNat?,
            oldCd0S.toNat?, newCd0S.toNat?, oldCd1S.toNat?, newCd1S.toNat? with
      | some oldC, some flags, some oldSrc, some newSrc,
        some oldDst, some newDst, some oldSp, some newSp,
        some oldDp, some newDp, some oldLen, some newLen,
        some oldCd0, some newCd0, some oldCd1, some newCd1 =>
          let res := incrementalUdpCsum
            (BitVec.ofNat 16 oldC) (BitVec.ofNat 16 flags)
            (BitVec.ofNat 32 oldSrc) (BitVec.ofNat 32 newSrc)
            (BitVec.ofNat 32 oldDst) (BitVec.ofNat 32 newDst)
            (BitVec.ofNat 16 oldSp) (BitVec.ofNat 16 newSp)
            (BitVec.ofNat 16 oldDp) (BitVec.ofNat 16 newDp)
            (BitVec.ofNat 16 oldLen) (BitVec.ofNat 16 newLen)
            (BitVec.ofNat 16 oldCd0) (BitVec.ofNat 16 newCd0)
            (BitVec.ofNat 16 oldCd1) (BitVec.ofNat 16 newCd1)
          s!"{res.toNat}"
      | _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _ => "ERROR bad args"
  | ["turn-lengths-c2p", ipLenS, udpLenS, cdChS, cdLenS] =>
      match ipLenS.toNat?, udpLenS.toNat?, cdChS.toNat?, cdLenS.toNat? with
      | some ipLen, some udpLen, some cdCh, some cdLen =>
          match rewriteLengthsC2P (BitVec.ofNat 16 ipLen) (BitVec.ofNat 16 udpLen)
                  (BitVec.ofNat 16 cdCh) (BitVec.ofNat 16 cdLen) with
          | none => "none"
          | some (nIp, nUdp, pLen) => s!"ok {nIp.toNat} {nUdp.toNat} {pLen.toNat}"
      | _, _, _, _ => "ERROR bad args"
  | ["turn-lengths-p2c", ipLenS, udpLenS, cdChS] =>
      match ipLenS.toNat?, udpLenS.toNat?, cdChS.toNat? with
      | some ipLen, some udpLen, some cdCh =>
          match rewriteLengthsP2C (BitVec.ofNat 16 ipLen) (BitVec.ofNat 16 udpLen)
                  (BitVec.ofNat 16 cdCh) with
          | none => "none"
          | some (nIp, nUdp, cdLen) => s!"ok {nIp.toNat} {nUdp.toNat} {cdLen.toNat}"
      | _, _, _ => "ERROR bad args"
  | "rtp-clock-trace" :: rateS :: tsStrs =>
      match rateS.toNat?, parseNatList tsStrs with
      | some rate, some tss =>
          let init := RtpClockState.init rate
          let (_, out) := tss.foldl (fun (acc : RtpClockState × List String) ts =>
            let (st, res) := acc
            let (st', u) := rtpClockUpdate st (BitVec.ofNat 32 ts)
            (st', res ++ [toString u])) (init, [])
          String.intercalate " " out
      | _, _ => "ERROR bad args"
  | ["rtp-ticks-ns", ticksS, rateS] =>
      match ticksS.toNat?, rateS.toNat? with
      | some ticks, some rate => s!"{ticksToNs ticks rate}"
      | _, _ => "ERROR bad args"
  | ["rtp-ticks-ms", ticksS, rateS] =>
      match ticksS.toNat?, rateS.toNat? with
      | some ticks, some rate => s!"{ticksToMs ticks rate}"
      | _, _ => "ERROR bad args"
  | "rtp-seq-trace" :: seqStrs =>
      match parseNatList seqStrs with
      | some seqs =>
          let (_, out) := seqs.foldl (fun (acc : RtpSeqState × List String) seq =>
            let (st, res) := acc
            let (st', u) := rtpSeqUnwrap st (BitVec.ofNat 16 seq)
            (st', res ++ [toString u])) (RtpSeqState.init, [])
          String.intercalate " " out
      | none => "ERROR bad args"
  | ["jsep-next", curS, opS, typS] =>
      match parseJsepState curS, parseJsepOp opS, parseJsepSdpType typS with
      | some cur, some op, some typ =>
          match nextSignalingState cur op typ with
          | none => "none"
          | some nxt => s!"ok {fmtJsepState nxt}"
      | _, _, _ => "ERROR bad args"
  | ["jsep-check", curS, nxtS, opS, typS] =>
      match parseJsepState curS, parseJsepState nxtS, parseJsepOp opS, parseJsepSdpType typS with
      | some cur, some nxt, some op, some typ =>
          boolBit (checkNextSignalingState cur nxt op typ)
      | _, _, _, _ => "ERROR bad args"
  | "sfu-hop-trace" :: originS :: steps =>
      match originS.toNat?, parseNatList steps with
      | some origin, some rs =>
          let init := HopPath.new origin
          let (_, out) := rs.foldl (fun (acc : HopPath × List String) r =>
            let (p, res) := acc
            match p.extend r with
            | none => (p, res ++ ["0"])
            | some p' => (p', res ++ ["1"])) (init, [])
          String.intercalate " " out
      | _, _ => "ERROR bad args"
  | "sfu-select-hop" :: hopsS :: linkStrs =>
      let hopListOpt :=
        if hopsS == "-" then some []
        else parseNatList (hopsS.splitOn ",")
      let linksOpt := linkStrs.foldr (fun s acc =>
        match parseDirectedLink s, acc with
        | some l, some ls => some (l :: ls)
        | _, _ => none) (some [])
      match hopListOpt, linksOpt with
      | some hops, some links =>
          match selectNextHop (HopPath.fromHops hops) links with
          | none => "none"
          | some best => s!"ok {best.target}"
      | _, _ => "ERROR bad args"
  | ["moq-varint-encode", valS] =>
      match valS.toNat? with
      | some v =>
          match encodeVarint v with
          | none => "overflow"
          | some bs => bytesToHex bs
      | none => "ERROR bad args"
  | ["moq-varint-decode", hexS] =>
      match hexToBytes hexS with
      | some bs =>
          match decodeVarint bs with
          | none => "err"
          | some (v, len) => s!"ok {v} {len}"
      | none => "ERROR bad hex"
  | "moq-cache-trace" :: maxGS :: maxOS :: maxBS :: ops =>
      match maxGS.toNat?, maxOS.toNat?, maxBS.toNat? with
      | some maxG, some maxO, some maxB =>
          match GroupCache.new maxG maxO maxB with
          | none => "err"
          | some init =>
              let res := ops.foldl (fun (acc : Except String GroupCache) op =>
                match acc with
                | .error e => .error e
                | .ok c =>
                    match parseMoqInsert op with
                    | none => .error "bad_op"
                    | some (g, o, l) =>
                        match c.insert g o l with
                        | none => .error "rejected"
                        | some c' => .ok c') (.ok init)
              match res with
              | .error e => s!"err {e}"
              | .ok c =>
                  let gids := c.groups.map (fun g => toString g.groupId)
                  if gids.isEmpty then s!"ok {c.groupsEvicted}"
                  else s!"ok {c.groupsEvicted} {String.intercalate "," gids}"
      | _, _, _ => "ERROR bad args"
  | _ => "ERROR unknown command"

private partial def readAllLines (stdin : IO.FS.Stream) (acc : List String) : IO (List String) := do
  let line ← stdin.getLine
  if line.isEmpty then
    return acc.reverse
  else
    let trimmed := line.trim
    if trimmed.isEmpty || trimmed.startsWith "#" then
      readAllLines stdin acc
    else
      readAllLines stdin (trimmed :: acc)

private def runTraceCheck (winSize : Nat) : IO UInt32 := do
  if hsz : 0 < winSize then
    let stdin ← IO.getStdin
    let lines ← readAllLines stdin []
    match validateTraceLines winSize hsz lines with
    | .ok st =>
        IO.println s!"ok {fmtMonitorSigState st.sigState} {st.dtlsEpoch} {st.srtpUsed.length} {st.dtlsSeen.length}"
        return 0
    | .error err =>
        IO.println s!"err {err}"
        return 1
  else
    IO.eprintln "ERROR sframeWinSize must be > 0"
    return 1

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
  | ["trace-check"] =>
      runTraceCheck 128
  | ["trace-check", winS] =>
      match winS.toNat? with
      | some w => runTraceCheck w
      | none =>
          IO.eprintln "ERROR bad sframeWinSize"
          return 1
  | [] =>
      IO.eprintln "usage: rtci-oracle batch | rtci-oracle trace-check [sframeWin] | rtci-oracle <command> [args...]"
      return 1
  | _ =>
      IO.println (handleCommand args)
      return 0
