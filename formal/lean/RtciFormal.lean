import RtciFormal.Srtp
import RtciFormal.Sframe
import RtciFormal.Dtls
import RtciFormal.Ice
import RtciFormal.Sctp
import RtciFormal.TurnEbpf
import RtciFormal.RtpSync
import RtciFormal.Jsep
import RtciFormal.SfuFederation
import RtciFormal.Moq
import RtciFormal.TraceMonitor

/-!
# `RtciFormal`: Lean 4 Formal Verification Suite for `rtci`

Root module importing all eleven machine-checked RFC & protocol verification modules:
- `RtciFormal.Srtp`          — RFC 3711 / RFC 7714 (`rtci-srtp`)
- `RtciFormal.Sframe`        — RFC 9605 (`rtci-sframe`)
- `RtciFormal.Dtls`          — RFC 9147 / RFC 5764 (`rtci-dtls`)
- `RtciFormal.Ice`           — RFC 8445 / RFC 7675 (`rtci-ice`)
- `RtciFormal.Sctp`          — RFC 9260 / RFC 1982 (`rtci-sctp`)
- `RtciFormal.TurnEbpf`      — RFC 1071 / RFC 1624 / RFC 768 / RFC 8656 (`rtci-turn-ebpf`)
- `RtciFormal.RtpSync`       — RFC 3550 clock & sequence wraparound (`rtci-record`)
- `RtciFormal.Jsep`          — RFC 9429 / RFC 3264 signaling state machine (`rtci`)
- `RtciFormal.SfuFederation` — split-horizon cycle-free routing (`rtci-sfu`)
- `RtciFormal.Moq`           — RFC 9000 §16 varint & group cache (`rtci-moq`)
- `RtciFormal.TraceMonitor`  — composed end-to-end WebRTC session trace monitor (`rtci`)
-/
