import RtciFormal.Srtp
import RtciFormal.Sframe
import RtciFormal.Dtls
import RtciFormal.Ice
import RtciFormal.Sctp

/-!
# `RtciFormal`: Lean 4 Formal Verification Suite for `rtci`

Root module importing all five machine-checked RFC verification modules:
- `RtciFormal.Srtp`   — RFC 3711 / RFC 7714 (`rtci-srtp`)
- `RtciFormal.Sframe` — RFC 9605 (`rtci-sframe`)
- `RtciFormal.Dtls`   — RFC 9147 / RFC 5764 (`rtci-dtls`)
- `RtciFormal.Ice`    — RFC 8445 / RFC 7675 (`rtci-ice`)
- `RtciFormal.Sctp`   — RFC 9260 / RFC 1982 (`rtci-sctp`)
-/
