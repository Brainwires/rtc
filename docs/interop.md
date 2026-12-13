# Interoperability

What the engine has been run against, how, and what each peer negotiated. The browser cells and
the non-browser peer cells run in the test environment (`scripts/test-env/run.sh interop`, the
`test-env` workflow); `interop/gate.mjs` fails the run unless every cell is a pass or a cited
n/a. The claims these cells prove are rows of [conformance/w6.md](conformance/w6.md).

## The peers

| Peer | Kind | Version | Licence | Upstream | Where it runs |
|---|---|---|---|---|---|
| Chromium, Firefox, WebKit | browsers (Linux) | Playwright 1.64.1 image builds: Chromium 156.0.8078.80, Firefox 157.0, WebKit 27.2 (Linux x64) | - | [playwright](https://github.com/microsoft/playwright) | `interop/*.spec.mjs`, headless |
| Safari (macOS) | native browser (macOS) | Safari 27.2 (macOS 15.8.3) | - | Apple WebKit / Safari (`safaridriver`) | `interop/browser-matrix.spec.mjs` (`interop (safari-macos)` shard) |
| Safari (iOS Simulator) | native mobile browser (iOS) | Safari 26.2 (iOS 26.2 Simulator, iPhone SE 3rd gen) | - | Apple WebKit / Mobile Safari (`simctl` HTTP bridge) | `interop/browser-matrix.spec.mjs` (`interop (safari-ios)` shard) |
| Microsoft Edge (Windows) | native browser (Windows) | Microsoft Edge 158.0.0.0 (Windows 10.0.26100) | - | Microsoft Edge (Chromium / Playwright `msedge` channel) | `interop/browser-matrix.spec.mjs` (`interop (edge-windows)` shard) |
| webrtc-rs `webrtc` | Rust, the pre-sans-I/O line (its own DTLS, SCTP, ICE) | 0.17.3 | MIT OR Apache-2.0 | [webrtc-rs/webrtc](https://github.com/webrtc-rs/webrtc) | `tests/*_interop.rs`, in-process, every platform CI tests |
| Pion (`pion`) | Go; its own ICE, DTLS, SCTP, SRTP, RTP and interceptors | `github.com/pion/webrtc/v4` v4.2.29 (pion/ice v4.4.9, pion/dtls v3.1.16, pion/sctp v1.12.1, pion/srtp v3.1.3, pion/interceptor v0.1.51; `peers/pion/image/go.sum`), Go 1.27.4 | MIT | [pion/webrtc](https://github.com/pion/webrtc) | `peers/pion`, in the test image, built offline from the image's module cache |
| str0m (`str0m`) | Rust, sans-I/O; its own ICE agent (`is`), DTLS (`dimpl`, 1.2 and 1.3), SCTP (`sctp-proto`), SRTP | str0m 0.26.0, `rust-crypto` backend (dimpl 0.9.0, str0m-rust-crypto 0.7.0, is 0.12.1, sctp-proto 0.10.9; `peers/str0m/Cargo.lock`) | MIT OR Apache-2.0 | [algesten/str0m](https://github.com/algesten/str0m) | `peers/str0m`, a crate outside the workspace, built `--locked` in the test image |
| aiortc (`aiortc`) | Python (asyncio); its own SDP, SCTP and RTP; ICE from aioice; DTLS through pyOpenSSL (OpenSSL); SRTP through pylibsrtp (libsrtp); codecs through PyAV (FFmpeg: VP8, H.264, Opus; no VP9) | aiortc from upstream main at commit 0ee2bd29 (1.16.0 plus 21 commits; built in the image from its source archive by SHA-256), for the fixes 6a76d5e0 (https://github.com/aiortc/aiortc/issues/1492) and 0ee2bd29 (https://github.com/aiortc/aiortc/issues/1496) that no release has yet, to be dropped for the first release with both; aioice 0.13.0, pyOpenSSL 26.4.0, cryptography 50.0.2, pylibsrtp 1.0.0, av 19.0.2 (`peers/aiortc/image/requirements.txt`, every wheel by SHA-256) | BSD-3-Clause (PyAV's wheel bundles FFmpeg, LGPL; test image only) | [aiortc/aiortc](https://github.com/aiortc/aiortc) | `peers/aiortc`, a venv in the test image |
| libdatachannel (`libdatachannel`) | C++17; its own SDP, WebSocket and RTP/RTCP media handlers; ICE from libjuice; DTLS through OpenSSL; SCTP from usrsctp; SRTP from libsrtp | libdatachannel v0.25.0 (commit `af4d275e`; libjuice `9924b454`, usrsctp `6a768c46`, libsrtp `d33b8ffb`, plog `94899e0b`), built statically in the test image against OpenSSL | MPL-2.0 (libdatachannel, libjuice; usrsctp and libsrtp BSD-3-Clause) | [paullouisageneau/libdatachannel](https://github.com/paullouisageneau/libdatachannel) | `peers/libdatachannel`, built offline in the test image from `/usr/local` |
| GStreamer `webrtcbin` (`gstreamer`) | C (driven via PyGObject GI); GStreamer `webrtcbin` / `rtpbin`; ICE from libnice; DTLS through OpenSSL; SCTP from usrsctp; SRTP from libsrtp2; codecs from libopus, libvpx (VP8/VP9) and x264 | GStreamer 1.24.2 (Ubuntu 24.04 `gstreamer1.0-plugins-bad`, `gstreamer1.0-nice` / libnice 0.1.21, `gstreamer1.0-plugins-ugly`) | LGPL-2.1+ (GStreamer, libnice; x264enc GPL-2.0+, test image only) | [gstreamer/gstreamer](https://gitlab.freedesktop.org/gstreamer/gstreamer) | `peers/gstreamer`, Python GI driver in the test image |
| native `libwebrtc` (`libwebrtc`) | C++17 (`webrtc-sdk/libwebrtc` prebuilt); Google libwebrtc M150 (`libwebrtc.so`); its own ICE, BoringSSL DTLS 1.3, dcSCTP, libsrtp, Opus, VP8, VP9, H.264 | `webrtc-sdk/libwebrtc` `libwebrtc.m150.7871.06` (Google libwebrtc M150 branch 7871, verified by SHA-256 for `linux-x64` and `linux-arm64`) | BSD-3-Clause (libwebrtc) / Apache-2.0 (`webrtc-sdk` wrapper) | [webrtc-sdk/libwebrtc](https://github.com/webrtc-sdk/libwebrtc) | `peers/libwebrtc`, built offline in the test image from `/opt/libwebrtc` |
| mediasoup (`mediasoup`) | External SFU (Node.js + C++ `mediasoup-worker`); OpenSSL DTLS 1.2, usrsctp, libsrtp2 | `mediasoup` 3.34.1 (`scripts/test-env/sfu/package-lock.json`, prebuilt `mediasoup-worker` verified by SHA-256 for `x64`/`arm64` kernel 6 & 7) | ISC | [versatica/mediasoup](https://github.com/versatica/mediasoup) | `interop/sfu-servers.spec.mjs`, `sfu/mediasoup-server.mjs` |
| Janus VideoRoom (`janus`) | External SFU (C, `libjanus_videoroom.so`); libnice ICE, OpenSSL DTLS 1.2, libusrsctp2, libsrtp2 | Ubuntu 24.04 `janus=1.1.2-1build5` | GPL-3.0 (test image only) | [meetecho/janus-gateway](https://github.com/meetecho/janus-gateway) | `interop/sfu-servers.spec.mjs`, `sfu/janus-helper.mjs` |
| LiveKit server (`livekit`) | External SFU (Go, Pion WebRTC + LiveKit SFU); DTLS 1.3 with X25519MLKEM768, pion/sctp, pion/srtp | `livekit-server` `v1.14.0` (official Linux `amd64` and `arm64` release binaries verified by SHA-256) | Apache-2.0 | [livekit/livekit](https://github.com/livekit/livekit) | `interop/sfu-servers.spec.mjs`, `sfu/livekit-helper.mjs` |
| dimpl (layer) | Rust, sans-I/O DTLS 1.2 / 1.3 (str0m's) | 0.9.0, `rust-crypto` | MIT OR Apache-2.0 | [algesten/dimpl](https://github.com/algesten/dimpl) | `peers/layers/tests/dimpl_rtc_dtls.rs`, against rtci-dtls |
| librice (layer) | Rust, sans-I/O ICE agent `rice-proto` | 0.4.3, `std` only | MIT OR Apache-2.0 | [ystreet/librice](https://github.com/ystreet/librice) | `peers/layers/tests/rice_rtc_ice.rs`, against rtci-ice |

The browsers' media stacks largely descend from libwebrtc. The peers below are independent
implementations, each pinned to an exact release, run by the same signalling as the browser page.

## How a peer cell runs

A peer is a small program around its stack (`scripts/test-env/peers/<name>/`, contract in
[its README](../scripts/test-env/peers/README.md)). It connects to `examples/interop-peer` over
the WebSocket signalling the browser page speaks (offer, answer, candidates, the scenario,
`request-offer`, `report`), runs one plan (a list of steps: create a channel, add a track, offer,
ask Rust to offer, echo, wait for RTP, restart ICE, roll back, collide, impair the path with
netem) and reports what happened: the connection state, the data-channel messages echoed, the
RTP packets and bytes received per kind, the RTCP received by type, the selected candidate pair,
the DTLS version, cipher suite and SRTP profile, the SCTP limits, and every description sent and
received. `interop/peers.spec.mjs` holds the scenarios and the checks, the same for every peer;
each peer is a Playwright project, so a cell is `<scenario> [<peer>]`. Most scenarios run in both
directions, "(peer offers)" and "(Rust offers)". The Rust side reports its own view of the same
session (its RTP and RTCP counts, sequence coverage per stream, W3C stats with the transport's
`tlsVersion`, `dtlsCipher`, `tlsGroup` (webrtc-provisional-stats), `srtpCipher` and selected pair,
SCTP limits), so a cell checks both.

A known engine gap is an expected failure (`xfail`: Playwright `test.fail` with an `engine-gap: <reason> [<citation>]` annotation), which the gate accepts until the cell starts passing. A scenario a peer's stack cannot express is `na-peer`, with the reason and a citation (the stack's
source or documentation at the pinned version, or what the peer observed at run time), never a
silent skip. A failure is a finding: [Findings](#findings) records which side is off-spec, by the
RFC text.

## Matrix

The matrix of the 0.9.0 / #105 6-browser cross-platform gate run: test-env run
[49103154304](https://github.com/Brainwires/rtci/actions/runs/49103154304) on `475d3764`
(2026-12-13, merged as `788db97c`), as its `interop gate` job wrote it
(`scripts/test-env/interop/matrix.mjs`, the `test-env-gate-2` artifact's `interop-matrix.md`),
unedited.

- Cross-platform browsers (6 real browser targets with stated exact versions recorded on every run):
  - Linux (`mcr.microsoft.com/playwright:v1.64.1-noble`): Chromium 156.0.8078.80, Firefox 157.0, WebKit 27.2.
  - macOS (`macos-15`, native `safaridriver`): Safari 27.2 (macOS 15.8.3).
  - iOS (`macos-15`, iOS 26.2 Simulator Mobile Safari): Safari 26.2 (iOS 26.2 Simulator, iPhone SE 3rd generation).
  - Windows (`windows-latest`, native Microsoft Edge): Microsoft Edge 158.0.0.0 (Windows 10.0.26100).
  - A `-mdns` column is the same Linux browser on a LAN with its candidates hidden behind mDNS names
    (`interop/mdns.spec.mjs`); `-` is a test that project does not run.
- Peers: all 6 independent stacks in [The peers](#the-peers) (`aiortc`, `gstreamer`, `libdatachannel`, `libwebrtc`, `pion`, `str0m`).
- External SFUs: `mediasoup`, `janus`, `livekit`.
- Optional Android targets (`chrome-android`, `firefox-android`): supported by `scripts/test-env/interop/run-native.mjs` and the manual `interop-android` dispatch stage when an Android emulator/device is attached.

To refresh it for a release, take the `interop-matrix.md` of that release's test-env run (its
`test-env-gate-<attempt>` artifact) and replace the tables below.

### Browser versions

| browser | version |
|---|---|
| chromium | Chromium 156.0.8078.80 (Linux 7.0.0-1020-azure x64) |
| edge-windows | Microsoft Edge 158.0.0.0 (Windows 10.0.26100) |
| firefox | Firefox 157.0 (Linux 7.0.0-1020-azure x64) |
| safari-ios | Safari 26.2 (iOS 26.2 Simulator, iPhone SE (3rd generation)) |
| safari-macos | Safari 27.2 (macOS 15.8.3) |
| webkit | WebKit 27.2 (Linux 7.0.0-1018-aws x64) |

### Cross-platform browsers

| test | chromium | edge-windows | firefox | safari-ios | safari-macos | webkit |
|---|---|---|---|---|---|---|
| matrix: data channel ordered | pass | pass | pass | pass | pass | pass |
| matrix: DTLS and SRTP are negotiated | pass (DTLS 1.3, X25519MLKEM768, rtci client) | pass (DTLS 1.3, X25519MLKEM768, rtci client) | pass (DTLS 1.3, X25519MLKEM768, rtci client) | pass (DTLS 1.2, secp256r1, rtci client) | pass (DTLS 1.3, secp256r1, rtci client) | pass (DTLS 1.3, secp256r1, rtci client) |
| matrix: DTLS key exchange group, Rust offers | pass (DTLS 1.3, X25519MLKEM768, rtci server) | pass (DTLS 1.3, X25519MLKEM768, rtci server) | pass (DTLS 1.3, X25519MLKEM768, rtci server) | pass (DTLS 1.2, x25519, rtci server) | pass (DTLS 1.3, x25519, rtci server) | pass (DTLS 1.3, x25519, rtci server) |
| matrix: reflect audio Opus | pass | pass | pass | na-env (headless iOS Simulator keeps AudioContext suspended without a UIKit touch gesture and has no microphone capture) | pass | pass |
| matrix: reflect video VP8 | pass | pass | pass | pass | pass | pass |
| matrix: reflect video H264 | pass | pass | na-env (the test image's firefox has no video/H264 encoder) | pass | pass | pass |
| matrix: reflect video H265 | na-browser (this browser has no video/H265 encoder) | na-browser (this browser has no video/H265 encoder) | na-browser (this browser has no video/H265 encoder) | na-env (iOS Simulator received reflected H.265 RTP packets from rtci but assembled/decoded 0 frames (no HEVC decode in headless Simulator VM)) | pass | na-browser (this browser has no video/H265 encoder) |
| matrix: simulcast: three RIDs reach Rust | pass | pass | pass | pass | pass | na-browser (the browser encodes layer q at 1280 px wide, not a quarter of the 1280 px input: its encoder does not do simulcast (one stream from the full frame,  |
| matrix: ICE restart keeps the data channel | pass | pass | pass | pass | pass | pass |
| matrix: relay only through rtci-turn | pass | pass | pass | pass | pass | pass |

### Browsers

| test | chromium | chromium-mdns | firefox | firefox-mdns | webkit | webkit-mdns |
|---|---|---|---|---|---|---|
| C API (rtci-c): browser data channel text and binary echo | pass | - | pass | - | pass | - |
| chrome profile: data channel ordered | pass | - | pass | - | pass | - |
| chrome profile: audio and video both ways | pass | - | pass | - | pass | - |
| chrome profile: renegotiation, Rust offers a new channel | pass | - | pass | - | pass | - |
| chrome profile: ICE restart keeps the data channel | pass | - | pass | - | pass | - |
| chrome profile: simulcast, three RIDs reach Rust | pass | - | pass | - | na-browser (the browser encodes layer q at 1280 px wide, not a quarter of the 1280 px input: its encoder does not do simulcast (one stream from the full frame,  | - |
| cryptex: header extensions encrypted both ways | na-browser (this browser does not offer Cryptex) | - | na-browser (this browser does not offer Cryptex) | - | na-browser (this browser does not offer Cryptex) | - |
| loss recovery: NACK and RTX repair a browser's video under netem | pass | - | pass | - | pass | - |
| ULPFEC in RED from the browser: its FEC rebuilds video netem drops, without NACK, counted by Rust | pass | - | pass | - | pass | - |
| ULPFEC in RED to the browser: the browser rebuilds the media packets Rust's sender lost, without NACK | pass | - | pass | - | pass | - |
| relay only: the browser reaches Rust through coturn | pass | - | pass | - | pass | - |
| relay only: the browser reaches Rust through rtci-turn | pass | - | pass | - | pass | - |
| relay only (TCP): the browser reaches Rust through rtci-turn | pass | - | pass | - | pass | - |
| ICE-TCP: the browser's active candidate reaches Rust's passive one | na-browser (this browser gathered no TCP candidate [its icecandidate events:) | - | pass | - | na-browser (this browser gathered no TCP candidate [its icecandidate events:) | - |
| ICE-TCP: built into the engine with UDP blocked, the browser reaches an engine-gathered TCP candidate | na-browser (this browser gathered no TCP candidate [its icecandidate events:) | - | pass | - | na-browser (this browser gathered no TCP candidate [its icecandidate events:) | - |
| Rust offers media, the browser answers and decodes it | pass | - | pass | - | pass | - |
| early media: the browser sends before Rust has its answer, and nothing is lost | pass | - | pass | - | pass | - |
| transceiver stop, then a new transceiver reuses or keeps the m-line | pass | - | pass | - | pass | - |
| transceiver stop, then a new transceiver, Rust on its previous addresses (with_dtls_new_association_on_previous_addresses(true)) | pass | - | pass | - | pass | - |
| direction changes are answered with the complementary direction | pass | - | pass | - | pass | - |
| rollback: an abandoned local offer leaves the session usable | pass | - | pass | - | pass | - |
| glare: Rust rolls its offer back, answers, and offers again | pass | - | pass | - | pass | - |
| data channel 256 KiB message within both sides' max-message-size | pass | - | pass | - | pass | - |
| unbundled: max-compat without a BUNDLE group, a transport per section | pass | - | pass | - | pass | - |
| balanced: Rust's offer has a transport per media type, answered without BUNDLE | pass | - | pass | - | pass | - |
| balanced, answered without BUNDLE: a rollback of Rust's offer keeps both transports | pass | - | pass | - | pass | - |
| balanced, video answered outside the group: a rollback of Rust's offer keeps both transports | pass | - | pass | - | pass | - |
| max-bundle: the browser offers audio, video and a data channel, Rust answers | pass | - | pass | - | pass | - |
| max-bundle: the browser offers a data channel created before audio and video, Rust answers | pass | - | pass | - | pass | - |
| max-bundle: Rust offers audio, video and a data channel (Chrome profile), the browser answers | pass | - | pass | - | pass | - |
| max-bundle: Rust offers a data channel created before audio and video (Chrome profile), the browser answers | pass | - | pass | - | pass | - |
| max-bundle: after the browser's offer, a renegotiation from each side keeps the data channel open | pass | - | pass | - | pass | - |
| max-bundle: after Rust's offer (Chrome profile), a renegotiation from each side keeps the data channel open | pass | - | pass | - | pass | - |
| max-bundle: Rust offers audio, video and a data channel in the RFC 9143 form (default profile), the browser answers or refuses | na-browser (this browser refuses an initial offer whose bundle-only RTP section has no a=rtcp-mux (the RFC form): InvalidAccessError: Failed to execute 'setLoca | - | na-browser (this browser refuses an initial offer whose bundle-only RTP section has no a=rtcp-mux (the RFC form): InvalidAccessError: m-section at level 1 is mi | - | na-browser (this browser refuses an initial offer whose bundle-only RTP section has no a=rtcp-mux (the RFC form): InvalidAccessError: Failed to set local answer | - |
| wrong fingerprint in Rust's answer: the browser fails the connection | pass | - | pass | - | pass | - |
| wrong fingerprint in the browser's offer: Rust fails the connection | pass | - | pass | - | pass | - |
| simulcast with RTX: every layer is repaired under netem | pass | - | pass | - | na-browser (the browser encodes layer q at 1280 px wide, not a quarter of the 1280 px input: its encoder does not do simulcast (one stream from the full frame,  | - |
| getStats: RTP counters agree with the Rust side's | pass | - | pass | - | pass | - |
| a codec of another clock rate mid-stream: one SSRC, the default | pass | - | pass | - | pass | - |
| a codec of another clock rate mid-stream, an SSRC per clock rate (with_ssrc_per_clock_rate(true)): the browser follows Rust to each new SSRC | na-browser (libwebrtc keeps the track on the signalled SSRC and stops counting when Rust moves to a new SSRC for another clock rate [observed: Opus on SSRC 1028 | - | pass | - | na-browser (libwebrtc keeps the track on the signalled SSRC and stops counting when Rust moves to a new SSRC for another clock rate [observed: Opus on SSRC 2065 | - |
| a codec of another clock rate mid-stream, the browser offering: one SSRC, the default | pass | - | pass | - | pass | - |
| a codec of another clock rate mid-stream, the browser offering, an SSRC per clock rate (with_ssrc_per_clock_rate(true)): it follows Rust to each new SSRC | na-browser (libwebrtc keeps the track on the signalled SSRC and stops counting when Rust moves to a new SSRC for another clock rate [observed: Opus on SSRC 3979 | - | pass | - | na-browser (libwebrtc keeps the track on the signalled SSRC and stops counting when Rust moves to a new SSRC for another clock rate [observed: Opus on SSRC 5826 | - |
| loss recovery with the browser's SSRCs unsignalled: RTX is associated by its payload type | pass | - | pass | - | pass | - |
| SCTP: a gap filled through a closed receive window, the default: taken with nothing dropped | pass | - | pass | - | pass | - |
| SCTP: a gap filled through a closed receive window, with_sctp_zero_window_renege(true): the browser sends the reneged chunk again | na-browser (the browser's SCTP stack (dcSCTP: libwebrtc's, Firefox's since 146, Mozilla bug 1997590) never sends again a chunk a Gap Ack Block acknowledged, so  | - | na-browser (the browser's SCTP stack (dcSCTP: libwebrtc's, Firefox's since 146, Mozilla bug 1997590) never sends again a chunk a Gap Ack Block acknowledged, so  | - | na-browser (the browser's SCTP stack (dcSCTP: libwebrtc's, Firefox's since 146, Mozilla bug 1997590) never sends again a chunk a Gap Ack Block acknowledged, so  | - |
| video receive pipeline matches Chromium-to-Chromium freeze count and jitter-buffer delay within 10% under netem | pass | - | na-browser (ReceiveConfig::chrome() parity cell compares rtci-video against Chromium-to-Chromium libwebrtc on the same netem trace) | - | na-browser (ReceiveConfig::chrome() parity cell compares rtci-video against Chromium-to-Chromium libwebrtc on the same netem trace) | - |
| audio NetEQ: Opus at 5% loss and 100 ms jitter with concealment measured | pass | - | pass | - | pass | - |
| SFU simulcast: two subscribers on differently capped links receive different layers and switch without >1s freeze | pass | - | na-browser (SFU 3-layer simulcast bandwidth-capped layer-switching cell requires Chromium's VP8 simulcast + video-layers-allocation00 + TWCC stack) | - | na-browser (SFU 3-layer simulcast bandwidth-capped layer-switching cell requires Chromium's VP8 simulcast + video-layers-allocation00 + TWCC stack) | - |
| WHIP ingest and WHEP playback | pass | - | pass | - | pass | - |
| rtci sends 3-layer simulcast that browser decodes and switches between | pass | - | na-browser (3-layer simulcast resolution-switching verification with requestVideoFrameCallback targets Chromium) | - | na-browser (3-layer simulcast resolution-switching verification with requestVideoFrameCallback targets Chromium) | - |
| rtci sends L3T3 SVC VP9 that browser decodes and switches between | pass | - | na-browser (VP9 L3T3 SVC + AOM Dependency Descriptor verification targets Chromium) | - | na-browser (VP9 L3T3 SVC + AOM Dependency Descriptor verification targets Chromium) | - |
| data channel ordered | pass | - | pass | - | pass | - |
| data channel unordered | pass | - | pass | - | pass | - |
| data channel unreliable (maxRetransmits 0) | pass | - | pass | - | pass | - |
| data channel 64 KiB binary messages | pass | - | pass | - | pass | - |
| data channel negotiated (id 5) | pass | - | pass | - | pass | - |
| renegotiation: the browser adds a channel | pass | - | pass | - | pass | - |
| renegotiation: Rust offers a new channel | pass | - | pass | - | pass | - |
| ICE restart keeps the data channel | pass | - | pass | - | pass | - |
| DTLS and SRTP are negotiated | pass (DTLS 1.3, X25519MLKEM768, rtci client) | - | pass (DTLS 1.3, X25519MLKEM768, rtci client) | - | pass (DTLS 1.3, secp256r1, rtci client) | - |
| DTLS key exchange group, Rust offers | pass (DTLS 1.3, X25519MLKEM768, rtci server) | - | pass (DTLS 1.3, X25519MLKEM768, rtci server) | - | pass (DTLS 1.3, x25519, rtci server) | - |
| reflect video VP8 | pass | - | pass | - | pass | - |
| reflect video VP9 | pass | - | pass | - | pass | - |
| reflect video H264 | pass | - | na-env (the test image's firefox has no video/H264 encoder) | - | pass | - |
| reflect video H265 | na-browser (this browser has no video/H265 encoder) | - | na-browser (this browser has no video/H265 encoder) | - | na-browser (this browser has no video/H265 encoder) | - |
| reflect video AV1 | pass | - | pass | - | na-browser (this browser has no video/AV1 encoder) | - |
| pipeline receive VP8 | pass | - | pass | - | pass | - |
| pipeline receive AV1 | pass | - | pass | - | na-browser (this browser has no video/AV1 encoder) | - |
| reflect audio Opus | pass | - | pass | - | pass | - |
| transport-cc: the browser's video offer negotiates it and Rust keeps it | pass | - | pass | - | pass | - |
| receive VP8 from Rust (GStreamer fixture) | pass | - | pass | - | pass | - |
| receive VP9 from Rust (GStreamer fixture) | pass | - | pass | - | pass | - |
| receive H264 from Rust (GStreamer fixture) | pass | - | na-env (the test image's firefox has no video/H264 decoder) | - | pass | - |
| receive H265 from Rust (GStreamer fixture) | na-browser (this browser has no video/H265 decoder) | - | na-browser (this browser has no video/H265 decoder) | - | na-browser (this browser has no video/H265 decoder) | - |
| receive AV1 from Rust (GStreamer fixture) | pass | - | pass | - | na-browser (this browser has no video/AV1 decoder) | - |
| receive OPUS from Rust (GStreamer fixture) | pass | - | pass | - | pass | - |
| receive H264 with four slices per picture from Rust (GStreamer fixture) | pass | - | na-env (the test image's firefox has no video/H264 decoder) | - | pass | - |
| receive OPUS from multi-packet Ogg pages from Rust (GStreamer fixture) | pass | - | pass | - | pass | - |
| a Rust sender without a track keeps its SSRC: replaceTrack(null), then the track again | pass | - | pass | - | pass | - |
| simulcast: three RIDs reach Rust | pass | - | pass | - | na-browser (the browser encodes layer q at 1280 px wide, not a quarter of the 1280 px input: its encoder does not do simulcast (one stream from the full frame,  | - |
| encoded transform: Rust forwards transformed VP8 untouched | pass | - | pass | - | na-browser (this browser has no encoded transform API) | - |
| mDNS-hidden browser candidates resolve on the Rust side | - | pass | - | pass | - | na-env (the test image runs no Avahi daemon, which WebKitGTK / WPE register their mDNS candidate names with) |
| mDNS-hidden browser candidates resolve on the Rust side by query, with no announcement | - | pass | - | pass | - | na-env (the test image runs no Avahi daemon, which WebKitGTK / WPE register their mDNS candidate names with) |

### Peers

| test | aiortc | gstreamer | libdatachannel | libwebrtc | pion | str0m |
|---|---|---|---|---|---|---|
| data channel ordered (peer offers) | pass | pass | pass | pass | pass | pass |
| data channel ordered (Rust offers) | pass | pass | pass | pass | pass | pass |
| data channel unordered (peer offers) | pass | pass | pass | pass | pass | pass |
| data channel unordered (Rust offers) | pass | pass | pass | pass | pass | pass |
| data channel unreliable (maxRetransmits 0) (peer offers) | pass | pass | pass | pass | pass | pass |
| data channel unreliable (maxRetransmits 0) (Rust offers) | pass | pass | pass | pass | pass | pass |
| data channel partial reliability (maxPacketLifeTime 3000 ms) (peer offers) | pass | pass | pass | pass | pass | pass |
| data channel partial reliability (maxPacketLifeTime 3000 ms) (Rust offers) | pass | pass | pass | pass | pass | pass |
| data channel 64 KiB binary messages (peer offers) | pass | pass | pass | pass | pass | pass |
| data channel 64 KiB binary messages (Rust offers) | pass | pass | pass | pass | pass | pass |
| data channel 256 KiB message (peer offers) | pass | na-peer (this peer states a max-message-size of 65536) | pass | pass | pass | pass |
| data channel 256 KiB message (Rust offers) | pass | na-peer (this peer states a max-message-size of 65536) | pass | pass | pass | pass |
| data channel negotiated (id 5) (peer offers) | pass | pass | pass | pass | pass | pass |
| data channel negotiated (id 5) (Rust offers) | pass | pass | pass | pass | pass | pass |
| renegotiation: the peer adds a channel | pass | pass | pass | pass | pass | pass |
| renegotiation: Rust offers a new channel | pass | na-peer (GStreamer webrtcbin 1.24.2 answers a=setup:active on a renegotiation offer even when already DTLS server (passive), violating RFC 8842 section 5.3 and  | pass | pass | pass | pass |
| audio Opus both ways (peer offers, Rust reflects) | pass | pass | pass | pass | pass | pass |
| audio Opus both ways (Rust offers and streams its fixture) | pass | pass | pass | pass | pass | pass |
| video VP8 both ways (peer offers, Rust reflects) | pass | pass | pass | pass | pass | pass |
| video VP8 both ways (Rust offers and streams its fixture) | pass | pass | pass | pass | pass | pass |
| video VP9 both ways (peer offers, Rust reflects) | na-peer (aiortc has no VP9 codec) | pass | pass | pass | pass | pass |
| video VP9 both ways (Rust offers and streams its fixture) | na-peer (aiortc has no VP9 codec) | pass | pass | pass | pass | pass |
| video H264 both ways (peer offers, Rust reflects) | pass | pass | pass | pass | pass | pass |
| video H264 both ways (Rust offers and streams its fixture) | pass | pass | pass | pass | pass | pass |
| RTCP: SR and RR both ways, PLI and FIR from the peer, transport-cc feedback from Rust | pass | pass | pass | na-peer (libwebrtc's public RTCPeerConnection / RtpReceiver API does not expose a method to manually trigger RTCP PLI or FIR feedback on demand (VideoReceiveStr | pass | pass |
| loss recovery: NACK and RTX repair the peer's video under netem (peer offers) | pass | pass | pass | pass | pass | pass |
| loss recovery: Rust repairs its video to the peer under netem (Rust offers) | pass | pass | na-peer (libdatachannel has RtcpNackResponder for sender-side retransmission and RTX wrapping, but no receiver-side NACK generator to request retransmissions on | pass | pass | pass |
| non-trickle: every candidate in the description (peer offers) | pass | pass | pass | pass | pass | pass |
| non-trickle: every candidate in the description (Rust offers) | pass | pass | pass | pass | pass | pass |
| trickle: candidates sent as they are gathered (peer offers) | na-peer (aiortc gathers every candidate while it applies a local description and emits no icecandidate events: its descriptions carry all its candidates, none i | pass | pass | pass | pass | pass |
| ICE restart by the peer keeps the data channel | na-peer (aiortc has no ICE restart) | na-peer (GStreamer webrtcbin 1.24.2 does not implement ICE restart and reuses the existing libnice credentials on both local and remote restart offers) | na-peer (libdatachannel's ICE agent (libjuice) does not support ICE restart) | pass | pass | pass |
| ICE restart by Rust keeps the data channel | na-peer (aiortc has no ICE restart) | na-peer (GStreamer webrtcbin 1.24.2 does not implement ICE restart and reuses the existing libnice credentials on both local and remote restart offers) | na-peer (libdatachannel's ICE agent (libjuice) does not support ICE restart) | pass | pass | pass |
| relay only through coturn over UDP (peer offers) | pass | pass | na-peer (libdatachannel's TransportPolicy::Relay only filters non-relay candidates from onLocalCandidate and is never passed to libjuice, which still gathers ho | pass | pass | na-peer (str0m has no TURN client: address discovery, STUN and TURN are left to the application) |
| relay only through coturn over TCP (peer offers) | pass | pass | na-peer (libjuice supports TURN relays over UDP only, not TURN over TCP) | pass | pass | na-peer (str0m has no TURN client: address discovery, STUN and TURN are left to the application) |
| relay only through coturn over TLS (peer offers) | pass | pass | na-peer (libjuice supports TURN relays over UDP only, not TURN over TLS) | na-peer (webrtc-sdk/libwebrtc does not expose PeerConnectionDependencies::tls_cert_verifier, so BoringSSL verifies TURN-over-TLS certificates only against its c | pass | na-peer (str0m has no TURN client: address discovery, STUN and TURN are left to the application) |
| ICE-TCP: the peer's active candidate reaches Rust's passive one | na-peer (aioice gathers UDP host, server-reflexive and relayed candidates only: TCP is only its way to a TURN server) | pass | na-peer (libjuice's ICE-TCP write path drops/fails connections on EAGAIN under bulk DataChannel bursts and cannot report selected passive remote TCP candidates) | pass | na-peer (Pion's ICE agent gathers TCP candidates only through a TCPMux, as passive ones: it has no active TCP candidate to reach a passive one) | pass |
| ICE-TCP: built into the engine with UDP blocked, the peer reaches an engine-gathered TCP candidate | na-peer (aioice gathers UDP host, server-reflexive and relayed candidates only: TCP is only its way to a TURN server) | pass | na-peer (libjuice's ICE-TCP write path drops/fails connections on EAGAIN under bulk DataChannel bursts and cannot report selected passive remote TCP candidates) | pass | pass | pass |
| mDNS-hidden peer candidates resolve on the Rust side | na-peer (aioice resolves a remote .local candidate but never hides its own host candidates behind an mDNS name) | na-peer (libnice 0.1.21 / GStreamer webrtcbin 1.24.2 gathers host candidates with interface IP addresses directly and does not hide them behind .local mDNS name | na-peer (libdatachannel / libjuice gathers host candidates with interface IP addresses directly and does not hide them behind .local mDNS names) | na-peer (standalone webrtc-sdk/libwebrtc does not register a webrtc::MdnsResponderInterface (mDNS candidate obfuscation is provided by browser embedders such as | pass | na-peer (str0m neither registers nor resolves mDNS (.local) candidate names: candidates are addresses the application gives it) |
| DTLS and SRTP: both sides agree on version, cipher suite and SRTP profile (peer offers) | pass | pass | pass | pass | pass | pass |
| DTLS and SRTP: both sides agree on version, cipher suite and SRTP profile (Rust offers) | pass | pass | pass | pass | pass | pass |
| DTLS 1.3: a peer that prefers it negotiates DTLS 1.3 with Rust (peer offers) | na-peer (aiortc's DTLS is OpenSSL's DTLS_METHOD, DTLS 1.2 at most) | na-peer (GStreamer's dtls plugin uses OpenSSL's DTLS_method(), which negotiates DTLS 1.2 at most) | na-peer (libdatachannel's OpenSSL DTLS transport uses DTLS_method(), which negotiates DTLS 1.2 at most) | pass | na-peer (Pion's DTLS (pion/dtls v3) speaks DTLS 1.2 only) | pass |
| DTLS 1.3: a peer that prefers it negotiates DTLS 1.3 with Rust (Rust offers) | na-peer (aiortc's DTLS is OpenSSL's DTLS_METHOD, DTLS 1.2 at most) | na-peer (GStreamer's dtls plugin uses OpenSSL's DTLS_method(), which negotiates DTLS 1.2 at most) | na-peer (libdatachannel's OpenSSL DTLS transport uses DTLS_method(), which negotiates DTLS 1.2 at most) | pass | na-peer (Pion's DTLS (pion/dtls v3) speaks DTLS 1.2 only) | pass |
| renegotiation: the peer adds a video track, then removes it, audio keeps flowing | pass | pass | pass | pass | pass | pass |
| rollback: an abandoned local offer leaves the session usable | na-peer (aiortc cannot roll back a description) | na-peer (GStreamer webrtcbin 1.24.2 does not implement SDP rollback in set-local-description) | pass | pass | na-peer (Pion does not take a rollback description) | pass |
| glare: Rust rolls its offer back, answers, and offers again | pass | pass | pass | pass | pass | pass |
| simulcast: three RIDs from the peer reach Rust | na-peer (aiortc sends one encoding per sender: no simulcast) | na-peer (GStreamer webrtcbin 1.24.2 has no public API to configure outbound simulcast RID layers on a transceiver) | pass | pass | pass | pass |
| simulcast without MID or RID on the wire: the layers' declared SSRCs reach Rust's section | na-peer (aiortc sends one encoding per sender: no simulcast) | na-peer (GStreamer webrtcbin 1.24.2 has no public API to configure outbound simulcast RID layers on a transceiver) | na-peer (libdatachannel strips all a=ssrc: lines from SDP whenever a=rid: is present on a media section, so simulcast layers cannot be declared by a=ssrc withou | na-peer (libwebrtc always writes MID and RID RTP header extensions on RID-configured simulcast encodings and offers no public API to suppress them) | pass | na-peer (str0m always writes the MID and RID header extensions on the layers it sends) |
| balanced: Rust's offer with a transport per media type, the peer bundles it | pass | pass | pass | pass | pass | pass |
| balanced, answered without BUNDLE: a transport per media type | na-peer (aiortc answers an offer without a BUNDLE group with one (a=group:BUNDLE 0 1), then still runs an ICE connection per section; the offerer bundles by tha | pass | na-peer (libdatachannel runs one ICE transport and one DTLS transport per PeerConnection and always bundles every media section under a single a=group:BUNDLE) | pass | na-peer (Pion runs one ICE and one DTLS transport per PeerConnection: in an answer it rejects (port 0) every section outside the offer's BUNDLE group, and with  | na-peer (str0m runs one ICE transport per session: every m-line must be bundled) |
| unbundled: the peer offers a transport per section, without a BUNDLE group | pass | pass | na-peer (libdatachannel runs one ICE transport and one DTLS transport per PeerConnection and always bundles every media section under a single a=group:BUNDLE) | pass | na-peer (Pion runs one ICE and one DTLS transport per PeerConnection: in an answer it rejects (port 0) every section outside the offer's BUNDLE group, and with  | na-peer (str0m runs one ICE transport per session: every m-line must be bundled) |

### External SFUs

| test | mediasoup | janus | livekit |
|---|---|---|---|
| publish and subscribe audio (Opus) | pass | pass | pass |
| publish and subscribe video (VP8) | pass | pass | pass |
| publish and subscribe data channel | pass | pass | pass |
| publish and subscribe audio, video and data | pass | pass | pass |

### DTLS version and key exchange group (rtci's tlsGroup)

| browser | build | test | negotiated |
|---|---|---|---|
| chromium | Chromium 156.0.8078.80 (Linux 7.0.0-1020-azure x64) | matrix: DTLS and SRTP are negotiated | DTLS 1.3, X25519MLKEM768, rtci client |
| chromium | Chromium 156.0.8078.80 (Linux 7.0.0-1020-azure x64) | matrix: DTLS key exchange group, Rust offers | DTLS 1.3, X25519MLKEM768, rtci server |
| chromium | 156.0.8078.80 | DTLS and SRTP are negotiated | DTLS 1.3, X25519MLKEM768, rtci client |
| chromium | 156.0.8078.80 | DTLS key exchange group, Rust offers | DTLS 1.3, X25519MLKEM768, rtci server |
| edge-windows | Microsoft Edge 158.0.0.0 (Windows 10.0.26100) | matrix: DTLS and SRTP are negotiated | DTLS 1.3, X25519MLKEM768, rtci client |
| edge-windows | Microsoft Edge 158.0.0.0 (Windows 10.0.26100) | matrix: DTLS key exchange group, Rust offers | DTLS 1.3, X25519MLKEM768, rtci server |
| firefox | Firefox 157.0 (Linux 7.0.0-1020-azure x64) | matrix: DTLS and SRTP are negotiated | DTLS 1.3, X25519MLKEM768, rtci client |
| firefox | Firefox 157.0 (Linux 7.0.0-1020-azure x64) | matrix: DTLS key exchange group, Rust offers | DTLS 1.3, X25519MLKEM768, rtci server |
| firefox | 157.0 | DTLS and SRTP are negotiated | DTLS 1.3, X25519MLKEM768, rtci client |
| firefox | 157.0 | DTLS key exchange group, Rust offers | DTLS 1.3, X25519MLKEM768, rtci server |
| safari-ios | Safari 26.2 (iOS 26.2 Simulator, iPhone SE (3rd generation)) | matrix: DTLS and SRTP are negotiated | DTLS 1.2, secp256r1, rtci client |
| safari-ios | Safari 26.2 (iOS 26.2 Simulator, iPhone SE (3rd generation)) | matrix: DTLS key exchange group, Rust offers | DTLS 1.2, x25519, rtci server |
| safari-macos | Safari 27.2 (macOS 15.8.3) | matrix: DTLS and SRTP are negotiated | DTLS 1.3, secp256r1, rtci client |
| safari-macos | Safari 27.2 (macOS 15.8.3) | matrix: DTLS key exchange group, Rust offers | DTLS 1.3, x25519, rtci server |
| webkit | WebKit 27.2 (Linux 7.0.0-1018-aws x64) | matrix: DTLS and SRTP are negotiated | DTLS 1.3, secp256r1, rtci client |
| webkit | WebKit 27.2 (Linux 7.0.0-1018-aws x64) | matrix: DTLS key exchange group, Rust offers | DTLS 1.3, x25519, rtci server |
| webkit | 27.2 | DTLS and SRTP are negotiated | DTLS 1.3, secp256r1, rtci client |
| webkit | 27.2 | DTLS key exchange group, Rust offers | DTLS 1.3, x25519, rtci server |

514 pass, 0 fail, 43 not applicable (browser), 56 not applicable (peer), 8 not tested (environment), 0 known gaps (expected failures)

## What each peer negotiates

From the round's `DTLS and SRTP: *`, `DTLS 1.3: *` and `RTCP: *` cells (both sides' views).

| | Pion | str0m | aiortc | libdatachannel | GStreamer (`webrtcbin`) | native `libwebrtc` |
|---|---|---|---|---|---|---|
| DTLS version | 1.2 (`FEFD`); its DTLS has no 1.3 | 1.2 by default; 1.3 (`FEFC`) when set to prefer it, either role | 1.2 (OpenSSL `DTLS_METHOD`) | 1.2 (`FEFD`; OpenSSL `DTLS_method()`) | 1.2 (`FEFD`; OpenSSL `DTLS_method()`) | 1.3 (`FEFC`; BoringSSL), either role |
| DTLS suite | TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 | TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (1.2), TLS_AES_128_GCM_SHA256 (1.3) | TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 | TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (peer offers), TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 (Rust offers) | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (peer offers, RSA cert), TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 (Rust offers) | TLS_AES_128_GCM_SHA256 |
| SRTP profile | SRTP_AEAD_AES_256_GCM | SRTP_AEAD_AES_256_GCM | SRTP_AEAD_AES_256_GCM | SRTP_AEAD_AES_256_GCM | SRTP_AES128_CM_HMAC_SHA1_80 | SRTP_AES128_CM_HMAC_SHA1_80 (peer offers), SRTP_AEAD_AES_256_GCM (Rust offers) |
| SCTP max-message-size | 1073741823 stated, 256 KiB messages both ways | 256 KiB | 256 KiB | 256 KiB (`262144`) | 64 KiB (`65536`; 256 KiB is `na-peer`) | 256 KiB (`262144`, dcSCTP) |
| Congestion feedback | transport-cc both ways (Pion adds transport-wide sequence numbers when configured) | transport-cc | REMB (no transport-cc) | REMB (no transport-cc) | transport-cc | transport-cc |
| RTCP Rust receives | SR, RR, SDES, transport-cc, PLI, FIR | SR, RR, SDES, transport-cc, XR, FIR (its PLI and FIR coalesced) | SR, REMB, NACK, PLI | SR, RR, PLI, FIR (no receiver NACK) | SR, RR, SDES, NACK, PLI, FIR | SR, RR, NACK (no public API to manually trigger PLI/FIR on demand) |
| ICE | full; trickle; restart; TURN over UDP, TCP, TLS; passive ICE-TCP only; mDNS | full; trickle; restart; active ICE-TCP (application-driven); no TURN, no mDNS | full (aioice); no trickle, no restart; TURN over UDP, TCP, TLS (TLS 1.3 with the image's coturn 4.6.3); no ICE-TCP | full (libjuice); trickle; no restart; no relay-only mode (`TransportPolicy::Relay` filters `onLocalCandidate` only) and no TURN TCP/TLS; ICE-TCP drops on `EAGAIN`; no mDNS | full (libnice 0.1.21); trickle; no restart; TURN over UDP, TCP, TLS; active and passive ICE-TCP; no mDNS | full; trickle; restart; TURN over UDP and TCP (TURN TLS requires custom `tls_cert_verifier` not exposed by `webrtc-sdk`); active ICE-TCP; no mDNS responder |
| Transports | one per PeerConnection (bundles everything) | one per session (bundles everything) | a transport per section with max-compat | one per PeerConnection (bundles everything) | bundled (`max-bundle` / `balanced`) or a transport per section (`none`, and answers unbundled offers without BUNDLE) | bundled (`max-bundle` / `balanced`) or a transport per section (`max-compat`, and answers unbundled offers without BUNDLE) |

## External SFUs

`scripts/test-env/interop/sfu-servers.spec.mjs` (the `sfus` shard of `test-env.yml`, gated by
`interop/gate.mjs`) runs `examples/sfu-interop-client` as two independent `rtci`
`RTCPeerConnection`s in `open-a` (`203.0.113.50`) against each pinned SFU running in `open-b`
(`203.0.113.51`): a publisher sends real Opus audio (`opus.ogg`), VP8 video (`vp8.ivf`), and
SCTP DataChannel messages into the SFU, and a subscriber receives and verifies ICE, DTLS, SRTP,
RTP codec/packet flow, and DataChannel payload delivery end-to-end across the SFU.

| | mediasoup 3.34.1 | Janus VideoRoom 1.1.2-1build5 | LiveKit server v1.14.0 |
|---|---|---|---|
| Scenarios (all pass) | audio (Opus), video (VP8), data channel, audio+video+data (4/4) | audio (Opus), video (VP8), data channel, audio+video+data (4/4) | audio (Opus), video (VP8), data channel, audio+video+data (4/4) |
| DTLS version | 1.2 (`FEFD`) | 1.2 (`FEFD`) | 1.3 (`FEFC`) |
| DTLS suite | TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 | TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 | TLS_AES_128_GCM_SHA256 |
| Key exchange group | x25519 | secp256r1 | **X25519MLKEM768** |
| SRTP profile | SRTP_AEAD_AES_256_GCM | SRTP_AEAD_AES_256_GCM | SRTP_AEAD_AES_256_GCM |
| DataChannel model | pre-negotiated SCTP stream IDs (no DCEP) | in-band DCEP (`"JanusDataChannel"`) | in-band DCEP (`"_reliable"`, protobuf `DataPacket`) |
| `rtci` profile | default (`Rfc`) | default (`Rfc`) | `Chrome` (`rtcp_ssrc_collision_detection = false`; see [Findings](#findings)) |

## Browsers: DTLS version and key exchange group

What the 6 browser targets of the test environment (`scripts/test-env/interop/browser-matrix.spec.mjs`
and `webrtc.spec.mjs`) negotiate with rtci in its default configuration, from test-env run
[49103154304](https://github.com/Brainwires/rtci/actions/runs/49103154304). The version and suites
are each browser's own transport stats and rtci's; the key exchange group is rtci's
`RTCStatsReport::tls_group`, which the browsers' stats do not report.

| | Chromium 156.0.8078.80 (Linux) | Microsoft Edge 158.0.0.0 (Windows) | Firefox 157.0 (Linux) | Safari 27.2 (macOS 15.8.3) | Safari 26.2 (iOS 26.2 Simulator) | WebKit 27.2 (Linux) |
|---|---|---|---|---|---|---|
| DTLS version | 1.3 (`FEFC`) | 1.3 (`FEFC`) | 1.3 (`FEFC`) | 1.3 (`FEFC`) | 1.2 (`FEFD`) | 1.3 (`FEFC`) |
| Key exchange, browser offers (rtci DTLS client) | **X25519MLKEM768** | **X25519MLKEM768** | **X25519MLKEM768** | secp256r1 | secp256r1 | secp256r1 |
| Key exchange, rtci offers (rtci DTLS server) | **X25519MLKEM768** | **X25519MLKEM768** | **X25519MLKEM768** | x25519 | x25519 | x25519 |

So a call between rtci and Chromium, Microsoft Edge, or Firefox (these builds, default settings) is
keyed by the hybrid post-quantum `X25519MLKEM768` of RFC 10024: the SRTP keys and the data channel
do not rest on the elliptic curve alone. Calls with macOS Safari 27.2, iOS Safari 26.2, and Linux
WebKit 27.2 negotiate classical ECDHE (`secp256r1` / `x25519`), as Apple's WebRTC DTLS stack does not
yet offer a hybrid group. The cells `DTLS and SRTP are negotiated` and `DTLS key exchange group, Rust
offers` record the group and the exact browser build in the interop matrix on every run (the gate
job's step summary and `interop-matrix.md`) and fail on a missing or unknown group; a browser build
that changes its groups shows there. Between rtci peers over DTLS 1.3 the group is `X25519MLKEM768`
by default (`tests/dtls13_peer_connections.rs`). Authentication is classical (ECDSA certificates) in
every case.

## Findings

Each failing cell of round 1, which side is off and why (the RFC text decides).

| Cell(s) | Verdict | Detail |
|---|---|---|
| `RTCP: *` [pion, str0m] "Rust received no SR" | harness | The engine's RTCP session takes SR and RR in itself; they never reach `poll_read` (`tests/idle_endpoints.rs`), so interop-peer's application-level count could not see them. The cell now reads the remote-outbound-rtp (`reportsSent`) and remote-inbound-rtp stats the reports make (W3C webrtc-stats 7.5, 7.6). |
| `video * both ways`, `RTCP: *`, `unbundled: *` [aiortc] "44 of N video packets" | harness (aiortc's stats) | aiortc's `RTCRtpReceiver.getStats` files every SSRC of a receiver under one id (`"inbound-rtp_" + id(self)`), so its report shows the last stream added: the RTX stream, carrying the engine's 44 bandwidth-probe packets. The peer now counts media packets in the receiver's RTP handler. |
| `balanced, answered without BUNDLE` [pion], `unbundled: *` [pion] | peer limitation (n/a) | Pion answers port 0 (a rejection, RFC 3264 6) for every section outside the offer's BUNDLE group (pion/webrtc v4.2.29 `sdp.go` `populateSDP`) and runs one ICE and DTLS transport per PeerConnection, also under max-compat. The engine's default of one set of ICE credentials across its transports is what lets Pion bundle Rust's balanced offer (`balanced: Rust's offer with a transport per media type, the peer bundles it` passes). |
| `* (Rust offers)` with media, `balanced: *` [aiortc] `ValueError` | peer off-spec, fixed upstream (unreleased) | aiortc 1.16.0's SDP parser reads an `a=extmap` value as exactly two fields (`sdp.py`: `ext_id, ext_uri = value.split()`, the direction then split off the id), so a line with extension attributes (RFC 8285 section 5), as the engine's default RFC 6904 section 4 encrypted audio levels are (`a=extmap:6 urn:ietf:params:rtp-hdrext:encrypt urn:ietf:params:rtp-hdrext:ssrc-audio-level`), makes it refuse the whole description. Reported upstream as https://github.com/aiortc/aiortc/issues/1492, closed as fixed by commit 6a76d5e0 ("Parse a=extmap lines into their own SDP description", on main, in no release yet). The test image ran a fork's parser until then; it now builds aiortc from upstream main at 0ee2bd29, which has both fixes, to be dropped for the first release with them. The engine keeps offering the RFC form; an application that must talk to an unpatched aiortc offers the audio levels in the clear with `MediaEngine::set_header_extension_encryption(uri, RTCRtpHeaderExtensionEncryption::Clear)` for `ssrc-audio-level` and `csrc-audio-level`. |
| `RTCP: *`, `loss recovery: NACK and RTX repair the peer's video` [aiortc] (round 3) | peer off-spec, fixed upstream (unreleased) | aiortc 1.16.0's `RtcpSdesPacket.parse` reads a length octet after the END item and does not skip to the 32-bit boundary (`while pos < len(data) - 1: d_type, d_length = unpack_from("!BB", data, pos) ... if d_type == 0: break`), so an SDES with several chunks fails ("RTCP SDES item is truncated", 38 and 58 times in those cells' logs) and the whole compound is dropped: its RR, and the NACKs (aiortc handled 6 of the engine's 14). RFC 3550 6.5: "No length octet follows the null item type octet, but additional null octets MUST be included if needed to pad until the next 32-bit boundary". The engine writes that form (`SourceDescriptionChunk::marshal_to`); Pion and str0m read it. aiortc's writer had the matching fault (two nulls per chunk, padding only at the packet's end). Reported upstream as https://github.com/aiortc/aiortc/issues/1496, closed as fixed by commit 0ee2bd29 ("Align RTCP SDES chunks to 32-bit boundaries", on main, in no release yet), which the image builds aiortc from. |
| `balanced, answered without BUNDLE` [aiortc] (round 3) | peer off-spec (n/a) | Rust's offer reached aiortc without a group; aiortc answered `a=group:BUNDLE 0 1` and still ran an ICE connection per section (aioice `Connection(1)` never completed). RFC 9143 7.3: "The answerer is only allowed to include a BUNDLE group in an initial BUNDLE answer if the offerer requested the BUNDLE group to be created in the corresponding initial BUNDLE offer". Whether the engine, as offerer, should refuse such an answer is for after the release (RFC 9429 5.10 / 5.11, RFC 9143 7.3.x / 7.5); today it bundles by it. |
| `RTCP: *` [aiortc] (round 4) "the peer received no RR from Rust" | harness | Rust sends media in this cell, so its reception reports ride as blocks in its SRs (RFC 3550 6.4: an RR is for a participant that has not sent), and aiortc's counter sat after aiortc's router, which hands an RR only to the senders its blocks name and an SR to several recipients. The peers now count every RTCP packet once on arrival and the report blocks in SRs and RRs; the cell requires report blocks about the peer's streams. |
| `rollback: *` [pion] | peer limitation (n/a) | Pion's SetLocalDescription refuses a rollback description. |
| `renegotiation: ... removes it` [aiortc] | harness | `RTCRtpSender.replaceTrack` is a plain method in aiortc 1.16.0; the peer awaited it. |
| `ICE-TCP: *` [str0m] | harness | Both echoes passed; the session ended before str0m's first stats event, so no selected pair was reported. The peer now reports the path its last datagrams came over. |
| ICE-TCP pairing [str0m], observed in the container | peer off-spec (no cell fails) | str0m's ICE agent (is 0.12.1) forms TCP pairs without looking at tcptype: it paired its active candidate with Rust's active one and connected to port 9 (RFC 6544 6.2: active pairs only with passive). The working pair still formed. Reported upstream: https://github.com/algesten/str0m/issues/1184. |
| `simulcast: three RIDs from the peer reach Rust` [pion] | harness, then an engine gap (fixed on `conf/demux-1-declared-ssrc-in-rid-section`) | Round 4: the first header of each Pion layer carried only extension id 4, which Pion's offer maps to transport-wide-cc (`a=extmap:4 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01`), no MID (id 1) or RID (id 2); the engine discarded the three SSRCs as unassociated (`discardedSsrcs: [2103457592, 1113759899, 1994375962]`). Pion v4.2.29 never writes MID or RID: `TrackLocalStaticRTP.writeRTP` sets only SSRC and payload type, and nothing in pion/webrtc outside tests calls `SetExtension`. The Pion peer now writes MID and RID itself, as a Pion application sending simulcast does (an interceptor setting the negotiated sdes:mid / sdes:rtp-stream-id ids on every layer packet), so `simulcast: three RIDs from the peer reach Rust` tests three RID-identified layers from an independent stack. The RID-less form is its own cell, `simulcast without MID or RID on the wire: *`, an expected failure (`xfail`, gate.mjs) with this verdict. Engine gap, scheduled after the release on `conf/demux-1-declared-ssrc-in-rid-section`: those SSRCs were declared by `a=ssrc` / `a=ssrc-group:FID` lines in the section, and RFC 9143 9.2 associates a declared SSRC (and a payload type unique in the BUNDLE group) with its m= section; the engine drops the declared SSRCs of a section that has `a=rid` (`track_details_from_sdp`: "we will need to override tracks, and remove ssrcs") and leaves a RID-less packet of a simulcast receiver to the rid path (`bind_undeclared_ssrc`: "it is rid-based ... use the rid path"), which discards it. Fixed on `conf/demux-1-declared-ssrc-in-rid-section`: the declared SSRCs are kept on the receiver and a RID-less packet of one is a stream of the section without a rid, with its FID RTX (`simulcast_repair_rtc2rtc.rs::declared_layer_ssrcs_sent_without_mid_or_rid_are_received_as_streams_of_their_section`); the cell is no longer an expected failure for Pion. |
| `loss recovery: NACK and RTX repair the peer's video` [aiortc] | open | 9 of 373 still missing: Rust sent 14 NACKs (nackCount), aiortc's sender handled 7 and retransmitted 8 packets. Round 2 logs aiortc's RTCP and SRTP failures. |
| `RTCP: *` [libdatachannel] | peer off-spec (worked around in peer) | libdatachannel v0.25.0 `RtcpReceivingSession::pushRR` (`src/rtcpreceivingsession.cpp:259`) stamps `rr->senderSSRC` with the remote sender's SSRC (`mSsrc`) instead of the local receiver's SSRC, triggering RFC 3550 section 8.2 SSRC collision detection (BYE + SSRC rotation) in rtci. The peer wraps `RtcpReceivingSession` to rewrite outgoing RR `senderSSRC` to its local SSRC. |
| `relay only through coturn over UDP` [libdatachannel] | peer limitation (n/a) | libdatachannel v0.25.0 `TransportPolicy::Relay` (`src/impl/peerconnection.cpp:1119`) only filters `onLocalCandidate` callbacks and is never passed to libjuice, which still gathers host candidates and nominates a direct host/host pair. TURN over TCP and TLS are also rejected by `IceTransport::addIceServer`. |
| `ICE-TCP: *` [libdatachannel] | peer bug (n/a) | libjuice (`9924b454`) has three ICE-TCP faults: `tcp_ice_write` (`deps/libjuice/src/tcp.c:77`) returns `-1` instead of `-sockerrno`, `conn_poll.c:347,628` tears down the TCP connection on `-SEAGAIN` (inverted condition) and tests positive `SEAGAIN` (failing bulk 32 KiB DataChannel echoes), and `ice_generate_candidate_sdp` (`deps/libjuice/src/ice.c:369`) rejects `ICE_CANDIDATE_TRANSPORT_TCP_TYPE_PASSIVE` with `"Unknown candidate transport"` when querying the selected pair. |
| `renegotiation: Rust offers a new channel` [gstreamer] | peer off-spec (n/a) | GStreamer 1.24.2 `webrtcbin` answers `a=setup:active` to a renegotiation offer carrying `a=setup:actpass` even when already acting as DTLS server (`passive`, `dtls-transport.client=false`), violating RFC 8842 section 5.3 ("a setup attribute with a value that does not change the previously negotiated DTLS roles"). rtci follows RFC 8842 section 5.2 and restarts DTLS on the role change while GStreamer keeps the old association. The peer detects this at runtime and records `na-peer`. |
| `loss recovery: Rust repairs its video to the peer` [gstreamer] | harness (jitterbuffer/rtpsession config) | GStreamer 1.24.2 `rtpjitterbuffer` enables `rtx-next-seqnum=true` by default, speculatively NACKing `last_seq + 1` across every 33 ms 30 fps inter-frame gap, while `rtpsession` defaults to `bandwidth=0` (64 kbps) and `rtcp-min-interval=5 s`, throttling early NACK feedback to ~1 packet/second under 5% loss. Setting `rtx-next-seqnum=false`, `bandwidth=1 Mbps`, `rtcp-rr-bandwidth=64 kbps` and `rtcp-min-interval=50 ms` lets GStreamer recover cleanly under 5% netem loss. |
| `libwebrtc` peer (`webrtc-sdk/libwebrtc` `m150.7871.06`) | harness + peer limitation (46/50 pass, 4 `na-peer`) | `webrtc-sdk/libwebrtc`'s Linux prebuilt compiles with `-DRTC_DESKTOP_DEVICE` (matching its `RTCPeerConnectionFactory` vtable layout) and requires a PulseAudio server for Linux ADM initialization (`interop/run.sh` starts one headless `pulseaudio` null sink on `/run/rtc-env/pulse/native`). Four cells are cited `na-peer`: `RTCP: *` (no public manual PLI/FIR trigger API), `relay only through coturn over TLS` (`webrtc-sdk` does not expose `PeerConnectionDependencies::tls_cert_verifier` to trust the test CA), `mDNS-hidden peer candidates` (no `MdnsResponderInterface` registered), and `simulcast without MID or RID on the wire` (libwebrtc always writes MID and RID on RID-configured encodings). |
| `publish and subscribe *` [mediasoup 3.34.1] | harness (RFC 6904 extmap + pre-negotiated SCTP) | mediasoup validates unique RTP header extension URIs per media section and rejects duplicate `ssrc-audio-level` lines when an offer carries both clear and RFC 6904 encrypted `a=extmap` entries; `mediasoup-server.mjs` filters encrypted (`urn:ietf:params:rtp-hdrext:encrypt`) duplicates when constructing `rtpParameters`. mediasoup DataProducers/DataConsumers use pre-negotiated SCTP stream IDs (`negotiated: true`) rather than in-band DCEP. |
| `publish and subscribe data channel` [Janus 1.1.2] | peer behaviour (harness) | Janus VideoRoom does not proactively open `"JanusDataChannel"` on a subscriber PeerConnection; the subscriber must create `"JanusDataChannel"` (sending DCEP `DATA_CHANNEL_OPEN`) after setting Janus's offer so Janus marks `dataready = TRUE` and relays publisher messages. |
| `publish and subscribe *` [LiveKit v1.14.0] | peer off-spec, governed by `BehaviourProfile::Chrome` (`rtcp.ssrc-collision-detection`) | LiveKit server v1.14.0 (`pkg/sfu/buffer/buffer.go`) stamps the publisher's own `mediaSSRC` as `SenderSSRC` in upstream RTCP Receiver Reports (`PT=201`, reporting on `mediaSSRC`) and Extended Reports (`PT=207`, RRTR) sent every 1 s. Under RFC 3550 section 8.2 (`rtci`'s `Rfc` default), `RtcpSession` treats that as an SSRC collision, sends BYE, and rotates the sender's SSRC without SDP renegotiation, causing LiveKit's Pion publisher PC to reject the new SSRC (`Incoming unhandled RTP ssrc, failed Simulcast probing`) and stop forwarding after ~1 s. Added `RtcpSessionBuilder::with_rtcp_ssrc_collision_detection` / `DefaultInterceptorOptions::rtcp_ssrc_collision_detection` (`true` in `Rfc`/`StrictRfc`, `false` in `Chrome`, matching libwebrtc `rtcp_receiver.cc::ParseCompoundPacket`, which never rotates SDP-signalled SSRCs on incoming RTCP). With `BehaviourProfile::Chrome`, all 4 LiveKit cells pass with DTLS 1.3 + `X25519MLKEM768` + `SRTP_AEAD_AES_256_GCM`. |
