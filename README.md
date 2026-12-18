# `rtci`

<p align="center">
 <strong>Sans-I/O WebRTC implementation in Rust</strong>
</p>

<p align="center">
 <a href="https://crates.io/crates/rtci"><img alt="crates.io" src="https://img.shields.io/crates/v/rtci.svg"></a>
 <a href="https://docs.rs/rtci"><img alt="docs.rs" src="https://docs.rs/rtci/badge.svg"></a>
 <a href="https://github.com/Brainwires/rtci/actions/workflows/cargo.yml"><img alt="CI" src="https://github.com/Brainwires/rtci/actions/workflows/cargo.yml/badge.svg"></a>
 <a href="#license"><img alt="licence: MIT OR Apache-2.0" src="https://img.shields.io/crates/l/rtci.svg"></a>
 <img alt="MSRV 1.89" src="https://img.shields.io/badge/MSRV-1.89-blue.svg">
</p>

<!-- rtci-lineage:start -->
**rtci** (an RTC implementation) descends from webrtc-rs [`rtc`](https://github.com/webrtc-rs/rtc) as of upstream commit `0fbcaa74` and is developed independently; [FORK.md](FORK.md) lists what it carries over upstream. Its crates were renamed from `rtc` / `rtc-*` to `rtci` / `rtci-*` at 0.1.0. Upstream's licence and copyright notices are retained.
<!-- rtci-lineage:end -->

**rtci** is a WebRTC engine in Rust that does no I/O of its own. You own the sockets, the threads
and the clock; it runs ICE, DTLS, SRTP, SCTP data channels, RTP / RTCP and JSEP negotiation as a
state machine that you hand datagrams and the time, and it tells you what to send and when to wake
it. Nothing in it waits or reads a clock, so a whole session replays deterministically in a test. A
reference socket driver, [`rtci-stream-driver`](examples/stream-driver/README.md), runs it on tokio,
smol or a runtime of your own when you would rather not write the loop.

**Status:** **`1.1.0`** (Semantic Versioning 2.0.0 API stability across 30 workspace crates;
[docs/stability.md](docs/stability.md)), one maintainer, independent external security audit
tracked post-1.0 ([#114](https://github.com/Brainwires/rtci/issues/114)). In use in three Brainwires
applications ([Built with rtci](#built-with-rtci)).

- [Highlights](#highlights)
- [What it does](#what-it-does)
- [Limitations](#limitations)
- [Built with rtci](#built-with-rtci)
- [Relationship to webrtc-rs](#relationship-to-webrtc-rs)
- [Install](#install)
- [Quick start: a data channel with a browser](#quick-start-a-data-channel-with-a-browser)
- [Security](#security)
- [Why sans-I/O](#why-sans-io)
- [Crypto providers](#crypto-providers)
- [Sans-I/O Event Loop Pattern](#sans-io-event-loop-pattern)
- [Driving the Engine](#driving-the-engine)
- [Feeding ICE Candidates](#feeding-ice-candidates)
- [Back-Pressure](#back-pressure)
- [Features](#features)
- [Behaviour profiles](#behaviour-profiles)
- [Examples](#examples)
- [Crates](#crates)
- [Common Use Cases](#common-use-cases)
- [Specification Compliance](#specification-compliance)
- [Documentation](#documentation)
- [Building and Testing](#building-and-testing)
- [Semantic Versioning](#semantic-versioning)
- [Contributing](#contributing)
- [License](#license)

## Highlights

Capabilities shipped in `rtci` and its companion crates (`1.1.0`):

- **Post-quantum hybrid key exchange & CNSA 2.0 / FIPS 140-3 readiness:** `X25519MLKEM768` and
  `SecP384r1MLKEM1024` (RFC 10024) in DTLS 1.3 & TURN over TLS (default between `rtci` peers and
  verified in CI against Chromium and Firefox), optional FIPS 140-3 (`crypto-aws-lc-fips`) and
  FIPS 204 `ML-DSA-87` DTLS 1.3 authentication ([docs/cnsa-2.0.md](docs/cnsa-2.0.md)), plus
  test-verified heap and stack secret-key erasure ([docs/key-erasure.md](docs/key-erasure.md)).
- **Both JSEP/SDP and SDP-less `DirectApi` on one sans-I/O engine:** Full W3C / RFC 9429
  negotiation (`BehaviourProfile::Chrome` for browsers, plus `PeerSession` Perfect Negotiation in
  `rtci-stream-driver`) alongside `RTCPeerConnection::direct_api()` for encrypted SRTP media and
  SCTP data-channel links between servers or SFU nodes with no SDP exchange.
- **End-to-end & header security:** RFC 9605 **SFrame** (`rtci-sframe`), RFC 9335 **Cryptex**
  encrypted RTP header extensions, and a per-connection pluggable `RTCCryptoProvider` (`ring`,
  `aws-lc-rs`, `aws-lc-fips`, or a custom HSM backend — no process-global crypto state).
- **Modern congestion control & media resilience:** GCC with OLS **Trendline** delay estimation,
  **L4S Prague ECN-CE** (RFC 9330 / 9331 / 9332), RFC 8888 and TWCC feedback, pacing, **FlexFEC**
  (RFC 8627 and `flexfec-03`), ULPFEC, RTX, and Simulcast / AV1 & VP9 SVC (Dependency Descriptor,
  `VideoLayersAllocation`).
- **Complete, batteries-optional ecosystem (30 workspace crates, at `1.1.0`):**
  - **Server, kernel offload & streaming building blocks:** sans-I/O `rtci-sfu` (multi-room, RID + SVC
    layer routing, VP8/VP9/AV1 Descriptor rewriting, RFC 6464 active speaker, priority-weighted BWE
    allocation, `DirectApi` cascading & multi-region federation), single-port multi-core `ShardPool` /
    `UfragMux` (`SO_REUSEPORT`), `rtci-whip` (RFC 9725 WHIP/WHEP with ICE restart and DataChannels),
    hardened `rtci-turn` server + **`rtci-turn-ebpf`** (Linux XDP / TC kernel-offload TURN fast path),
    **`rtci-record`** (A/V WebM / fMP4 live recording & DVR), **`rtci-ingest`** (RTMP / SRT ingest),
    and **`rtci-moq`** (sans-I/O IETF MoQ Transport).
  - **Native media, capture & C/C++ FFI:** `rtci-video` (simulcast/SVC rate allocators, adaptation,
    A/V lip-sync, software & runtime-probed HW codecs including VideoToolbox, VA-API, NVENC/NVDEC,
    Media Foundation), `rtci-audio` (pure-Rust Opus, WebRTC AEC3/NS/AGC2, adaptive jitter buffer,
    G.711/DTMF), `rtci-capture` (camera, cross-platform screen capture, SIMD scaling and colorspace
    conversion), and `rtci-c` (C11 / C++17 opaque-handle FFI with CMake & `pkg-config`).
- **Formal verification, deterministic simulation & #1 measured performance across all 7 WebRTC stacks:**
  Zero ambient clocks (`rtci-simnet`), 8,600+ tests, 170 fuzz targets, **11 machine-checked Lean 4
  verification modules** ([`formal/lean/`](formal/lean/README.md) — **125 headline theorems**, `0 sorry`,
  `0` custom axioms, 111,000+ randomized differential oracle ops across 10 crates + end-to-end
  `RTCPeerConnection` session trace conformance), 17 Kani harnesses, 6-browser cross-platform real
  browser interop ([docs/interop.md](docs/interop.md)), clause-by-clause audit against 114 specifications,
  and reproducible CI benchmarks ([BENCHMARK.md](BENCHMARK.md) — **4.78 Gbit/s** 64 KiB
  / **5.32 Gbit/s** 10-channel data channel, **35 µs** p50 DC RTT, **1.53 ms** p50 PQ setup,
  **1.05 ms** ICE restart failover, **102.7 Mbit/s** 50 ms WAN DC & **100%** 100 ms / 2% WAN media,
  **2.49 ms** p99 SFU `1→100` fanout, **1.16 ms p99 / 33.5 MiB RSS** live `rtci-sfu` beating C++
  `mediasoup` and Go `LiveKit`, **1,622 Mbit/s** `rtci-turn` beating `coturn` by +37% plus
  **4.82 Gbit/s / 0.687 Mpps** `rtci-turn-ebpf` kernel offload at `0.00` userspace CPU, and
  **27.1 KiB/peer** idle RSS at 5,000 concurrent pairs).

## What it does

- **ICE**: full and lite agents, trickle, restart, ICE-TCP (active, passive, simultaneous open) and
  mDNS candidates; the engine gathers server-reflexive and relayed candidates itself, with TURN over
  UDP, TCP, TLS and DTLS.
- **DTLS 1.3 and 1.2** (1.3 preferred, 1.2 fallback), DTLS-SRTP, SRTP / SRTCP with AES-GCM and
  Cryptex. Hybrid post-quantum key exchange (X25519MLKEM768, SecP384r1MLKEM1024, RFC 10024) in
  DTLS 1.3 and TURN over TLS: the default between rtci peers, and what Chromium and Firefox
  negotiate with rtci (see [Limitations](#limitations) for WebKit).
- **Data channels** over SCTP (RFC 8831, RFC 8832), reliable and partially reliable, with I-DATA
  interleaving.
- **RTP / RTCP**: NACK and RTX, transport-wide and RFC 8888 congestion feedback, GCC congestion
  control with a pacer, FlexFEC and ULPFEC, simulcast, SVC signalling and W3C `getStats`.
- **Behaviour profiles**: the defaults follow the RFCs; `BehaviourProfile::Chrome` takes
  libwebrtc's choice wherever the two differ, which is the profile to use toward browsers.
- **Pluggable cryptography**: ring (default) or aws-lc-rs built in, or a provider of your own.

How it is checked: about 8,600 tests; interop in CI against Chromium, Firefox and WebKit
(Playwright, Linux) and against Pion, str0m and aiortc ([docs/interop.md](docs/interop.md));
170 fuzz targets; 11 Lean 4 formal verification modules (125 headline theorems + Rust differential
oracle & session trace monitor in [`formal/lean/`](formal/lean/README.md)); and a clause-by-clause
self-audit against 114 specifications, each row naming its code and test
([docs/conformance-status.md](docs/conformance-status.md)). The audit is the
project's own, not a certification. Performance: a harness that compares rtci with str0m,
webrtc-rs, Pion and libdatachannel is in [benchmarks/compare](benchmarks/compare/README.md);
reproducible A/B results are tracked in [BENCHMARK.md](BENCHMARK.md).

## Limitations

- **No codecs in the core engine.** `rtci` itself is the sans-I/O transport: its frame-level API
  (`rtci::frame`, [docs/media.md](docs/media.md)) takes and delivers whole encoded frames. When you
  want ready-made native media pipelines, the workspace publishes companion crates beside it:
  [`rtci-video`](rtci-video/README.md) (receive jitter buffer/playout, simulcast & SVC rate
  allocators, quality/cadence adaptation, A/V lip-sync, and opt-in SW/HW codecs),
  [`rtci-audio`](rtci-audio/README.md) (pure-Rust Opus, WebRTC AEC3/NS/AGC2, audio I/O), and
  [`rtci-capture`](rtci-capture/README.md) (camera, screen capture, SIMD scaling & conversion).
- **C / C++ bindings are newer than the Rust API.** [`rtci-c`](rtci-c/README.md) provides a
  panic-safe opaque-handle C11 / C++17 FFI (`RTCI_ABI_VERSION`, `cbindgen` header, CMake and
  `pkg-config`), covering peer connections, data channels, and RTP tracks; advanced Rust-only
  extension points (`RTCCryptoProvider`, custom interceptors) remain Rust-native.
- **Browser coverage** runs real browsers in CI across Linux (Chromium, Firefox, WebKit), macOS
  (Safari, Chromium), Windows (Chromium, Edge), and iOS Simulator Safari
  ([docs/interop.md](docs/interop.md)); H.264 with Firefox still depends on Cisco's OpenH264 plugin.
- **Talking to browsers? Use the `Chrome` profile.** The default profile is RFC-first: toward a peer
  without I-DATA (every browser) a data channel `send` over 16 KiB fails (RFC 8831 section 6.6),
  and browsers refuse its `max-bundle` offers with more than one m= section (the RFC 9143 form of
  bundle-only sections). The bare
  `RTCPeerConnectionBuilder::new()` has no congestion control either:
  `register_default_interceptors` adds NACK, TWCC, GCC and the pacer.
- **Post-quantum with browsers: Chromium and Firefox yes, WebKit/Safari not yet.** In CI, Chromium
  and Firefox negotiate DTLS 1.3 with the hybrid X25519MLKEM768 with rtci in both DTLS roles;
  WebKit/Safari negotiates DTLS 1.3 with a classical group. Every run records the group per browser
  build ([docs/interop.md](docs/interop.md#browsers-dtls-version-and-key-exchange-group)).
  Authentication is classical (ECDSA certificates) with browsers; FIPS 204 `ML-DSA-87` DTLS 1.3
  authentication is supported between `rtci` peers ([docs/cnsa-2.0.md](docs/cnsa-2.0.md)).
- **External security audit.** No independent third-party audit has been completed yet (tracked in
  [#114](https://github.com/Brainwires/rtci/issues/114); scope in
  [docs/security-audit-scope.md](docs/security-audit-scope.md)).

## Built with rtci

Three Brainwires applications run their calls, remote desktop, and live streaming on rtci:

- **[ParolNet](https://parol.social)** ([source](https://github.com/Brainwires/parol-social)):
  end-to-end encrypted messaging, voice and video calls, file transfer and screen share, with no
  account, no phone number and no email. Its native clients (the desktop app and its headless
  client core) make their calls and connections with rtci and `rtci-stream-driver`, and talk to
  browsers running its web app; calls between its native clients negotiate DTLS 1.3 with the
  X25519MLKEM768 hybrid key exchange.
- **[ReachMyDevice / rtci-access](https://reachmy.dev)** ([source](https://github.com/Brainwires/rtci-access)):
  remote desktop. The host, on rtci, sends the screen as an H.264/AV1 video track and exchanges
  control and input on a data channel, peer to peer, with TURN only when a direct path fails;
  viewers connect from a native app (also rtci) or from a browser.
- **[rtci-live](https://github.com/Brainwires/rtci-live)**:
  low-latency live broadcast platform combining WHIP/WHEP, RTMP/SRT ingest (`rtci-ingest`),
  live WebM/fMP4 DVR recording (`rtci-record`), moderated DataChannel chat, and browser-to-browser
  P2P WebRTC swarm chunk offloading (`RTCDataChannel` + Ed25519 verification).

## Relationship to webrtc-rs

rtci is a fork of [webrtc-rs/rtc](https://github.com/webrtc-rs/rtc), the sans-I/O WebRTC stack by
Rain Liu and the webrtc-rs contributors, taken at upstream commit `0fbcaa74`. It was forked to make
changes that reach across the whole engine faster than they could be reviewed upstream: DTLS 1.3,
ICE-TCP and TURN over TCP / TLS inside the engine, congestion control, and RFC conformance checked
clause by clause. Fixes were offered upstream as pull requests (34 across `webrtc-rs/rtc` and
`webrtc-rs/webrtc`; none was merged), and the fork keeps taking upstream changes that apply. Upstream
is a good choice too; [FORK.md](FORK.md) lists what differs. The licence files keep upstream's
copyright notice (WebRTC.rs).

## Install

### Prerequisites

- **Rust 1.89 or newer** (edition 2024), from [rustup](https://rustup.rs).
- **A C compiler.** The default crypto provider, ring, compiles C and assembly: `cc`/`clang` on
  Linux and the BSDs (`build-essential` on Debian/Ubuntu), the Xcode command line tools on macOS
  (`xcode-select --install`), MSVC build tools on Windows. No CMake, no OpenSSL, no other system
  library.
- **Only with `crypto-aws-lc-rs`:** what aws-lc-sys needs: a C compiler and, on some targets, CMake
  (and NASM on Windows); see aws-lc-rs's platform requirements.
- **To run the quick start:** a desktop browser (Chrome, Firefox or Safari) on the same machine or
  LAN. Connecting across NATs needs a STUN server on both sides, and some networks need TURN.
  rtci is the client side of both, and ships both servers as examples:
  [`examples/stun-server`](examples/stun-server/README.md) and
  [`examples/turn-server`](examples/turn-server/README.md) (on `rtci_turn::server`; not yet
  production-proven, [#117](https://github.com/Brainwires/rtci/issues/117)). Any standard server
  works too, for example [coturn](https://github.com/coturn/coturn) for STUN and TURN.

### Dependencies

To try the quick start, clone the repository and run it there:

```bash
git clone https://github.com/Brainwires/rtci && cd rtci
cargo run -p rtci-stream-driver --example browser-data-channel
```

To use the same code in a crate of your own:

```toml
[dependencies]
rtci = "1.1"
# The socket driver the quick start uses (optional: the engine runs without it). Its default
# features, `peer` and `runtime-tokio`, are the ones the quick start needs.
rtci-stream-driver = "1.1"
# What the quick start itself uses: the tokio main function, and base64 for copy and paste.
tokio = { version = "1", features = ["macros", "rt"] }
base64 = "0.22"
```

The minimum supported Rust version, 1.89, is the `rust-version` in the manifests; CI's MSRV job
builds with it. The [Features](#features) section lists the optional features; the quick start
needs none.

## Quick start: a data channel with a browser

[`examples/stream-driver/examples/browser-data-channel.rs`](examples/stream-driver/examples/browser-data-channel.rs),
compiled by CI with the rest of the workspace, connects rtci to a browser over a data channel. Check
the [prerequisites](#prerequisites) first. The browser and rtci exchange the offer and the answer
by copy and paste; `PeerDriver` binds the UDP sockets on the default route's interface and gathers
the local candidates, so the program only signals and reads events.

1. Run it (from a clone of the repository):

   ```bash
   cargo run -p rtci-stream-driver --example browser-data-channel
   ```

2. Open the developer console of a browser on the same machine or LAN (any page; F12, or
   Cmd-Option-J / Cmd-Option-K on macOS) and paste the JavaScript the program prints. Chrome and
   Firefox refuse the first paste into a console until you type `allow pasting` and press Enter;
   do that, then paste again.
3. The console logs the browser's offer as several lines of base64. Copy them all into the
   terminal where the program runs, then press Enter on an empty line. (A file holding the offer
   works too: paste its path instead.)
4. The program prints a line `answer("...")`. Paste it into the browser's console.

The terminal then shows:

```text
connection: connecting
connection: connected
data channel 0 open
browser says: hello from the browser
```

and the browser's console `connection: connected` and `rtci says: echo: hello from the browser`.
Everything the browser sends on the channel comes back with `echo: ` in front
(`dc.send("hi")` in the console); the program exits when the browser closes the connection
(`pc.close()`, or closing the tab).

**If it stays `connecting`:**

- **Different networks.** Without a STUN or TURN server the two sides only find each other on the
  same machine or LAN. Give the program a server on the command line and it gives the same one to
  the browser in the JavaScript it prints:
  `cargo run -p rtci-stream-driver --example browser-data-channel -- stun:stun.example.org:3478`,
  or for TURN `... -- turn:turn.example.org:3478 <username> <password>`.
- **mDNS.** Chrome and Firefox hide their own host addresses behind `<uuid>.local` names, which rtci
  resolves with mDNS (multicast on UDP 5353) on the local link. A firewall or a VPN that blocks it
  leaves rtci without the browser's address; allow UDP 5353, or give both sides a STUN server
  (above).

**Why the `Chrome` profile.** The default behaviour profile follows the RFCs, and some of its
choices are ones browsers do not accept (see [Limitations](#limitations)). `BehaviourProfile::Chrome`
takes libwebrtc's choice wherever the two differ; use it whenever the peer is a browser. The
`chrome-defaults` cargo feature makes it the default for a whole build, which the quick start does
not need ([Behaviour profiles](#behaviour-profiles)).

```rust,ignore
//! A data channel with a browser: the README's quick start.
//!
//! `PeerDriver` owns the sockets and gathers the local candidates; the application only
//! signals (here, by copy and paste) and reads events. The connection uses the `Chrome`
//! behaviour profile, the one to start from when the peer is a browser.
//!
//! 1. `cargo run -p rtci-stream-driver --example browser-data-channel`
//!    (optionally followed by a STUN or TURN URL, and for TURN its user name and password).
//! 2. In a browser's developer console (any page), paste the JavaScript this program prints.
//!    Copy the offer it logs (several lines) into this program, then press Enter on an empty
//!    line. A file holding the offer works too: give its path instead.
//! 3. Paste the `answer("...")` line this program prints into the console.
//!
//! The browser sends "hello from the browser"; this program answers every message with an
//! echo, and exits when the browser closes the connection.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rtci::interceptor::Registry;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::configuration::{BehaviourProfile, RTCConfigurationBuilder};
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::{RTCIceGatheringState, RTCPeerConnectionState};
use rtci::peer_connection::transport::RTCIceServer;
use rtci::sansio::Protocol;
use rtci_stream_driver::peer::{PeerDriver, PeerDriverConfig};
use rtci_stream_driver::sockets::AddressSelection;
use std::io::BufRead;
use std::time::{Duration, Instant};

// `ICE_SERVERS` is replaced with the servers given on the command line (none: `[]`). The
// offer is logged in lines of 64 characters, which a terminal takes whole when pasted.
const BROWSER: &str = r#"(async () => {
  const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
  const dc = pc.createDataChannel("chat");
  dc.onopen = () => dc.send("hello from the browser");
  dc.onmessage = (e) => console.log("rtci says:", e.data);
  pc.onconnectionstatechange = () => console.log("connection:", pc.connectionState);
  window.answer = (b64) => pc.setRemoteDescription({ type: "answer", sdp: atob(b64) });
  await pc.setLocalDescription();
  await new Promise((r) => pc.iceGatheringState === "complete" ? r() :
    pc.addEventListener("icegatheringstatechange", () => pc.iceGatheringState === "complete" && r()));
  console.log(btoa(pc.localDescription.sdp).match(/.{1,64}/g).join("\n"));
})();"#;

/// A JavaScript string literal of `s`.
fn js(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The offer: lines up to an empty line (or the end of input), or the file the first line
/// names.
fn read_offer() -> Result<String, Box<dyn std::error::Error>> {
    let mut text = String::new();
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() {
            if text.is_empty() {
                continue;
            }
            break;
        }
        if text.is_empty() && std::path::Path::new(line).is_file() {
            text = std::fs::read_to_string(line)?;
            break;
        }
        text.push_str(line);
    }
    text.retain(|c| !c.is_whitespace());
    Ok(String::from_utf8(BASE64.decode(text)?)?)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Optional: a STUN or TURN server for both sides, to connect across NATs.
    // `-- stun:stun.example.org:3478` or `-- turn:turn.example.org:3478 user password`.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let ice_servers: Vec<RTCIceServer> = match args.as_slice() {
        [] => vec![],
        [url] => vec![RTCIceServer {
            urls: vec![url.clone()],
            ..Default::default()
        }],
        [url, username, credential] => vec![RTCIceServer {
            urls: vec![url.clone()],
            username: username.clone(),
            credential: credential.clone(),
        }],
        _ => return Err("arguments: [URL [USERNAME CREDENTIAL]]".into()),
    };
    let browser_servers = ice_servers
        .iter()
        .map(|s| {
            if s.username.is_empty() {
                format!("{{ urls: {} }}", js(&s.urls[0]))
            } else {
                format!(
                    "{{ urls: {}, username: {}, credential: {} }}",
                    js(&s.urls[0]),
                    js(&s.username),
                    js(&s.credential)
                )
            }
        })
        .collect::<Vec<_>>()
        .join(", ");

    // The Chrome profile: libwebrtc's choice wherever an RFC and Chrome differ.
    let profile = BehaviourProfile::Chrome;
    let mut media_engine = MediaEngine::for_profile(profile);
    media_engine.register_default_codecs()?;
    let registry = register_default_interceptors(Registry::new(), &mut media_engine)?;
    let pc = RTCPeerConnectionBuilder::new()
        .with_configuration(
            RTCConfigurationBuilder::new()
                .with_ice_servers(ice_servers)
                .build(),
        )
        .with_setting_engine(
            SettingEngineBuilder::new()
                .with_behaviour_profile(profile)
                .build(),
        )
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build(Instant::now())?;
    // Host candidates on the default route's interface, read from the host.
    let mut driver = PeerDriver::new(pc, PeerDriverConfig::on_interfaces(AddressSelection::new()));

    let browser = BROWSER.replace("ICE_SERVERS", &format!("[{browser_servers}]"));
    println!("Paste this into the browser's console:\n\n{browser}\n");
    println!("Then paste the offer it logs here, and press Enter on an empty line:");
    let offer = read_offer()?;

    let now = Instant::now();
    driver
        .pc_mut()
        .set_remote_description(now, RTCSessionDescription::offer(offer)?)?;
    let answer = driver.pc_mut().create_answer(None)?;
    driver.pc_mut().set_local_description(now, answer)?;

    let mut answered = false;
    loop {
        driver.step(Duration::from_millis(20)).await?;
        while let Some(event) = driver.poll_event() {
            match event {
                // The answer goes out once it lists every local candidate (no trickling over
                // copy and paste).
                RTCPeerConnectionEvent::OnIceGatheringStateChangeEvent(
                    RTCIceGatheringState::Complete,
                ) if !answered => {
                    let sdp = driver.pc().local_description().ok_or("no answer")?.sdp;
                    println!(
                        "\nIn the browser's console:\n\nanswer(\"{}\")\n",
                        BASE64.encode(sdp)
                    );
                    answered = true;
                }
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    println!("connection: {state}");
                    if matches!(
                        state,
                        RTCPeerConnectionState::Closed | RTCPeerConnectionState::Failed
                    ) {
                        return Ok(());
                    }
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                    println!("data channel {id:?} open");
                }
                _ => {}
            }
        }
        while let Some(read) = driver.pc_mut().poll_read() {
            if let RTCMessage::DataChannelMessage(id, message) = read.message {
                let text = String::from_utf8_lossy(&message.data).into_owned();
                println!("browser says: {text}");
                if let Some(mut channel) = driver.pc_mut().data_channel(id) {
                    channel.send_text(Instant::now(), format!("echo: {text}"))?;
                }
            }
        }
    }
}
```

## Security

What can be checked in this repository:

- **DTLS 1.3 and 1.2.** DTLS 1.3 (RFC 9147) is offered first, with DTLS 1.2 as the fallback; a
  peer connection offers only AEAD cipher suites by default. Finished messages, cookies, binders and the SRTP
  and STUN authentication tags are compared in constant time (`rtci_crypto::constant_time_eq`, on
  `subtle`); record sequence numbers stop at 2^48 - 1, and SRTP refuses packets past a master
  key's lifetime. Secret keys are erased when dropped, and tests measure it on the heap and on
  the stack ([docs/key-erasure.md](docs/key-erasure.md)). An application that requires
  post-quantum key exchange sets `DtlsSettings::with_require_post_quantum_key_exchange`:
  DTLS 1.3 with a hybrid group, or no handshake. For CNSA 2.0 deployments (DTLS 1.3 only,
  `SecP384r1MLKEM1024`, `TLS_AES_256_GCM_SHA384`, `SRTP_AEAD_AES_256_GCM`, FIPS 204 `ML-DSA-87`,
  `sha-384` fingerprints, and optional FIPS 140-3 via `crypto-aws-lc-fips`), use
  `SettingEngineBuilder::with_cnsa_2_0` ([docs/cnsa-2.0.md](docs/cnsa-2.0.md)).
- **Fuzzing & Formal Verification.** 170 cargo-fuzz targets in 16 fuzz crates (including stateful
  targets for DTLS, SCTP, ICE, TURN, mDNS, SRTP, SFrame, data channels, a whole peer connection, and
  `lean_oracle_diff`), plus 11 machine-checked Lean 4 verification modules (`125` headline theorems,
  `0 sorry`, `0` custom axioms) with Rust differential oracles across 10 crates and end-to-end
  session trace conformance ([`formal/lean/`](formal/lean/README.md)) and 17 Kani harnesses. The
  release gate of `.github/workflows/fuzz.yml` builds and runs every target;
  `scripts/check-fuzz-registry.py` fails CI when a target is not built or not run; committed crash
  inputs are replayed by `cargo test`. The OSS-Fuzz project files are in [`oss-fuzz/`](oss-fuzz/);
  the project is not enrolled in OSS-Fuzz yet.
- **Dependencies.** `cargo deny` checks advisories, licences and sources on every pull request
  (`.github/workflows/audit.yml`).
- **Published advisories.**

  | Advisory | Affected | Fixed in |
  | --- | --- | --- |
  | [GHSA-xrh4-9crw-x4p9](https://github.com/Brainwires/rtci/security/advisories/GHSA-xrh4-9crw-x4p9): DTLS 1.2, a forged ChangeCipherSpec ends an established association without keys | `rtci-dtls`, `rtci` 0.1.0 to 0.4.0 | 0.4.1 |
  | [GHSA-qj4c-qcw2-j445](https://github.com/Brainwires/rtci/security/advisories/GHSA-qj4c-qcw2-j445): DTLS 1.3, forged unprotected handshake, alert and ACK records end or stall the handshake without keys | `rtci-dtls`, `rtci` 0.1.0 to 0.6.8 | 0.6.9 |

- **Supported versions.** `1.1.x` (plus `1.0.x` during transition) receive fixes; older
  releases do not ([SECURITY.md](SECURITY.md#supported-versions)).
- **Not done.** There has been no external security audit; the checks above are the project's own.
  [docs/security-review-brief.md](docs/security-review-brief.md) and
  [docs/security-audit-scope.md](docs/security-audit-scope.md) set out the scope, threat model,
  cryptographic inventory and known limits for one.

**Reporting a vulnerability:** privately, through GitHub's
[private vulnerability reporting](https://github.com/Brainwires/rtci/security/advisories/new), not
in a public issue. [SECURITY.md](SECURITY.md) says what to include and what to expect.

## Why sans-I/O

- **Any runtime, or none**: tokio and smol through the reference driver (`runtime-tokio`,
  `runtime-smol`), any other through its `Runtime` trait (`examples/custom-runtime`), or blocking I/O
  on your own loop
- **Control**: the application decides threading, scheduling and I/O multiplexing
- **Testable**: the protocol logic runs in tests without a network, and with no ambient clock (every
  method that needs the time takes an `Instant`), a whole session is reproducible
- **Embeddable**: it fits into existing networking code

## Crypto providers

All cryptography goes through a pluggable [`RTCCryptoProvider`]. Two built-in providers ship with the crate and the
Cargo features are **additive**: enabling both builds, and `ring` is preferred when both are on:

```toml
# Default: the ring provider. Like ring, it compiles C and assembly with the `cc` crate, so the
# build needs a C compiler (cc, clang or MSVC); no CMake and no system library.
rtci = "1.1"

# aws-lc-rs instead: aws-lc-sys builds AWS-LC (C), with a C compiler and, on some targets,
# CMake (and NASM on Windows); see aws-lc-rs's platform requirements.
rtci = { version = "1.1", default-features = false, features = ["crypto-aws-lc-rs"] }

# FIPS 140-3 mode via aws-lc-fips-sys (requires CMake, Go, Perl, and Ninja/Make; see docs/cnsa-2.0.md).
rtci = { version = "1.1", default-features = false, features = ["crypto-aws-lc-fips"] }
```

The default graph carries two copies of ring's code. rtci's own cryptography uses
[`rtci-ring`](https://github.com/Brainwires/rtci-ring) 0.17.14, rtci's fork of ring 0.17.14 that
overwrites an RSA key pair's heap limbs before freeing them (its `RTCI-FORK.md` lists the change;
[docs/key-erasure.md](docs/key-erasure.md) the reason). Upstream `ring` 0.17.14 comes in through
rustls, rustls-webpki and rcgen (TURN over TLS, certificate verification and certificate
generation) and does not have that erasure.

There is **no process-global provider to install**. The provider is selected per peer connection through
`SettingEngine::set_crypto_provider`, so two peer connections in one process may use different ones. Applications
needing OpenSSL, a FIPS-validated module, an HSM, or a platform backend can implement the public traits themselves and
validate the result against the bundled conformance suite (`rtci_crypto::conformance::assert_provider`, behind the
`test-support` feature). The other features: `turn-tls-webpki-roots` (the Mozilla roots for TURN over TLS), `ecdsa-rfc6979`
(RFC 6979 deterministic ECDSA for the certificate key, RFC 8446 appendix C.3: RustCrypto's `p256` / `p384`, selected by
`DtlsSettings::with_deterministic_ecdsa` and the `StrictRfc` profile, which needs it) and `openssl` /
`vendored-openssl` (an OpenSSL AES-CTR cipher for SRTP). `pem` changes nothing: PEM certificate import and
export is always built, and the feature is kept so that dependents that enable it still build.

[`RTCCryptoProvider`]: rtci-crypto/README.md

## Sans-I/O Event Loop Pattern

The event loop is the [`sansio::Protocol`] trait implemented by `RTCPeerConnection`: **bring the trait into scope with
`use rtci::sansio::Protocol;` or none of these methods will resolve.**

| Method | Direction | What it does |
| --- | --- | --- |
| `handle_read(TaggedBytesMut)` | in | Feed one received UDP/TCP datagram, tagged with its 5-tuple and arrival instant |
| `poll_write() -> Option<TaggedBytesMut>` | out | Take the next packet to put on the wire; drain until `None` |
| `poll_read() -> Option<TaggedRTCMessage>` | out | Take the next inbound RTP/RTCP/data-channel message for the application |
| `poll_event() -> Option<RTCPeerConnectionEvent>` | out | Take the next state change or notification |
| `poll_timeout() -> Option<Instant>` | out | Next deadline for retransmissions, keepalives and ICE checks |
| `handle_timeout(Instant)` | in | Tell the connection a deadline has passed |
| `handle_write(TaggedRTCMessage)` | in | Queue an outbound RTP/RTCP/data-channel message |
| `close()` | in | Shut the connection down |

After `close()` keep the loop running for the connection until `poll_timeout()` returns `None`:
drain `poll_write` onto the socket, feed what arrives with `handle_read`, call `handle_timeout`
at `poll_timeout`. A closed connection does nothing else, but the engine's TURN allocations over
UDP are deleted with a Refresh of LIFETIME 0 that is an ordinary STUN transaction (RFC 8656
section 8, RFC 8489 section 6.2.1): it is retransmitted, a 438 is answered with the new nonce,
and an Allocate still under way is followed and its allocation deleted. Each one done raises
`OnTurnAllocationReleased` with the local address it used; when `poll_timeout()` is `None` the
socket is free for another connection, whose Allocate on the same 5-tuple would otherwise be
refused with 437 while the old allocation lives (up to its lifetime, 10 minutes by default).
Dropping a connection without `close()` sends nothing.

TURN credentials that expire (a TURN REST API username, `<expiry>:<id>`) are rotated on a live
connection with `rotate_ice_servers(now, servers)` and one offer / answer round: the peer sees an
ICE restart (same connection, new ice-ufrag, same DTLS fingerprint). For no gap, bind a second
UDP socket and add its host candidate after `create_offer` and before `set_local_description`
of the restart offer: the new allocation is made from it, the old one relays until the new pair
carries the data and is then deleted, and `OnTurnAllocationReleased` names the old socket, which
the application may then close. With one socket the old allocation is released first
(`OnTurnAllocationReplacedInPlace`). After the restart, re-send your host candidates to the peer
(a candidate kept across the restart is not announced again).

**Re-allocating on the same socket after a release.** A TURN server refuses an Allocate on a
5-tuple whose allocation it still holds (437), and some servers (coturn) hold a released one for
a second more. What the engine does about it, the setting that waits longer
(`TurnSettings::with_reallocation_delay`) and the rules for an application that runs
its own TURN client: [docs/turn-reallocation.md](docs/turn-reallocation.md).

`handle_event` is also part of the trait, but `RTCEvent` is currently uninhabited: no value of it can be constructed,
so there is nothing to call it with. It exists so the signature is already right when the first inbound event variant
is added.

Order matters only in that `poll_write` should be drained after anything that could have produced output:
`handle_read`, `handle_timeout`, `handle_write`, and the negotiation calls all queue packets rather than sending them.

[`sansio::Protocol`]: https://docs.rs/sansio/latest/sansio/trait.Protocol.html

### Event Loop Example

```rust,no_run
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::event::{RTCPeerConnectionEvent, RTCTrackEvent};
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::transport::RTCIceServer;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci::sansio::Protocol;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use bytes::BytesMut;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Build the peer connection. `build` takes the instant the session starts.
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_configuration(
            RTCConfigurationBuilder::new()
                .with_ice_servers(vec![RTCIceServer {
                    urls: vec!["stun:stun.l.google.com:19302".to_string()],
                    ..Default::default()
                }])
                .build(),
        )
        .build(Instant::now())?;

    // 2. Signaling: every description call also takes the current instant.
    let offer = pc.create_offer(None)?;
    pc.set_local_description(Instant::now(), offer.clone())?;
    // send `offer.sdp` over your signaling channel, then:
    //   let answer = RTCSessionDescription::answer(answer_sdp)?;
    //   pc.set_remote_description(Instant::now(), answer)?;

    // 3. You own the socket. Bind it to a concrete address of this host (here the program's
    //    first argument, loopback by default), the one you add as a host candidate ("Feeding
    //    ICE Candidates"): `local_addr` below must be a local candidate's address, and a
    //    socket bound to 0.0.0.0 reports 0.0.0.0:port, which none is.
    let host_ip: IpAddr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1".to_owned())
        .parse()?;
    let socket = UdpSocket::bind(SocketAddr::new(host_ip, 0)).await?;
    let local_addr = socket.local_addr()?;
    let mut buf = vec![0u8; 2000];
    const DEFAULT_TIMEOUT: Duration = Duration::from_secs(86400);

    loop {
        // Drain everything the connection wants to send.
        while let Some(msg) = pc.poll_write() {
            socket.send_to(&msg.message, msg.transport.peer_addr).await?;
        }

        // Drain state changes and notifications.
        while let Some(event) = pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    println!("connection state: {state}");
                    if state == RTCPeerConnectionState::Failed {
                        return Ok(());
                    }
                }
                RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                    println!("new track: {}", init.track_id);
                }
                // RTCPeerConnectionEvent is #[non_exhaustive].
                _ => {}
            }
        }

        // Drain inbound application messages. `poll_read` yields a *tagged* message:
        // `now` is when the packet was observed at the socket, not when you drained it.
        while let Some(TaggedRTCMessage { now, message }) = pc.poll_read() {
            match message {
                RTCMessage::RtpPacket(track_id, _packet) => {
                    println!("RTP on track {track_id} at {now:?}");
                }
                RTCMessage::RtcpPacket(receiver_id, _packets) => {
                    println!("RTCP for receiver {receiver_id:?}");
                }
                RTCMessage::DataChannelMessage(channel_id, _msg) => {
                    println!("data-channel message on {channel_id:?}");
                }
                // RTCMessage is #[non_exhaustive].
                _ => {}
            }
        }

        // Wait for whichever comes first: a packet or the next protocol deadline.
        let timeout = pc.poll_timeout().unwrap_or(Instant::now() + DEFAULT_TIMEOUT);
        let delay = timeout.saturating_duration_since(Instant::now());
        if delay.is_zero() {
            pc.handle_timeout(Instant::now())?;
            continue;
        }

        tokio::select! {
            biased;

            _ = tokio::time::sleep(delay) => {
                pc.handle_timeout(Instant::now())?;
            }
            Ok((n, peer_addr)) = socket.recv_from(&mut buf) => {
                pc.handle_read(TaggedBytesMut {
                    now: Instant::now(),
                    transport: TransportContext {
                        local_addr,
                        peer_addr,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    message: BytesMut::from(&buf[..n]),
                })?;
            }
        }
    }
}
```

## Driving the Engine

An application author writes one loop around the connection. It has two halves; the second is
needed only when the engine is to run TCP (ICE-TCP candidates, TURN over TCP or TLS) itself.

**Datagrams** (the loop above): every UDP datagram read goes to `handle_read`, everything from
`poll_write` goes out, deadlines go through `poll_timeout` / `handle_timeout`. A datagram
tagged `TransportProtocol::TCP` there is one the application framed itself, for a TCP candidate
it added on its own.

**The local address of a datagram.** The `local_addr` of a datagram given to `handle_read` is
the address of the local *candidate* it arrived on, not necessarily the socket's own address:
the ICE agent matches it exactly against its local candidates (RFC 8445 section 7.3.1.4) and
discards anything else with "Discarded message, not a valid local candidate". Two cases trip
ported code:

- **A socket bound to the unspecified address** (`0.0.0.0:port`, `[::]:port`) must report the
  concrete local address each datagram was received on (its destination address, from
  `IP_PKTINFO` / `IPV6_RECVPKTINFO` or the platform's equivalent), which is the host
  candidate's address; `socket.local_addr()` matches no host candidate. Or bind one socket per
  local address, as `rtci-stream-driver`'s `PeerDriver` does (`PeerDriverConfig::addresses`).
  A datagram that only "works" on `0.0.0.0:port` does so by accident: a server-reflexive
  candidate whose related address is `0.0.0.0:port` matches it.
- **A datagram relayed by a TURN allocation the application runs**
  (`with_relay_gathering(RelayGathering::Application)`, relay candidate added with
  `add_local_candidate`) carries `local_addr` = the relayed address (the relay candidate's
  address), `peer_addr` = the peer from the Data indication or the channel. In the other
  direction, a datagram from `poll_write` whose `transport.local_addr` is the relayed address
  goes through the allocation (Send indication or ChannelData to `transport.peer_addr`), not
  out of a socket. This is what the engine does for the allocations it runs itself.

```text
// wildcard-bound socket: the destination address of the datagram, not 0.0.0.0:port
let local_addr = SocketAddr::new(destination_ip /* IP_PKTINFO */, socket.local_addr()?.port());
// relayed by the application's TURN client
pc.handle_read(TaggedBytesMut { now, message: payload, transport: TransportContext {
    local_addr: relayed_addr, peer_addr: peer, transport_protocol: TransportProtocol::UDP, ecn: None } })?;
// and out
while let Some(msg) = pc.poll_write() {
    if msg.transport.local_addr == relayed_addr { turn.send_to(&msg.message, msg.transport.peer_addr)?; }
    else { socket_of(msg.transport.local_addr).send_to(&msg.message, msg.transport.peer_addr)?; }
}
```

**Streams** (`rtci::shared::stream`): the engine names its TCP connections and listeners by id
and the application only owns the sockets. After each input:

```text
while let Some(command) = pc.poll_stream_command()  { /* Listen, Connect, Close, Reset, Resolve */ }
while let Some(transmit) = pc.poll_stream_transmit() { /* write transmit.data on transmit.id */ }
// what the sockets did:
pc.handle_stream_event(now, event)?;   // Listening, Connected, Written, Closed, Reset, Resolved, ...
pc.handle_stream_accepted(now, listener, local, remote)   // Some(id), or None: close the socket
pc.handle_stream_read(now, id, &bytes)?;                  // any piece size; the engine reassembles
```

Once the application serves this interface, the engine gathers ICE-TCP candidates (RFC 6544),
runs TURN over TCP and TLS (with RFC 6062 TCP allocations), STUN over TCP and TLS, name
resolution through the driver and back-pressure; an application that never polls it gets no TCP
candidate and nothing changes. What it does in detail, and when to poll it relative to the end of
candidates: [docs/streams.md](docs/streams.md).

**What is engine and what is driver.** The engine (`rtci`) decides and runs every protocol:
which TCP candidates exist, which connections to open and when to close them, RFC 4571 and
TURN framing, TLS and DTLS to TURN servers, the TURN client (UDP and TCP allocations), STUN
Binding requests, the Happy Eyeballs race, NAPTR / SRV resolution order, ICE, DTLS, SCTP and
SRTP. It names listeners and connections by id and never touches a socket or a clock. The
driver owns the sockets and nothing else: it binds, connects, accepts, reads, writes, closes
and resolves names when the engine says so, and reports what happened. The application owns
its UDP sockets, signalling and the loop.

**The reference driver** (crate `rtci-stream-driver`, in `examples/stream-driver`, published beside the
engine) implements the stream half on tokio; its crate documentation has the command table and the
loop. `cargo run --example stream-driver-loopback` runs two peer connections over loopback TCP
through it with a data channel, the smallest complete program (the test environment runs it).
The driver's socket choices for a server (port ranges, one port for many peer connections,
which local addresses get candidates, 1:1 NAT) are in [docs/streams.md](docs/streams.md#the-reference-drivers-socket-choices).

Inside one peer connection the engine routes between its transports the same way a shared port
routes between connections: by the ufrag the first Binding request names (RFC 8445 section
7.2.2), so a shared port also works when sections are not bundled.

## Feeding ICE Candidates

Because rtci does no I/O, it also does no candidate gathering: **you** bind the sockets, so **you** tell the connection
which local candidates exist. Build them with the `rtci-ice` candidate constructors and hand each one to
`add_local_candidate`. A host candidate's address is a concrete local address, and it is the `local_addr` of every
datagram you then feed for it (see "The local address of a datagram" above: not `0.0.0.0:port` for a wildcard-bound
socket; the relayed address for a datagram relayed by your own TURN client):

```rust,no_run
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use std::net::SocketAddr;

// `local` is the concrete address of a UDP socket you bound (its `local_addr()`, resolved to the
// interface address if you bound a wildcard).
fn gather(
    pc: &mut rtci::peer_connection::RTCPeerConnection,
    local: SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    let candidate = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: local.ip().to_string(),
            port: local.port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    pc.add_local_candidate(RTCIceCandidate::from(&candidate).to_json()?)?;

    // An EMPTY candidate string is the end-of-gathering sentinel: it moves the ICE gathering
    // state to `Complete` and emits `OnIceGatheringStateChangeEvent(Complete)`. Nothing else
    // reaches that state, so send it once you have added every local candidate.
    pc.add_local_candidate(RTCIceCandidateInit::default())?;
    Ok(())
}
```

Remote candidates arrive over your signaling channel and go in through `add_remote_candidate`, which requires a remote
description to have been set first. For `srflx` and `relay` candidates, set `RTCIceCandidateInit::url` to the
STUN/TURN server the candidate was gathered from so it is attributed correctly in `getStats`.

After an ICE restart, send your local candidates to the peer again: a candidate the engine kept across the restart is
not announced again, and without them a peer reached only through a relay never selects a pair in the new generation.
(The restarted generation keeps its local candidates by default;
`IceSettings::with_discard_local_candidates_during_ice_restart(true)` drops them instead.)

Browsers often send their host candidates under `<uuid>.local` names
(draft-ietf-mmusic-mdns-ice-candidates). By default (`MulticastDnsMode::QueryOnly`) the connection resolves such a
name with an mDNS query, which leaves through `poll_write` to `224.0.0.251:5353`, as the draft's processing procedure
says (section 3.2.1, step 3). A name that does not resolve, the usual case when the peer is not on your link, is
ignored when its query ends (10 s by default, `MdnsSettings::with_timeout`) and logged at debug
level only; the peer's checks can still reach you as a peer-reflexive candidate. To send no mDNS at all and ignore
remote `.local` candidates at once, set `MdnsSettings::with_mode(MulticastDnsMode::Disabled)`.

## Back-Pressure

`poll_read` is the throttle. Undrained data-channel messages leave bytes in SCTP's reassembly queue, which lowers the
receiver-window credit advertised in every SACK, which tells the peer to slow down. **Declining to call `poll_read` is
how you apply back-pressure**; resume when the application catches up. Media is never throttled this way: RTP arrives
over SRTP and is subject to none of SCTP's flow control.

## Porting from webrtc-rs `rtc` / older forks

Behaviour that differs from webrtc-rs `rtc` (and from this fork before the `rtci` names) and
that ported code trips over first:

- **`add_remote_candidate` needs `sdp_mid` or `sdp_mline_index`.** A non-empty candidate with
  neither is refused with `Error::TypeError` (W3C webrtc-pc `addIceCandidate`). If your
  signalling carries bare `candidate:` lines, set `sdp_mline_index` (under BUNDLE the index of
  the group's tagged m= section, usually 0: the transport's candidates name it) or `sdp_mid`.
- **The bare builder has no congestion control.** `RTCPeerConnectionBuilder::new()` without
  `with_interceptor_registry` runs the RTCP session and key-frame requests only: no NACK, no
  transport-wide feedback, no GCC, no pacer, no circuit breaker. Build the registry with
  `register_default_interceptors_with_handles` (or `register_default_interceptors_with_options`)
  and keep its `DefaultInterceptorHandles`: the encoder's target is
  `handles.congestion_control.target_bitrate()`, per encoding `RTCRtpSender::target_bitrates()`.
  `GccInterceptorBuilder` / `GccHandle` are for a chain assembled by hand.
- **The target before feedback is a seed.** Until the first congestion feedback,
  `CongestionControlHandle::target_bitrate()` returns the estimator's start (300 kbit/s by
  default), never zero, and `stats().delay_based_bitrate` / `loss_based_bitrate` are already
  `Some`; `stats().packet_loss` is `None` until feedback was folded in.
- **Data channel messages to browsers are capped at 16 KiB under the `Rfc` profile.** Toward
  a peer that does not announce interleaving (I-DATA, RFC 8260; no browser does) `send` of a
  larger message returns `Error::ErrMessageTooLargeWithoutInterleaving` (RFC 8831 section 6.6,
  a SHOULD). `with_sctp_message_size_limit_without_interleaving(false)` lifts it; see "Read
  this first" in FORK.md.
- **After `close()`, keep draining `poll_write`.** `close()` queues the last datagrams (DTLS
  `close_notify`, a TURN Refresh of lifetime 0 that releases the allocation); call
  `poll_write` until it returns `None` and send them. Dropping the connection sends nothing.
- **The engine gathers server-reflexive and relay candidates itself by default.**
  `ReflexiveGathering::Engine` and `RelayGathering::Engine` are the defaults: with `stun:` /
  `turn:` servers configured the engine sends the Binding and Allocate requests through
  `poll_write` from the UDP host candidates you add. Code that ran its own STUN / TURN
  client sets `IceSettings::with_server_reflexive_gathering(ReflexiveGathering::
  Application)` and `with_relay_gathering(RelayGathering::Application)`, or the engine
  gathers too.
- **Two ways to restart ICE.** `RTCOfferOptions { ice_restart: true, .. }` restarts ICE in the
  one offer `create_offer` is called with; `restart_ice()` (W3C `restartIce`) marks the
  restart until an offer carries it and fires negotiation-needed. Both stage the same restart.

## Features

- **ICE** (Interactive Connectivity Establishment) - NAT traversal with STUN/TURN, plus mDNS candidates
- **DTLS** (Datagram Transport Layer Security) - Encryption for media and data
- **SCTP** (Stream Control Transmission Protocol) - Reliable data channels
- **RTP/RTCP** - Real-time media transport and control
- **SDP** (Session Description Protocol) - Offer/answer negotiation, Unified Plan, plus `PeerSession` Perfect Negotiation in `rtci-stream-driver`
- **SDP-less `DirectApi`** (`RTCPeerConnection::direct_api()`) - Wire encrypted SRTP media streams and SCTP data channels directly between servers or SFU nodes with no SDP offer/answer exchange while keeping full ICE/DTLS/SRTP/SCTP security
- **Data Channels** - Bidirectional peer-to-peer data transfer, in-band (DCEP) and out-of-band
- **Media Tracks** - Audio/video RTP transport (encoding, decoding, capture and playout are the application's)
- **Frame-level media API** (`rtci::frame`, types in `rtci_media::frame`) - encoded frames in and out of a
  negotiated sender / receiver: the payload formats of Opus, VP8, VP9, AV1, H.264 and H.265 with their descriptors,
  RTP timestamps on the codec's clock, marker bits, simulcast (a frame per RID encoding) and SVC (VP8 temporal
  layers, VP9 and AV1 spatial and temporal layers with the Dependency Descriptor, `scalabilityMode`), and on receive
  frame assembly with reordering, a NACK wait and key-frame requests (PLI / FIR). Bring your own encoder. See
  [docs/media.md](docs/media.md)
- **Video pipeline** (`rtci-video`) - beside the engine: frame assembly for VP8, VP9, AV1, H.264 and H.265, the
  frame reference finder, a jitter buffer with libwebrtc's playout timing, key-frame requests (PLI) and W3C
  video statistics; a send pipeline with `SimulcastRateAllocator`, `SvcRateAllocator`, `EncoderBitrateAdjuster`,
  `QualityScaler`, `CadenceAdapter`, `OveruseFrameDetector`, `StreamSynchronization` A/V lip-sync, and opt-in
  software (`openh264`, `rav1e`, `libvpx`, `libdav1d`) and runtime-probed hardware (`videotoolbox`, `vaapi`,
  `nvcodec`, `mediafoundation`) codec backends. See [docs/video-pipeline.md](docs/video-pipeline.md)
- **Audio & capture pipelines** (`rtci-audio`, `rtci-capture`) - pure-Rust sans-I/O PCM framing, resampling,
  full-duplex playout, adaptive jitter buffer, G.711/DTMF, RFC 6464 audio-level/VAD, opt-in pure-Rust Opus
  (`opus-rs`), WebRTC AEC3/NS/AGC2 (`sonora`) and audio I/O (`cpal`); camera (`nokhwa`), cross-platform screen
  capture (ScreenCaptureKit, X11, PipeWire/Mutter, WGC/DXGI), SIMD scaling (`fast_image_resize`), and colorspace
  conversion
- **Deterministic network simulation** (`rtci-simnet`) - virtual-time network simulator modeling NATs
  (EIM/ADM/Symmetric), firewalls, Gilbert-Elliott burst loss, time-varying bandwidth schedules, AQM with L4S
  ECN-CE marking, and interface roaming, integrated with `rtci-stream-driver`'s `MockRuntime`
- **Trickle ICE** - Progressive candidate gathering, and ICE restart
- **ICE over TCP** - Active, passive and simultaneous-open, built into the engine (it gathers the TCP candidates,
  opens, frames, reuses and closes the connections; the application's driver owns the sockets only)
- **Stream transports without sockets** - `rtci_shared::stream`: connection ids, listen / connect / close / reset
  commands for the driver, RFC 4571 and TURN framing of arbitrarily segmented reads, an optional TLS layer and
  back-pressure; `examples/stream-driver` is a tokio driver for it
- **TURN over TCP and TLS built in** - the engine runs `turn:?transport=tcp` and `turns:` servers through its stream
  interface: resolution by the driver, Happy Eyeballs (RFC 8305), TLS with rustls sans-I/O (ALPN `stun.turn`; roots or a
  verifier from the application, Mozilla roots with feature `turn-tls-webpki-roots`), relayed candidates with
  `relayProtocol`; TURN over DTLS (RFC 7350) and over plain UDP on the application's socket as well (who gathers
  from `turn:` servers over UDP: `with_relay_gathering`)
- **A hardened TURN server** - `rtci_turn::server`, a sans-I/O TURN server (RFC 8656 dual-stack IPv4/IPv6
  allocations, RFC 6062 TCP relay, RFC 8489 SHA-256 `PASSWORD-ALGORITHMS` / `USERHASH` and nonce security
  cookies, long-term and coturn REST credentials, `DONT-FRAGMENT` + ICMP relaying, quotas, bandwidth limits,
  special-purpose peer ranges denied by default), and `examples/turn-server` on tokio with TLS (`:5349`, BCP 195
  + post-quantum hybrid) ([docs/turn-server.md](docs/turn-server.md))
- **NAT-assisted candidates in the reference driver** - `rtci_stream_driver::nat_mapping` (opt-in, no dependency): a
  PCP (RFC 6887) MAP request with a NAT-PMP (RFC 6886) fallback to the gateway the application names; the mapping is
  added as a server-reflexive candidate with type preference 105 (RFC 6544 section 5.3)
- **Server-side sockets in the reference driver** - `rtci_stream_driver::sockets`: port ranges for UDP sockets and
  ICE-TCP listeners, the local address list (bind addresses, interface and IP filters, loopback and link-local opt-in),
  one UDP port and one passive ICE-TCP port shared by many peer connections (routed by the ICE ufrag of the first
  check, `UfragMux`, `accept_by_ufrag`, `RTCPeerConnection::ice_username_fragment`); 1:1 NAT addresses
  (`with_nat_1to1_ips`) apply to every host candidate, the engine's TCP ones included
- **Simulcast** - RID-based simulcast, sending and receiving
- **SFU & ingest crates** - publishable [`rtci-sfu`](rtci-sfu/README.md) (sans-I/O multi-room `RoomManager`,
  unified simulcast RID + SVC `SvcLayerRouter`, VP8/VP9/AV1 Dependency Descriptor rewriting, RFC 6464
  `ActiveSpeakerDetector`, priority-weighted GCC `BweAllocator`, `DirectApi` cross-node cascading), publishable
  [`rtci-whip`](rtci-whip/README.md) (RFC 9725 WHIP/WHEP with ICE restart, `ETag` rotation and DataChannels),
  multi-core `ShardPool` / `UfragMux` (`SO_REUSEPORT`) in `rtci-stream-driver`, and `examples/sfu`
  ([docs/sfu.md](docs/sfu.md))
- **SVC signalling in `rtci-rtp`** - the W3C scalability modes and their layer structures, VP8 / VP9 layer descriptors, the AV1 Dependency Descriptor, and forwarder-side layer selectors (`scalabilityMode` on an encoding, `RTCRtpSender::set_configured_scalability_mode`)
- **RTX & FEC** - RFC 4588 retransmission; FlexFEC through opt-in interceptors, both as browsers send it
  (draft-ietf-payload-flexible-fec-scheme-03, `video/flexfec-03`) and as published (RFC 8627, `video/flexfec`: masks,
  row / column / 2-D protection, retransmission); ULPFEC (RFC 5109) in RED, as browsers send it for video, through
  `configure_ulpfec` (opt-in, not in the default codecs)
- **Statistics** - `getStats` per the W3C WebRTC Statistics API, for what a transport measures (members that need an
  encoder, decoder or playout are left out, not reported as 0); the transport's key exchange group, webrtc-provisional-stats
  `tlsGroup` (`X25519MLKEM768` between rtci peers by default), through `RTCStatsReport::tls_group`
- **Interceptors** - Composable RTP/RTCP pipeline: the RTCP session (reports, CNAME, BYE, RFC 3550 / RFC 4585 timing, compound packets), NACK, TWCC and RFC 8888 feedback,
  GCC bandwidth estimation (OLS Trendline delay filter + L4S Prague ECN-CE reaction) with a pacer, the RTP circuit breaker and key-frame requests by default; the jitter buffer, FlexFEC and ULPFEC are opt-in.
  The encoder's target: `register_default_interceptors_with_handles` (`DefaultInterceptorHandles::congestion_control`) or `RTCRtpSender::target_bitrates`
- **Pluggable crypto** - `ring` or `aws-lc-rs` built in, or bring your own provider; both built-ins offer the hybrid post-quantum key exchanges of RFC 10024 in DTLS 1.3 and TURN over TLS: X25519MLKEM768 first, and SecP384r1MLKEM1024 (P-384 and ML-KEM-1024), which `DtlsSettings::with_prefer_post_quantum_1024` puts first; `with_require_post_quantum_key_exchange` makes a hybrid the only key exchange the DTLS associations accept (off by default: Chromium, Firefox and WebKit negotiate DTLS 1.3 with rtci in CI, but which group each settles on is being measured, see [docs/interop.md](docs/interop.md#browsers-dtls-version-and-key-exchange-group))

Each claim above, with its specification section, where it is implemented and the test that proves it, is in
[docs/conformance.md](docs/conformance.md), which also lists what is not implemented on purpose (media coding, DTLS 1.3 resumption
other than between the transports of one connection, 0-RTT and others).

## Behaviour profiles

The defaults follow the RFCs, MUST and SHOULD alike, except where a named browser or deployed peer cannot
interoperate with the RFC form, and the standing departures listed in [docs/conformance.md](docs/conformance.md)
(for example, the H.264 de-interleaving default does not follow RFC 6184 section 7.2). Every place where the engine and an RFC, or the engine and libwebrtc (Chrome), choose
differently is a setting, and a `BehaviourProfile` sets all of them in one call:

```rust,no_run
use rtci::interceptor::Registry;
use rtci::peer_connection::configuration::BehaviourProfile;
use rtci::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Chosen at run time, here by name ("rfc", "chrome", "strict-rfc", "performance"), or
    // written as BehaviourProfile::Chrome.
    let profile = BehaviourProfile::from_name("chrome").unwrap_or_default();
    let setting_engine = SettingEngineBuilder::new()
        .with_behaviour_profile(profile)
        // A setting given after the profile overrides it.
        .sctp(|s| s.with_message_size_limit_without_interleaving(true))
        .build();
    let mut media_engine = MediaEngine::for_profile(profile);
    media_engine.register_default_codecs()?;
    // The interceptors take the media engine's profile.
    let registry = register_default_interceptors(Registry::new(), &mut media_engine)?;
    let _ = (setting_engine, registry);
    Ok(())
}
```

- `Rfc`: the engine's defaults, unchanged: the RFC form, and the interoperable one only where a named browser or
  deployed peer cannot take the RFC's.
- `Chrome`: libwebrtc's choice wherever both do a thing and choose differently (a timer, an order, a form on the wire,
  a lenient or strict acceptance rule). Capabilities the engine has and Chrome lacks stay on (SCTP interleaving,
  RFC 8888 feedback, FlexFEC, ...), so its offers are a superset of Chrome's.
- `StrictRfc`: the RFC form even where the default is the interoperable one or a standing departure; for conformance
  testing, it **does not interoperate with browsers**.
- `Performance`: the defaults, with each behaviour where an RFC permits a cheaper form that does the same thing set to
  it (RTCP `T_rr_interval` 1 s, congestion control feedback and reports inside RFC 3550's 5%), each value with its
  measured saving and cost. It never turns a capability off or leaves what the RFCs permit.

**Known limit of the default profile: bundle-only sections and browsers.** An initial offer's bundle-only m= sections
are written in the RFC 9143 / RFC 9429 form (RFC 9143 7.1.3 and 9.3.1.1, RFC 9429 5.2.1: no `a=rtcp-mux`, no ICE
credentials, no other BUNDLE attribute), which
Chromium, WebKit and Firefox refuse. With the default profile no browser accepts an rtci offer under `max-bundle` with
more than one m= section (nor, by the same rule, a `balanced` offer with two sections of one media type). Use the
`Chrome` profile, or
`SdpSettings::with_bundle_only_sections_in_browser_form(true)` alone, or `balanced`
with one section of each type. Offers from browsers and answers are not affected.

**Answers list the offered formats only (since 0.3.0).** Without codec preferences, an answer lists the offered
formats this endpoint supports, in the offer's order, as libwebrtc (Chrome, WebKit) answers (RFC 9429 5.3.1: the answer "MAY include
formats that are locally supported but not present in the offer"). Up to 0.2.x it also listed every other media format
registered for the kind after them, the literal reading of the bullet before ("MUST be added after all existing
formats"), and received on them; `SdpSettings::with_answer_offered_formats_only(false)`, or the `StrictRfc`
profile, still answers that way. The two bullets of RFC 9429 5.3.1 contradict each other; the choice and its reasons
are a standing departure in [docs/conformance.md](docs/conformance.md).

**At run time**, `SettingEngineBuilder::with_behaviour_profile`, `MediaEngine::for_profile` and
`DefaultInterceptorOptions::for_profile` select a profile for one peer connection; `BehaviourProfile::from_name` reads
one from configuration. **At build time**, two cargo features of `rtci` change `BehaviourProfile::default()`, and with it
every `Default` / `new()` of those objects: `chrome-defaults` makes it `Chrome`, `performance-defaults` makes it
`Performance`. With both on, `chrome-defaults` wins and the build prints a deprecation warning naming both.
**Cargo unifies features: one crate of a build that turns a feature on changes the defaults of every user of `rtci` in
that build.** Prefer the explicit call; `BehaviourProfile::compiled_default()` says which default a build has.

[docs/behaviour-profiles.md](docs/behaviour-profiles.md), generated from the table in the code and checked by CI, lists
every governed behaviour: the setting, the clause, its value in each profile and the source of each Chrome value
(observed in the recorded Chromium descriptions and the browser matrix, or read in libwebrtc's source at a pinned
revision, with the file and line); the settings no profile changes, with the reason; and what Chrome does that the
engine cannot express.

## Examples

The repository has examples for the common cases (they are not part of the published crate):

- [templates/app](templates/app/) - A starter application in one command (`cargo generate --git https://github.com/Brainwires/rtci templates/app`): signaling server, native peer, browser page, coturn
- [data-channels-offer-answer](examples/data-channels-offer-answer/) -
  Complete data channel setup with signaling
- [data-channels-flow-control](examples/data-channels-flow-control/) -
  Applying back-pressure to a fast sender
- [trickle-ice](examples/trickle-ice/) - Progressive candidate exchange
- [ice-restart](examples/ice-restart/) - Recovering a connection after a
  network change
- [perfect-negotiation](examples/perfect-negotiation/) - Glare-free
  renegotiation with rollback
- [reflect](examples/reflect/) - Echo server that reflects media back to
  the sender
- [save-to-disk-vpx](examples/save-to-disk-vpx/) - Receive and save VP8/VP9
  video
- [play-from-disk-vpx](examples/play-from-disk-vpx/) - Send VP8/VP9 video
  from disk
- [simulcast](examples/simulcast) - Receive 3 simulcast encodings in one
  track
- [broadcast](examples/broadcast) - Broadcast a video to multiple peers
- [stats](examples/stats) - Statistical information about a
  PeerConnection
- [stun-server](examples/stun-server/README.md) - A STUN server (UDP and TCP, IPv4 and IPv6)
  for your clients' `iceServers`
- [turn-server](examples/turn-server/README.md) - A TURN server (UDP, TCP and TLS `:5349`
  listeners, dual-stack, RFC 6062 TCP relay, REST credentials, coturn's hardening defaults) on `rtci_turn::server`
- [sfu](examples/sfu/) - A layer-switching SFU with WHIP/WHEP on a single shared UDP port
- [svc-av1-sfu](examples/svc-av1-sfu/) - Multi-subscriber AV1 SVC forwarding through `rtci-sfu`
- [direct-cascade](examples/direct-cascade/) - Server-to-server / SFU-to-SFU cascading over SDP-less `DirectApi`
- [shard-pool-server](examples/shard-pool-server/) - Multi-core `ShardPool` server sharing one UDP port via `UfragMux`
- [sframe-e2ee](examples/sframe-e2ee/) - End-to-end encrypted media using RFC 9605 `rtci-sframe`
- [file-transfer](examples/file-transfer/) - Back-pressured binary file transfer over SCTP data channels
- [video-frame-browser](examples/video-frame-browser/) - Browser video streaming using the `rtci::frame` and `rtci-video` APIs

Run one with its registered example name. `data-channels-offer` and `data-channels-answer` are
the two halves of one connection: start the answer side, then the offer side in a second
terminal (the [example's README](examples/data-channels-offer-answer/README.md) has the
signalling):

```bash
cargo run --example data-channels-answer
cargo run --example data-channels-offer
```

## Crates

The engine is the root crate, `rtci`; each protocol is a crate of its own, usable alone and re-exported by
`rtci` (`rtci::ice`, `rtci::dtls`, ...). Each crate's README lists the specifications it implements.

| Crate | What it is |
| --- | --- |
| `rtci` | The peer connection: JSEP negotiation, transports, media and data channels, statistics |
| [`rtci-crypto`](rtci-crypto/README.md) | The provider-neutral cryptography interface, with the ring and aws-lc-rs providers |
| [`rtci-shared`](rtci-shared/README.md) | Marshalling traits, transport context, replay detection, the stream transport interface |
| [`rtci-ice`](rtci-ice/README.md) | The ICE agent (RFC 8445), trickle ICE, ICE-TCP, consent freshness |
| [`rtci-stun`](rtci-stun/README.md) | STUN messages, integrity, a client and a Binding server (RFC 8489) |
| [`rtci-turn`](rtci-turn/README.md) | The TURN client (RFC 8656, RFC 6062) and a sans-I/O TURN server |
| [`rtci-mdns`](rtci-mdns/README.md) | mDNS querier and responder (RFC 6762) |
| [`rtci-dtls`](rtci-dtls/README.md) | DTLS 1.2 and 1.3, DTLS-SRTP key export |
| [`rtci-srtp`](rtci-srtp/README.md) | SRTP and SRTCP, AES-GCM, Cryptex |
| [`rtci-sctp`](rtci-sctp/README.md) | SCTP (RFC 9260) for data channels |
| [`rtci-datachannel`](rtci-datachannel/README.md) | Data channels and DCEP (RFC 8831, RFC 8832) |
| [`rtci-rtp`](rtci-rtp/README.md) | RTP, header extensions, payload formats, SVC structures |
| [`rtci-rtcp`](rtci-rtcp/README.md) | RTCP packets and feedback messages |
| [`rtci-interceptor`](rtci-interceptor/README.md) | The RTP / RTCP pipeline: RTCP session, NACK, TWCC, GCC, pacing, FEC |
| [`rtci-interceptor-derive`](rtci-interceptor-derive/README.md) | Macros for writing interceptors |
| [`rtci-sdp`](rtci-sdp/README.md) | SDP parsing and serialization |
| [`rtci-media`](rtci-media/README.md) | Media samples, container readers and writers, and the frame-level API (`frame`) |
| [`rtci-sframe`](rtci-sframe/README.md) | SFrame end-to-end media encryption (RFC 9605) |
| [`rtci-stream-driver`](examples/stream-driver/README.md) | The tokio/smol driver for the engine's stream transports, `PeerSession`, and `ShardPool` (it does I/O) |
| [`rtci-video`](rtci-video/README.md) | The video pipeline: frame assembly, playout timing, simulcast/SVC rate allocators, lip-sync, opt-in SW/HW codecs |
| [`rtci-audio`](rtci-audio/README.md) | Pure-Rust audio pipeline: PCM, resampling, jitter buffer, G.711/DTMF, opt-in Opus, WebRTC AEC3/NS/AGC2, audio I/O |
| [`rtci-capture`](rtci-capture/README.md) | Camera and cross-platform screen capture, synthetic sources, SIMD scaling and colorspace conversion |
| [`rtci-whip`](rtci-whip/README.md) | Sans-I/O WHIP (RFC 9725, incl. ICE restart & DataChannels) and WHEP over `http` types |
| [`rtci-sfu`](rtci-sfu/README.md) | Sans-I/O multi-room SFU: simulcast RID + SVC routing, Dependency Descriptor rewriting, active speaker, BWE, `DirectApi` cascading |
| [`rtci-simnet`](rtci-simnet/README.md) | Deterministic virtual-time network simulator: NATs, firewalls, burst loss, AQM + L4S ECN, roaming |
| [`rtci-c`](rtci-c/README.md) | Panic-safe opaque-handle C11 / C++17 FFI (`RTCI_ABI_VERSION`, `cbindgen` header, CMake & `pkg-config`) |
| [`rtci-turn-ebpf`](rtci-turn-ebpf/README.md) | Linux XDP / TC eBPF kernel-offload TURN ChannelData relay fast path |
| [`rtci-record`](rtci-record/README.md) | WebM and fragmented MP4 (fMP4) live A/V recording, timeline sync, and DVR ring |
| [`rtci-ingest`](rtci-ingest/README.md) | RTMP and SRT live broadcast ingest bridging into WebRTC / SFU tracks |
| [`rtci-moq`](rtci-moq/README.md) | Pure-Rust sans-I/O IETF Media over QUIC Transport (`draft-ietf-moq-transport`) |

All 30 crates above are publishable workspace crates ([docs/releasing.md](docs/releasing.md) has the order). Not published:
`rtci-signal`, the examples' signalling helper; `rtci-video-interop`, the video interop peer;
`rtci-sfu-example` ([docs/sfu.md](docs/sfu.md)); the showcase examples; the fuzz crates, the benchmark and the test environment's peers.

## Common Use Cases

### Data Channels

```rust,no_run
use rtci::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtci::peer_connection::RTCPeerConnection;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::sansio::Protocol;
use std::time::Instant;

fn open(pc: &mut RTCPeerConnection) -> Result<RTCDataChannelId, Box<dyn std::error::Error>> {
    let init = RTCDataChannelInit::new().with_ordered(true);
    // The handle borrows `pc`, so keep the id to reach the channel again later.
    let id = pc.create_data_channel("my-channel", Some(init))?.id();
    Ok(id)
}

fn on_open(pc: &mut RTCPeerConnection, id: RTCDataChannelId) -> Result<(), Box<dyn std::error::Error>> {
    // Only send once the channel is open: an in-band channel's SCTP stream is
    // established by the DCEP handshake, and sending before then is rejected.
    if let Some(mut dc) = pc.data_channel(id) {
        dc.send_text(Instant::now(), "Hello, WebRTC!")?;
    }
    Ok(())
}

fn drive(pc: &mut RTCPeerConnection) -> Result<(), Box<dyn std::error::Error>> {
    while let Some(event) = pc.poll_event() {
        if let RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) = event {
            on_open(pc, id)?;
        }
    }
    Ok(())
}
```

### Media Tracks

```rust,no_run
use rtci::media_stream::MediaStreamTrack;
use rtci::peer_connection::RTCPeerConnection;
use rtci::rtp_transceiver::RTCRtpSenderId;
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
};

fn add_video(
    pc: &mut RTCPeerConnection,
    ssrc: u32,
) -> Result<RTCRtpSenderId, Box<dyn std::error::Error>> {
    let track = MediaStreamTrack::new(
        "stream-id".to_string(),
        "track-id".to_string(),
        "Camera".to_string(),
        RtpCodecKind::Video,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(ssrc),
                ..Default::default()
            },
            codec: RTCRtpCodec::default(),
            ..Default::default()
        }],
    );

    Ok(pc.add_track(track)?)
}
```

The engine does not encode: the application writes RTP with `RTCRtpSender::write_rtp`. What it
sends is the codec negotiated for the sender, the first media codec of
`RTCRtpSender::get_parameters().rtp_parameters.codecs`, with that codec's payload type (the
remote description's number, RFC 3264 section 5.1). A remote description changes it, so after
applying an answer (or, when answering, an offer) the application reads it again and encodes
that codec, rather than keeping the encoder it chose from `setCodecPreferences` or its own
offer. A packet written with a payload type that is not negotiated is sent with the negotiated
one: `write_rtp` rewrites the number, never the payload, so bytes of another codec would go out
labelled as the negotiated one. Each rewrite is counted:
`RTCRtpSender::rewritten_payload_type_rtp_packets()` (every rewrite, the same codec renumbered
included) and `RTCRtpSender::rewritten_from_another_codec_rtp_packets()` (the written number
names a different format), summed on the connection by the `RTCPeerConnection` methods of the
same names. An application's tests can assert the second stays 0.

### Statistics

```rust,no_run
use rtci::peer_connection::RTCPeerConnection;
use rtci::statistics::StatsSelector;
use std::time::Instant;

fn report(pc: &mut RTCPeerConnection) {
    // The instant is passed in rather than read from the clock, so a stats
    // snapshot is as reproducible as the rest of the session.
    let report = pc.get_stats(Instant::now(), StatsSelector::None);

    if let Some(stats) = report.peer_connection() {
        println!("data channels opened: {}", stats.data_channels_opened);
    }
    for stream in report.inbound_rtp_streams() {
        println!(
            "ssrc {}: {} packets received",
            stream.received_rtp_stream_stats.rtp_stream_stats.ssrc,
            stream.received_rtp_stream_stats.packets_received
        );
    }
}
```

### Signaling

WebRTC requires an external signaling channel (e.g. WebSocket, HTTP) to exchange offers and answers. Note that every
description call takes the current instant:

```rust,no_run
use rtci::peer_connection::RTCPeerConnection;
use rtci::peer_connection::sdp::RTCSessionDescription;
use std::time::Instant;

fn negotiate(
    pc: &mut RTCPeerConnection,
    answer_sdp: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let offer = pc.create_offer(None)?;
    pc.set_local_description(Instant::now(), offer.clone())?;
    // send `offer.sdp` over your signaling channel, receive the answer, then:
    let answer = RTCSessionDescription::answer(answer_sdp)?;
    pc.set_remote_description(Instant::now(), answer)?;
    Ok(())
}
```

## Specification Compliance

This implementation follows these specifications:

| Layer | Specification |
| --- | --- |
| API | [W3C WebRTC 1.0](https://www.w3.org/TR/webrtc/), [W3C WebRTC Statistics](https://www.w3.org/TR/webrtc-stats/) |
| Signaling | [RFC 9429](https://datatracker.ietf.org/doc/html/rfc9429) (JSEP), [RFC 8866](https://datatracker.ietf.org/doc/html/rfc8866) (SDP), [RFC 8843](https://datatracker.ietf.org/doc/html/rfc8843) (BUNDLE), [RFC 8853](https://datatracker.ietf.org/doc/html/rfc8853) (Simulcast), [RFC 9725](https://datatracker.ietf.org/doc/html/rfc9725) (WHIP) |
| Connectivity | [RFC 8445](https://datatracker.ietf.org/doc/html/rfc8445) (ICE), [RFC 8838](https://datatracker.ietf.org/doc/html/rfc8838) (Trickle ICE), [RFC 8839](https://datatracker.ietf.org/doc/html/rfc8839) (SDP for ICE), [RFC 8489](https://datatracker.ietf.org/doc/html/rfc8489) (STUN), [RFC 8656](https://datatracker.ietf.org/doc/html/rfc8656) (TURN), [RFC 6062](https://datatracker.ietf.org/doc/html/rfc6062) (TURN-TCP) |
| Security | [RFC 9147](https://datatracker.ietf.org/doc/html/rfc9147) (DTLS 1.3), [RFC 6347](https://datatracker.ietf.org/doc/html/rfc6347) (DTLS 1.2), [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024) (PQ Hybrid Key Exchange), [RFC 5764](https://datatracker.ietf.org/doc/html/rfc5764) (DTLS-SRTP), [RFC 3711](https://datatracker.ietf.org/doc/html/rfc3711) (SRTP), [RFC 9335](https://datatracker.ietf.org/doc/html/rfc9335) (Cryptex), [RFC 9605](https://datatracker.ietf.org/doc/html/rfc9605) (SFrame) |
| Data | [RFC 9260](https://datatracker.ietf.org/doc/html/rfc9260) (SCTP), [RFC 8261](https://datatracker.ietf.org/doc/html/rfc8261) (SCTP over DTLS), [RFC 8831](https://datatracker.ietf.org/doc/html/rfc8831) (Data Channels), [RFC 8832](https://datatracker.ietf.org/doc/html/rfc8832) (DCEP) |
| Media & CC | [RFC 3550](https://datatracker.ietf.org/doc/html/rfc3550) (RTP/RTCP), [RFC 4588](https://datatracker.ietf.org/doc/html/rfc4588) (RTX), [RFC 8285](https://datatracker.ietf.org/doc/html/rfc8285) (Header Extensions), [RFC 5761](https://datatracker.ietf.org/doc/html/rfc5761) (RTP/RTCP Mux), [RFC 8627](https://datatracker.ietf.org/doc/html/rfc8627) (FlexFEC), [RFC 8888](https://datatracker.ietf.org/doc/html/rfc8888) (CCFB), [RFC 9330](https://datatracker.ietf.org/doc/html/rfc9330)–[9332](https://datatracker.ietf.org/doc/html/rfc9332) (L4S ECN) |

Which sections of each are implemented, and which are not, is in [docs/conformance.md](docs/conformance.md).

## Documentation

- [rtci.dev](https://rtci.dev) - The documentation site
- API documentation: [docs.rs/rtci](https://docs.rs/rtci) for the root crate, and `https://docs.rs/rtci-<crate>` for each
  crate below it (for example [rtci-sctp](https://docs.rs/rtci-sctp)); `cargo doc --open` builds the same locally
- [Conformance](docs/conformance.md) - Every claim with its spec section and test, and what is not implemented
- [Test exclusions](docs/test-exclusions.md) and [upstream test parity](docs/upstream-test-parity.md) - Every test runs,
  and every upstream test is accounted for
- [Mutation testing](docs/mutation-testing.md) - The `mutants.yml` gate: how a cargo-mutants run is started and read,
  and how missed mutants are taken into the clause audit
- [Observability](docs/observability.md) - `tracing` spans and events (feature `tracing`), the event log and its
  format, and opt-in plaintext capture to pcapng for Wireshark
- [OSS-Fuzz](docs/oss-fuzz.md) - The fuzzing tiers of `fuzz.yml` and the files an OSS-Fuzz enrolment submits
- [Platforms](docs/platforms.md) and [memory safety](docs/memory-safety.md) - The targets CI builds and tests, and the `unsafe` inventory with what Miri and the sanitizers cover
- [CNSA 2.0, FIPS 140-3, and ML-DSA-87](docs/cnsa-2.0.md) - Strict CNSA 2.0 compliance profile,
  FIPS 140-3 module boundary (`crypto-aws-lc-fips`), FIPS 204 `ML-DSA-87` DTLS 1.3 authentication,
  and downgrade-refusal guarantees
- [Security review brief](docs/security-review-brief.md) and [Security audit scope](docs/security-audit-scope.md) - Scope, threat model, attack surface, cryptographic inventory, evidence and known
  limits for an external security review; [key erasure](docs/key-erasure.md) and
  [randomness](docs/randomness-audit.md) in detail; [SECURITY.md](SECURITY.md) for reporting a problem
- [Streams](docs/streams.md) - What the engine runs over its stream interface (ICE-TCP, TURN and STUN over TCP and
  TLS, name resolution) and the reference driver's socket choices for servers
- [TURN re-allocation](docs/turn-reallocation.md) - Releasing a TURN allocation and allocating again from the same socket
- [Building an SFU](docs/sfu.md) - One UDP port for every connection, layer switching rules, WHIP and WHEP, and the
  SFU example
- [STUN server](examples/stun-server/README.md) - Running the STUN server example, and what it answers
- [TURN server](docs/turn-server.md) - The sans-I/O TURN server and its driver: deploying, hardening defaults, coturn option mapping, REST secret
- [Examples](examples/) - Working code examples
- [Sans-I/O Pattern](https://sans-io.readthedocs.io/) - The sans-I/O design
- [FORK.md](FORK.md) - What this code base carries over upstream, and why
- [CHANGELOG.md](CHANGELOG.md) - Every change, by release
- [API stability, MSRV, and 1.0 guarantees](docs/stability.md) - Crate stability tiers, MSRV policy, deprecation and extensibility rules, and upgrade guides ([0.9 → 1.0](docs/migration-0.9-to-1.0.md), [0.8 → 0.9](docs/migration-0.9.md), [docs/semver.md](docs/semver.md))
- [docs/releasing.md](docs/releasing.md) - How a release is published

## Building and Testing

```bash
# Build the library
cargo build

# Run tests (CI's suite jobs run the workspace with cargo-nextest, one process per test; doc
# tests with `cargo test --workspace --doc`)
cargo test

# Build with the aws-lc-rs crypto provider instead of ring
cargo build --no-default-features --features crypto-aws-lc-rs

# Build documentation
cargo doc --open

# Run an example
cargo run --example data-channels-answer

# The repository's own checks (no build needed)
python3 scripts/check-test-inventory.py   # no ignored, commented-out, orphaned or platform-gated test
python3 scripts/check-test-parity.py      # every upstream test has a fork test, a mapping or a reason
python3 scripts/check-fuzz-registry.py    # every fuzz target is listed for OSS-Fuzz and run by CI
python3 scripts/check-workflow-pins.py    # actions pinned by SHA, no self-hosted runner for a fork PR

# Fuzz one target (nightly toolchain and cargo-fuzz; each crate's fuzz/ directory, ./fuzz for `rtci`).
# It starts from the committed seeds in fuzz/corpus/<target>; see fuzz/corpus/README.md.
cd rtci-sctp/fuzz && cargo fuzz run --debug-assertions endpoint_handle_datagrams
# A crash input dropped into <crate>/fuzz/regressions/<target>/ is replayed by `cargo test -p <crate>`
```

## Semantic Versioning

This project follows [Semantic Versioning](https://semver.org/):

- **While `0.x`**: the minor (`0.X.0`) may break the public API; a patch (`0.x.Y`) never breaks it and may
  add to it (0.6.6 added `RTCStatsReport::tls_group`, 0.6.7 `with_prefer_post_quantum_1024`, 0.6.8
  `MockRuntime::deterministic` and `NackGeneratorBuilder::with_repeat_interval`, 0.6.9
  `with_require_post_quantum_key_exchange`, 0.6.10 `dtls::rustls_provider::require_post_quantum_key_exchange`,
  0.6.11 `rtci_stun::server` and `rtci::observability`, 0.6.12 `rtci::frame`, the TURN server and the
  loss-based estimator, 0.6.13 `Interceptor::idle_until_called` and the pass hooks of the ICE agent, SRTP
  context and data channel). Each release's CHANGELOG
  entry says which it is, and the SemVer Check job compares every published crate with the last tag.
- **From `1.0.0`**: a patch (`x.y.Z`) is fixes only, a minor (`x.Y.0`) backwards-compatible additions or
  deprecations, a major (`X.0.0`) breaking changes.

Pre-release versions are published with the following suffixes, in order of increasing stability:

- **`-alpha.N`**: Early preview. API is unstable and may change significantly.
- **`-beta.N`**: Feature-complete for the release. API may still have minor changes.
- **`-rc.N`**: Release candidate. No further API changes are expected unless critical issues are found.

For example: `1.0.0-alpha.1`, then `1.0.0-beta.1`, `1.0.0-rc.1` and `1.0.0`.

See [docs/stability.md](docs/stability.md) for workspace crate stability tiers, the MSRV policy,
deprecation and extensibility rules, and the pre-1.0 stabilisation checklist (and
[docs/semver.md](docs/semver.md) for the `#[non_exhaustive]` enum policy and inventory).

## Contributing

Issues and pull requests are welcome: [CONTRIBUTING.md](CONTRIBUTING.md) says how to build, test and
what a change needs, and the [Code of Conduct](CODE_OF_CONDUCT.md) applies. Report security problems
privately, as [SECURITY.md](SECURITY.md) describes.

## License

This project is licensed under either of:

- MIT License ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)

at your option.
