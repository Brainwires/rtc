# The rtci test environment: Rust, real network tooling (network namespaces, iptables
# NAT, ipset, netem), a TURN/STUN server (coturn), synthetic media (GStreamer), headless
# Chromium, Firefox and WebKit (Playwright), and what the non-browser interop peers
# (peers/) build from. Built and run by scripts/test-env/run.sh.
#
# Playwright's image carries Node and the three browsers with their system libraries; the
# version is pinned (by digest: the v1.64.1-noble index) and matches interop/package.json.
FROM mcr.microsoft.com/playwright:v1.64.1-noble@sha256:2f05f8a734509a7b3f26a912639488ee08f58a7b292d14d62271bcff9038768f

ARG RUST_VERSION=1.99.1
ENV DEBIAN_FRONTEND=noninteractive \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential pkg-config cmake clang ca-certificates curl git python3 jq procps psmisc \
        iproute2 iptables ipset iputils-ping tcpdump conntrack dnsutils netcat-openbsd \
        openssl libssl-dev libevent-dev \
        gstreamer1.0-tools gstreamer1.0-plugins-base gstreamer1.0-plugins-good \
        gstreamer1.0-plugins-bad gstreamer1.0-plugins-ugly gstreamer1.0-libav \
    && rm -rf /var/lib/apt/lists/* \
    && update-alternatives --set iptables /usr/sbin/iptables-nft

# coturn (BSD-3-Clause) built from its release tag, the source archive checked by SHA-256: the
# base's distribution package is 4.6.1 (Ubuntu 24.04 and Debian 13 ship it), whose TLS listener
# picks its SSL context by the ClientHello's legacy_version (0x0303 for TLS 1.3 too), so a
# client offering only TLS 1.3 gets handshake_failure and one offering 1.3 and 1.2 gets 1.2.
# Fixed in 4.6.2 (https://github.com/coturn/coturn/pull/989, one SSL context). 4.6.3 is the
# last release of that line: 4.18 removed the no-cli and no-dtls options coturn/*.conf use and
# moved the session id in its log lines, so moving further is a change of its own. No database
# backends (the configurations list their users); the environment runs turnserver per
# namespace (coturn/start.sh).
ARG COTURN_VERSION=4.6.3
ARG COTURN_SHA256=dc3a529fd9956dc8771752a7169c5ad4c18b9deef3ec96049de30fabf1637704
RUN set -eu; \
    curl --proto '=https' --tlsv1.2 -sSfL -o /tmp/coturn.tgz \
      "https://github.com/coturn/coturn/archive/refs/tags/${COTURN_VERSION}.tar.gz"; \
    echo "${COTURN_SHA256}  /tmp/coturn.tgz" | sha256sum -c -; \
    mkdir /tmp/coturn; tar -C /tmp/coturn --strip-components=1 -xzf /tmp/coturn.tgz; \
    cd /tmp/coturn; \
    TURN_NO_SQLITE=1 TURN_NO_PQ=1 TURN_NO_MYSQL=1 TURN_NO_MONGO=1 TURN_NO_HIREDIS=1 \
      TURN_NO_PROMETHEUS=1 TURN_NO_SYSTEMD=1 ./configure --prefix=/usr/local; \
    make -j"$(nproc)" bin/turnserver; \
    install -m 0755 bin/turnserver /usr/local/bin/turnserver; \
    cd /; rm -rf /tmp/coturn /tmp/coturn.tgz; \
    turnserver --version 2>&1 | grep -F "${COTURN_VERSION}"

# rustup-init by version and SHA-256 (the checksums static.rust-lang.org publishes beside each
# binary), not the moving sh.rustup.rs script.
ARG RUSTUP_VERSION=1.28.2
RUN set -eu; \
    case "$(dpkg --print-architecture)" in \
      amd64) triple=x86_64-unknown-linux-gnu; \
             sum=20a06e644b0d9bd2fbdbfd52d42540bdde820ea7df86e92e533c073da0cdd43c ;; \
      arm64) triple=aarch64-unknown-linux-gnu; \
             sum=e3853c5a252fca15252d07cb23a1bdd9377a8c6f3efa01531109281ae47f841c ;; \
      *) echo "no pinned rustup-init for $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 -sSf -o /tmp/rustup-init \
      "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${triple}/rustup-init"; \
    echo "${sum}  /tmp/rustup-init" | sha256sum -c -; \
    chmod +x /tmp/rustup-init; \
    /tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain ${RUST_VERSION} \
      --component clippy,rustfmt; \
    rm /tmp/rustup-init; chmod -R a+w $RUSTUP_HOME $CARGO_HOME

# Playwright test runner, pinned to the browsers the base image ships, installed exactly as
# interop/package-lock.json resolved it (integrity-checked; no install scripts).
COPY interop/package.json interop/package-lock.json /opt/interop/
RUN cd /opt/interop && npm ci --ignore-scripts --no-audit --no-fund && npx playwright --version

# Go for the Pion peer (peers/pion): the toolchain by version and SHA-256 (the checksums
# go.dev/dl publishes), and every module peers/pion/image/go.sum pins, fetched (and checked
# against go.sum) into the image's module cache, so the peer builds offline at run time.
ARG GO_VERSION=1.27.4
RUN set -eu; \
    case "$(dpkg --print-architecture)" in \
      amd64) arch=amd64; sum=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840 ;; \
      arm64) arch=arm64; sum=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92 ;; \
      *) echo "no pinned Go for $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 -sSfL -o /tmp/go.tgz "https://go.dev/dl/go${GO_VERSION}.linux-${arch}.tar.gz"; \
    echo "${sum}  /tmp/go.tgz" | sha256sum -c -; \
    tar -C /usr/local -xzf /tmp/go.tgz; rm /tmp/go.tgz
ENV PATH=/usr/local/go/bin:$PATH GOMODCACHE=/opt/go/mod GOTOOLCHAIN=local
COPY peers/pion/image/go.mod peers/pion/image/go.sum /opt/peers/pion/
RUN cd /opt/peers/pion && go mod download && chmod -R a+rX /opt/go

# Python for the aiortc peer (peers/aiortc): a venv on the image's CPython with exactly the
# wheels peers/aiortc/image/requirements.txt pins by SHA-256 (no resolution), and aiortc itself
# (pure Python) built from upstream's main branch at a pinned commit, its source archive checked
# by SHA-256 and built offline with the pinned setuptools. The commit is the first with both
# fixes for parser bugs of aiortc 1.16.0 that the engine's SDP and RTCP meet; no release has
# them yet (1.16.0 is the latest), so this is to be dropped for the release that does:
# - 6a76d5e0 "Parse a=extmap lines into their own SDP description": an a=extmap extension
#   attribute (RFC 8285 5, the engine's RFC 6904 encrypted forms) made it refuse the
#   description, https://github.com/aiortc/aiortc/issues/1492;
# - 0ee2bd29 "Align RTCP SDES chunks to 32-bit boundaries": an RTCP SDES packet with several
#   chunks (RFC 3550 6.5) made it drop the whole compound packet, its RR and NACKs with it,
#   https://github.com/aiortc/aiortc/issues/1496.
# The whole package comes from that commit, not two files over the 1.16.0 wheel: the extmap fix
# also changes rtcpeerconnection.py (it reads the new SdpMedia.extmap), so a partial overlay
# would lose the negotiated header extensions. The codecs stay the pinned compiled wheels (av,
# pylibsrtp, cryptography, google-crc32c).
RUN apt-get update && apt-get install -y --no-install-recommends python3-venv \
    && rm -rf /var/lib/apt/lists/*
COPY peers/aiortc/image/requirements.txt /opt/peers/aiortc/
ARG AIORTC_COMMIT=0ee2bd29ad77018dc2dae9c841ea5bd14d2550ee
ARG AIORTC_SHA256=9f2a6308e53813eb62fb604e38619178df72f5cfd4ccdc3dbca5b7f0b2c86ca7
RUN set -eu; \
    python3 -m venv /opt/peers/aiortc/venv; \
    /opt/peers/aiortc/venv/bin/pip install --no-cache-dir --disable-pip-version-check \
      --require-hashes --only-binary :all: --no-deps -r /opt/peers/aiortc/requirements.txt; \
    curl --proto '=https' --tlsv1.2 -sSfL -o /tmp/aiortc.tgz \
      "https://github.com/aiortc/aiortc/archive/${AIORTC_COMMIT}.tar.gz"; \
    echo "${AIORTC_SHA256}  /tmp/aiortc.tgz" | sha256sum -c -; \
    mkdir /tmp/aiortc; tar -C /tmp/aiortc --strip-components=1 -xzf /tmp/aiortc.tgz; \
    /opt/peers/aiortc/venv/bin/pip install --no-cache-dir --disable-pip-version-check \
      --no-deps --no-build-isolation --no-index /tmp/aiortc; \
    rm -rf /tmp/aiortc /tmp/aiortc.tgz; \
    /opt/peers/aiortc/venv/bin/python -I -c 'from aiortc.sdp import ExtmapDescription'; \
    chmod -R a+rX /opt/peers/aiortc

# GStreamer Python GI bindings and libnice ICE transport for the GStreamer webrtcbin peer
# (peers/gstreamer). The GStreamer core and plugin packages are already installed above; on
# Ubuntu 24.04 (GStreamer 1.24.2), gir1.2-gst-plugins-base-1.0 provides GstSdp/GstRtp and
# gir1.2-gst-plugins-bad-1.0 provides GstWebRTC. nlohmann-json3-dev provides the header-only
# JSON library used by peers/libdatachannel offline at run time.
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3-gi gir1.2-gstreamer-1.0 gir1.2-gst-plugins-base-1.0 \
        gir1.2-gst-plugins-bad-1.0 gstreamer1.0-nice nlohmann-json3-dev \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -c 'import gi; gi.require_version("Gst","1.0"); gi.require_version("GstWebRTC","1.0"); gi.require_version("GstSdp","1.0"); gi.require_version("GstRtp","1.0"); from gi.repository import Gst, GstWebRTC, GstSdp, GstRtp, GLib; Gst.init(None); assert Gst.ElementFactory.make("webrtcbin", None) is not None'

# libdatachannel (MPL-2.0) built from its pinned v0.25.0 commit with its pinned git submodules
# (libjuice 9924b454, usrsctp 6a768c46, libsrtp d33b8ffb, plog 94899e0b) and installed statically
# into /usr/local so peers/libdatachannel builds offline at run time.
ARG LIBDATACHANNEL_VERSION=v0.25.0
ARG LIBDATACHANNEL_COMMIT=af4d275e6a61ba3da7ed83dec8d2edb63f51a2bc
RUN set -eu; \
    git clone --depth 1 --branch "${LIBDATACHANNEL_VERSION}" \
      https://github.com/paullouisageneau/libdatachannel.git /tmp/libdatachannel; \
    cd /tmp/libdatachannel; \
    test "$(git rev-parse HEAD)" = "${LIBDATACHANNEL_COMMIT}"; \
    git submodule update --init --recursive --depth 1 \
      deps/libjuice deps/libsrtp deps/plog deps/usrsctp; \
    cmake -S . -B build \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_INSTALL_PREFIX=/usr/local \
      -DCMAKE_INSTALL_LIBDIR=lib \
      -DBUILD_SHARED_LIBS=OFF \
      -DUSE_SYSTEM_SRTP=0 \
      -DNO_WEBSOCKET=0 \
      -DNO_MEDIA=0 \
      -DNO_EXAMPLES=1 \
      -DNO_TESTS=1; \
    cmake --build build -j"$(nproc)"; \
    cmake --install build; \
    cd /; rm -rf /tmp/libdatachannel; \
    printf '%s\n' \
      '#include <rtc/rtc.hpp>' \
      '#include <nlohmann/json.hpp>' \
      'int main() { rtcPreload(); nlohmann::json j = {{"ok", true}}; return j["ok"].get<bool>() ? 0 : 1; }' \
      | g++ -std=c++17 -DRTC_STATIC -x c++ - -o /tmp/ldc-check \
        -I/usr/local/include -L/usr/local/lib \
        -ldatachannel -ljuice -lusrsctp -lsrtp2 -lssl -lcrypto -lpthread; \
    /tmp/ldc-check; rm -f /tmp/ldc-check

# Native libwebrtc prebuilt (webrtc-sdk/libwebrtc, Apache-2.0 wrapper around Google libwebrtc M150
# branch 7871, BSD-3-Clause) installed under /opt/libwebrtc so peers/libwebrtc builds offline at
# run time against libwebrtc.so with standard g++ (-DRTC_DESKTOP_DEVICE). pulseaudio provides a
# headless null-sink audio server so libwebrtc's Linux AudioDeviceModule initializes cleanly.
ARG LIBWEBRTC_VERSION=libwebrtc.m150.7871.06
RUN set -eu; \
    apt-get update && apt-get install -y --no-install-recommends pulseaudio \
    && rm -rf /var/lib/apt/lists/*; \
    case "$(dpkg --print-architecture)" in \
      amd64) arch=x64; \
             sum=2a5c34427ddf8cef0104ae7cd4fa8c3752eead4b09d32a73bf68956b8e21d3ac ;; \
      arm64) arch=arm64; \
             sum=9539a007dfc095c4d83f453b40b4965d32fdb280c5f73a241911c8e913b51bde ;; \
      *) echo "no pinned libwebrtc for $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 -sSfL -o /tmp/libwebrtc.zip \
      "https://github.com/webrtc-sdk/libwebrtc/releases/download/${LIBWEBRTC_VERSION}/libwebrtc-linux-${arch}-release.zip"; \
    echo "${sum}  /tmp/libwebrtc.zip" | sha256sum -c -; \
    python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' \
      /tmp/libwebrtc.zip /tmp/libwebrtc-extract; \
    mkdir -p /opt/libwebrtc; \
    mv "/tmp/libwebrtc-extract/linux-${arch}-release"/* /opt/libwebrtc/; \
    rm -rf /tmp/libwebrtc.zip /tmp/libwebrtc-extract; \
    chmod -R a+rX /opt/libwebrtc; \
    printf '%s\n' \
      '#include "libwebrtc.h"' \
      '#include "rtc_peerconnection_factory.h"' \
      'int main() { libwebrtc::LibWebRTC::Initialize(); auto f = libwebrtc::LibWebRTC::CreateRTCPeerConnectionFactory(); bool ok = f && f->Initialize(); if (f) f->Terminate(); f = nullptr; libwebrtc::LibWebRTC::Terminate(); return ok ? 0 : 1; }' \
      | g++ -std=c++17 -DRTC_DESKTOP_DEVICE -x c++ - -o /tmp/lw-check \
        -I/opt/libwebrtc/include -L/opt/libwebrtc/lib -lwebrtc -Wl,-rpath,/opt/libwebrtc/lib; \
    /tmp/lw-check; rm -f /tmp/lw-check

# External SFU 1: mediasoup (ISC) pinned via sfu/package-lock.json (--ignore-scripts, no
# postinstall network fetch) with SHA-256-verified prebuilt mediasoup-worker binaries for both
# Linux kernel 6 (GitHub ubuntu-latest) and kernel 7 (local Docker Desktop), selected at run time.
# The same /opt/sfu node_modules holds @livekit/protocol, sdp-transform and ws for the SFU tests.
ARG MEDIASOUP_VERSION=3.34.1
COPY sfu/package.json sfu/package-lock.json /opt/sfu/
RUN set -eu; \
    cd /opt/sfu; \
    npm ci --ignore-scripts --no-audit --no-fund; \
    case "$(dpkg --print-architecture)" in \
      amd64) arch=x64; \
             sum6=70de4904bcbe1688264be3f5ce8f925aa8edb0df31a09a200180178e4c85d2f0; \
             sum7=ab809fc06600a089d66f47f3c6dafe747e4e6d9e38e32186d3f391c10e4ea306 ;; \
      arm64) arch=arm64; \
             sum6=acfb2c85a65aa37e54d1c1865b37a0e12bcfca1159f0cdc20346d01cd1eb886b; \
             sum7=9f7901782d2e1e1cbed7007ce06406251a7a2b705860f5f190931a9a3b52f6ff ;; \
      *) echo "no pinned mediasoup-worker for $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    mkdir -p /opt/sfu/workers; \
    for k in 6 7; do \
      eval "sum=\$sum${k}"; \
      curl --proto '=https' --tlsv1.2 -sSfL -o "/tmp/ms-k${k}.tgz" \
        "https://github.com/versatica/mediasoup/releases/download/${MEDIASOUP_VERSION}/mediasoup-worker-${MEDIASOUP_VERSION}-linux-${arch}-kernel${k}.tgz"; \
      echo "${sum}  /tmp/ms-k${k}.tgz" | sha256sum -c -; \
      tar -C /opt/sfu/workers -xzf "/tmp/ms-k${k}.tgz" mediasoup-worker; \
      mv /opt/sfu/workers/mediasoup-worker "/opt/sfu/workers/mediasoup-worker-kernel${k}"; \
      chmod 0755 "/opt/sfu/workers/mediasoup-worker-kernel${k}"; \
      rm -f "/tmp/ms-k${k}.tgz"; \
    done; \
    chmod -R a+rX /opt/sfu; \
    KMAJ=$(uname -r | cut -d. -f1); \
    W="/opt/sfu/workers/mediasoup-worker-kernel${KMAJ}"; \
    [ -x "$W" ] || W=/opt/sfu/workers/mediasoup-worker-kernel6; \
    MEDIASOUP_WORKER_BIN="$W" node -e 'import("mediasoup").then(async m => { const w = await m.createWorker({ logLevel: "warn" }); console.log("mediasoup", m.version, "pid", w.pid); w.close(); })'

# External SFU 2: Janus WebRTC Server (GPL-3.0, test image only) from Ubuntu 24.04 noble/universe,
# pinned to 1.1.2-1build5 (includes VideoRoom plugin, HTTP transport, libnice ICE, OpenSSL DTLS,
# libsrtp2 SRTP and libusrsctp2 DataChannel support).
ARG JANUS_DEB_VERSION=1.1.2-1build5
RUN apt-get update && apt-get install -y --no-install-recommends \
        "janus=${JANUS_DEB_VERSION}" \
    && rm -rf /var/lib/apt/lists/* \
    && janus -h 2>&1 | grep -F "Janus version: 1102" \
    && test -f /usr/lib/"$(dpkg-architecture -qDEB_HOST_MULTIARCH)"/janus/plugins/libjanus_videoroom.so \
    && test -f /usr/lib/"$(dpkg-architecture -qDEB_HOST_MULTIARCH)"/janus/transports/libjanus_http.so

# External SFU 3: LiveKit server (Apache-2.0) official Linux release binary, verified by SHA-256.
ARG LIVEKIT_VERSION=1.14.0
RUN set -eu; \
    case "$(dpkg --print-architecture)" in \
      amd64) arch=amd64; \
             sum=9e1e8fccab70d0b5c0c9a507e94d0935fa8aead7aeef9bb4140a1127a1af793b ;; \
      arm64) arch=arm64; \
             sum=30938fd4ffbee4d9e828e5c411342d7d3c9babe4dc0313b6046400ef7c4908c5 ;; \
      *) echo "no pinned livekit-server for $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 -sSfL -o /tmp/livekit.tgz \
      "https://github.com/livekit/livekit/releases/download/v${LIVEKIT_VERSION}/livekit_${LIVEKIT_VERSION}_linux_${arch}.tar.gz"; \
    echo "${sum}  /tmp/livekit.tgz" | sha256sum -c -; \
    tar -C /usr/local/bin -xzf /tmp/livekit.tgz livekit-server; \
    chmod 0755 /usr/local/bin/livekit-server; \
    rm -f /tmp/livekit.tgz; \
    livekit-server --version

WORKDIR /src
