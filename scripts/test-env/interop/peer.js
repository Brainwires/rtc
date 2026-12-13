// In-page side of the interop tests: an RTCPeerConnection signalling with
// examples/interop-peer over a WebSocket. The browser offers; the Rust peer answers (and
// offers only when asked with "request-offer").
(() => {
  window.__interopDescriptions = window.__interopDescriptions || [];
  window.__interopActiveStreams = window.__interopActiveStreams || [];
  window.__interopActiveSessions = window.__interopActiveSessions || [];
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const trackStream = (stream) => {
    if (stream) window.__interopActiveStreams.push(stream);
    return stream;
  };

  async function until(fn, ms, what) {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      const v = await fn();
      if (v) return v;
      await sleep(100);
    }
    throw new Error(`timed out waiting for ${what}`);
  }

  function canvasStream(width = 320, height = 240) {
    const c = document.createElement("canvas");
    c.width = width;
    c.height = height;
    const safariMode = Boolean(window.__useMockCapture);
    if (safariMode) {
      c.style.width = `${width}px`;
      c.style.height = `${height}px`;
    }
    document.body.appendChild(c);
    const g = c.getContext("2d");
    let n = 0;
    let stream = null;
    const draw = () => {
      n++;
      g.fillStyle = `hsl(${(n * 7) % 360} 80% 50%)`;
      g.fillRect(0, 0, width, height);
      g.fillStyle = "#fff";
      g.font = "40px sans-serif";
      g.fillText(String(n), 20 + (n % 200), 120);
      if (safariMode) {
        const vt = stream && stream.getVideoTracks()[0];
        if (vt && typeof vt.requestFrame === "function") {
          try {
            vt.requestFrame();
          } catch {}
        }
      }
    };
    // Paint one initial frame synchronously before captureStream() so Safari / WebKit
    // immediately has a valid video frame on the track.
    draw();
    stream = c.captureStream(30);
    const timer = setInterval(() => {
      const vt = stream.getVideoTracks()[0];
      if (vt && vt.readyState === "ended") {
        clearInterval(timer);
        return;
      }
      draw();
    }, 33);
    // Only drive a companion requestAnimationFrame loop on Safari (where setInterval can be
    // throttled on headless macOS VMs). Non-Safari browsers (especially Chromium netem
    // jitter-buffer pacing tests) must keep a single steady 33 ms cadence.
    if (safariMode && typeof requestAnimationFrame === "function") {
      let lastRaf = 0;
      const tick = (ts) => {
        const vt = stream.getVideoTracks()[0];
        if (vt && vt.readyState === "ended") return;
        if (ts - lastRaf >= 30) {
          lastRaf = ts;
          draw();
        }
        requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    }
    return trackStream(stream);
  }

  let sharedAudioCtx = null;

  function unlockAudio() {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return null;
    if (!sharedAudioCtx || sharedAudioCtx.state === "closed") {
      sharedAudioCtx = new Ctx();
    }
    if (sharedAudioCtx.state === "suspended") {
      sharedAudioCtx.resume().catch(() => {});
    }
    return sharedAudioCtx;
  }

  function audioContextInfo() {
    return sharedAudioCtx
      ? { state: sharedAudioCtx.state, currentTime: sharedAudioCtx.currentTime, sampleRate: sharedAudioCtx.sampleRate }
      : null;
  }

  function audioStream() {
    const ctx = unlockAudio() || new (window.AudioContext || window.webkitAudioContext)();
    const osc = ctx.createOscillator();
    osc.frequency.value = 440;
    const dst = ctx.createMediaStreamDestination();
    osc.connect(dst);
    osc.start();
    if (ctx.state === "suspended") ctx.resume().catch(() => {});
    return trackStream(dst.stream);
  }

  // Prefer native mock capture via getUserMedia when enabled (e.g. Safari on headless macOS
  // VMs with WebKitMockCaptureDevicesEnabled), with a short timeout fallback to synthetic
  // canvasStream() / audioStream() so we never hang on a permission dialog.
  async function tryGetUserMedia(constraints, timeoutMs = 3000) {
    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== "function") {
      return null;
    }
    try {
      const stream = await Promise.race([
        navigator.mediaDevices.getUserMedia(constraints),
        sleep(timeoutMs).then(() => null),
      ]);
      if (!stream) return null;
      const tracks = stream.getTracks();
      if (!tracks.length || tracks.every((t) => t.readyState === "ended")) return null;
      return stream;
    } catch {
      return null;
    }
  }

  async function videoSource(width = 320, height = 240) {
    if (window.__useMockCapture) {
      const gum = await tryGetUserMedia({
        video: { width: { ideal: width }, height: { ideal: height }, frameRate: { ideal: 30 } },
        audio: false,
      });
      if (gum) {
        const vt = gum.getVideoTracks()[0];
        const settings = vt && typeof vt.getSettings === "function" ? vt.getSettings() : {};
        // For high-res simulcast (>= 960px), ensure mock camera delivers enough width, else
        // fall back to canvasStream(width, height).
        if (!width || width < 960 || !settings.width || settings.width >= 960) {
          return { stream: trackStream(gum), source: "getUserMedia", settings };
        }
        gum.getTracks().forEach((t) => t.stop());
      }
    }
    return { stream: canvasStream(width, height), source: "canvas", settings: { width, height } };
  }

  async function audioSource() {
    if (window.__useMockCapture) {
      const gum = await tryGetUserMedia({ audio: true, video: false });
      if (gum) {
        return { stream: trackStream(gum), source: "getUserMedia" };
      }
    }
    return { stream: audioStream(), source: "AudioContext" };
  }

  function hasCodec(kind, mime, dir = "sender") {
    const caps = (dir === "sender" ? RTCRtpSender : RTCRtpReceiver).getCapabilities(kind);
    return !!caps && caps.codecs.some((c) => c.mimeType.toLowerCase() === mime.toLowerCase());
  }

  // Prefers `mime` and keeps the RTX format (RFC 4588): setCodecPreferences offers only what
  // its list has, so a list of the primary alone leaves RTX out of the offer, and the answer
  // then has none either (RFC 9429 section 5.3.1).
  function prefer(transceiver, kind, mime) {
    const caps = RTCRtpReceiver.getCapabilities(kind).codecs;
    const first = caps.filter((c) => c.mimeType.toLowerCase() === mime.toLowerCase());
    if (!first.length) throw new Error(`no ${mime}`);
    const rtx = caps.filter((c) => c.mimeType.toLowerCase() === `${kind}/rtx`);
    if (transceiver.setCodecPreferences) transceiver.setCodecPreferences([...first, ...rtx]);
  }

  // Whether trickled candidate `c` (RTCIceCandidateInit) belongs to description `sdp`: a media
  // section with its sdpMid (else at its sdpMLineIndex) whose ICE ufrag (the section's, else
  // the session's) is the candidate's usernameFragment, when it names one.
  function candidateFits(c, sdp) {
    if (!sdp) return false;
    const [session, ...media] = sdp.split(/\r?\nm=/);
    const ufrag = (text) => (text.match(/^a=ice-ufrag:(\S+)/m) || [])[1];
    let section;
    if (c.sdpMid !== null && c.sdpMid !== undefined) {
      section = media.find((m) => (m.match(/^a=mid:(\S+)/m) || [])[1] === c.sdpMid);
    } else if (c.sdpMLineIndex !== null && c.sdpMLineIndex !== undefined) section = media[c.sdpMLineIndex];
    else return true;
    if (section === undefined) return false;
    return !c.usernameFragment || (ufrag(section) || ufrag(session)) === c.usernameFragment;
  }

  // opts: insertableStreams (Chromium's encoded streams), rtc (more RTCConfiguration members:
  // iceServers, iceTransportPolicy, ...).
  async function open(url, scenario, opts = {}) {
    const pc = new RTCPeerConnection({ encodedInsertableStreams: !!opts.insertableStreams, ...(opts.rtc || {}) });
    const ws = new WebSocket(url);
    await new Promise((res, rej) => {
      ws.onopen = res;
      ws.onerror = () => rej(new Error(`websocket ${url} failed`));
    });
    const s = {
      pc,
      ws,
      reports: [],
      errors: [],
      remoteOffers: 0,
      ignoredOffers: 0,
      // The answers this side sent to Rust's offers.
      answersSent: 0,
      // Awaited between applying this side's answer and sending it: a test holds the answer
      // back while the browser, which sends from the moment it applied the answer, is already
      // sending (media that overtakes its answer, RFC 3264 section 5.1).
      beforeAnswer: null,
      makingOffer: false,
      sentScenario: false,
      localCandidates: [],
      // Perfect negotiation's impolite peer: an offer that arrives while ours is outstanding
      // is ignored (the Rust side is the polite one and rolls back).
      impolite: false,
      // Edits the answer from Rust before it is applied (a test of a wrong fingerprint).
      mungeAnswer: null,
      // Edits an offer from Rust before it is applied (an answerer that does not bundle).
      mungeRemoteOffer: null,
      // Every description sent or applied, in order: [direction, type, sdp] (what a failing
      // scenario reports).
      descriptions: [],
    };
    // The scenario goes with the first offer or request for one, whichever this side sends
    // first: the Rust side applies it before it sets any description (its header encryption
    // policy, say, cannot change once one is set).
    const send = (m) => {
      if ((m.type === "offer" || m.type === "request-offer") && !s.sentScenario) {
        m = { ...m, scenario };
        s.sentScenario = true;
      }
      ws.send(JSON.stringify(m));
    };
    // Trickled candidates follow the description they belong to (RFC 8838 section 4): one is
    // sent only once the Rust side has the description whose media section (mid) and ICE
    // ufrag it names. Until then it waits; one of a description that was never sent (a local
    // offer rolled back before it went out) is dropped, since Rust would rightly refuse a
    // candidate naming no media section of its remote description.
    let sentSdp = null;
    let held = [];
    const flushCandidates = () => {
      const keep = [];
      for (const c of held) {
        if (c === null) {
          if (keep.length === 0) send({ type: "candidate", candidate: null });
          else keep.push(c);
        } else if (candidateFits(c, sentSdp)) send({ type: "candidate", candidate: c });
        else if (candidateFits(c, pc.localDescription && pc.localDescription.sdp)) keep.push(c);
      }
      held = keep;
    };
    const sendDescription = (type, sdp) => {
      // The description as this browser wrote it (before any munging), for the SDP fixtures
      // the engine's grammar checks are tested against (common.mjs recordDescriptions).
      window.__interopDescriptions.push({ type, sdp: pc.localDescription ? pc.localDescription.sdp : sdp });
      s.descriptions.push(["sent", type, sdp]);
      send({ type, sdp });
      sentSdp = sdp;
      flushCandidates();
    };
    pc.onicecandidate = (e) => {
      if (e.candidate && e.candidate.candidate) s.localCandidates.push(e.candidate.candidate);
      held.push(e.candidate ? e.candidate.toJSON() : null);
      flushCandidates();
    };
    // Messages are handled one at a time, in arrival order, as a signalling channel's are
    // (perfect negotiation): an offer that follows an answer is looked at once the answer is
    // applied, not while it still is, which would take it for a colliding one.
    let inbox = Promise.resolve();
    ws.onmessage = (ev) => {
      inbox = inbox.then(() => handle(JSON.parse(ev.data)));
    };
    const handle = async (m) => {
      try {
        if (m.type === "answer") {
          const sdp = s.mungeAnswer ? s.mungeAnswer(m.sdp) : m.sdp;
          s.descriptions.push(["received", "answer", sdp]);
          await pc.setRemoteDescription({ type: "answer", sdp });
        } else if (m.type === "offer") {
          s.remoteOffers++;
          if (s.impolite && pc.signalingState !== "stable") {
            s.ignoredOffers++;
            s.descriptions.push(["ignored", "offer", m.sdp]);
            return;
          }
          const sdp = s.mungeRemoteOffer ? s.mungeRemoteOffer(m.sdp) : m.sdp;
          s.descriptions.push(["received", "offer", sdp]);
          await pc.setRemoteDescription({ type: "offer", sdp });
          await pc.setLocalDescription();
          if (s.beforeAnswer) await s.beforeAnswer();
          sendDescription("answer", pc.localDescription.sdp);
          s.answersSent++;
        } else if (m.type === "candidate") {
          // Trickled by the Rust side (its engine-gathered TCP candidates).
          if (m.candidate && m.candidate.candidate) await pc.addIceCandidate(m.candidate);
        } else if (m.type === "report") s.reports.push(m);
        else if (m.type === "error") s.errors.push(m.error);
      } catch (e) {
        s.errors.push(String(e));
      }
    };
    // Makes an offer and applies it locally, without sending it.
    s.makeOffer = async () => {
      await pc.setLocalDescription(await pc.createOffer());
      s.descriptions.push(["local", "offer", pc.localDescription.sdp]);
    };
    // Sends the local offer (munged by `mungeOffer` when given: what Rust receives, not what
    // this side applied) and waits for the answer.
    s.sendOffer = async (mungeOffer) => {
      const sdp = mungeOffer ? mungeOffer(pc.localDescription.sdp) : pc.localDescription.sdp;
      sendDescription("offer", sdp);
      // A Rust-side error (an {"type":"error"} message) or a refused answer is the reason an
      // answer never applies: name them instead of only the timeout.
      await until(() => pc.signalingState === "stable", 15000, "the answer").catch((e) => {
        throw new Error(`${e.message}; errors: ${JSON.stringify(s.errors)}; descriptions: ${JSON.stringify(transportLines(s.descriptions))}`);
      });
    };
    s.negotiate = async (mungeOffer) => {
      await s.makeOffer();
      await s.sendOffer(mungeOffer);
    };
    s.send = send;
    s.connected = () =>
      until(() => pc.connectionState === "connected" || (pc.connectionState === "failed" && "failed"), 30000,
        "connection").then((v) => {
        if (v === "failed") throw new Error("connection failed");
      });
    s.report = async () => {
      const n = s.reports.length;
      send({ type: "report" });
      await until(() => s.reports.length > n, 5000, "report");
      return s.reports[s.reports.length - 1];
    };
    s.close = () => {
      try { pc.close(); } catch {}
      try { ws.close(); } catch {}
      const idx = window.__interopActiveSessions.indexOf(s);
      if (idx >= 0) window.__interopActiveSessions.splice(idx, 1);
    };
    window.__interopActiveSessions.push(s);
    return s;
  }

  // Sends `count` messages on `dc` and waits for the echo; returns them in arrival order.
  async function echo(dc, count, size = 0) {
    const got = [];
    dc.binaryType = "arraybuffer";
    dc.onmessage = (e) => got.push(typeof e.data === "string" ? e.data : new Uint8Array(e.data));
    if (dc.readyState !== "open") await new Promise((r) => (dc.onopen = r));
    for (let i = 0; i < count; i++) {
      if (size) {
        const b = new Uint8Array(size);
        b.fill(i % 251);
        new DataView(b.buffer).setUint32(0, i);
        dc.send(b);
      } else dc.send(`msg-${i}`);
      while (dc.bufferedAmount > 1 << 20) await sleep(5);
    }
    return { got, wait: (n, ms) => until(() => got.length >= n, ms, `${n} echoed messages (have ${got.length})`) };
  }

  async function inbound(pc, kind) {
    const stats = await pc.getStats();
    let rtp = null;
    const codecs = {};
    stats.forEach((r) => {
      if (r.type === "inbound-rtp" && r.kind === kind && (!rtp || (r.packetsReceived || 0) > (rtp.packetsReceived || 0))) rtp = r;
      if (r.type === "codec") codecs[r.id] = r.mimeType;
    });
    return rtp ? { ...rtp, mimeType: codecs[rtp.codecId] } : null;
  }

  // The selected candidate pair's local and remote candidate stats (transport's
  // selectedCandidatePairId; Firefox marks the pair itself with `selected`).
  async function selectedPair(pc) {
    const stats = await pc.getStats();
    const all = new Map();
    let pairId = null;
    stats.forEach((r) => {
      all.set(r.id, r);
      if (r.type === "transport" && r.selectedCandidatePairId) pairId = r.selectedCandidatePairId;
    });
    let pair = pairId ? all.get(pairId) : null;
    if (!pair) {
      for (const r of all.values()) {
        if (r.type === "candidate-pair" && (r.selected || (r.nominated && r.state === "succeeded"))) pair = r;
      }
    }
    if (!pair) return null;
    return { pair, local: all.get(pair.localCandidateId), remote: all.get(pair.remoteCandidateId) };
  }

  // The first byte of every a=fingerprint hash changed: the certificate no longer matches it.
  function wrongFingerprint(sdp) {
    return sdp.replace(/^(a=fingerprint:\S+ )([0-9A-Fa-f]{2})/gm, (_, head, b) =>
      head + (b.toUpperCase() === "00" ? "FF" : "00"));
  }

  // The transport lines of each description in `descriptions` (session BUNDLE groups; per
  // m= section its m= line, mid, ufrag, setup, bundle-only, tls-id and candidate count), for
  // a failure report.
  function transportLines(descriptions) {
    return descriptions.map(([dir, type, sdp]) => {
      const [session, ...media] = sdp.split(/\r?\nm=/);
      const groups = [...session.matchAll(/^a=group:BUNDLE[^\r\n]*/gm)].map((g) => g[0]);
      const sections = media.map((m) => {
        const pick = (re) => (m.match(re) || [])[1];
        return [
          m.split(/\r?\n/)[0].split(" ").slice(0, 2).join(" "),
          `mid=${pick(/^a=mid:(\S+)/m)}`,
          `ufrag=${pick(/^a=ice-ufrag:(\S+)/m)}`,
          `setup=${pick(/^a=setup:(\S+)/m)}`,
          /^a=bundle-only/m.test(m) ? "bundle-only" : "",
          pick(/^a=tls-id:(\S+)/m) ? `tls-id=${pick(/^a=tls-id:(\S+)/m).slice(0, 8)}` : "",
          `candidates=${(m.match(/^a=candidate:/gm) || []).length}`,
          pick(/^a=(sendrecv|sendonly|recvonly|inactive)\r?$/m) || "",
        ].filter(Boolean).join(" ");
      });
      return `${dir} ${type}: ${groups.join(" | ") || "no group"} || ${sections.join(" || ")}`;
    });
  }

  // The m-lines of a description: kind, port, direction and mid.
  function mlines(sdp) {
    return sdp.split(/\r\n(?=m=)/).slice(1).map((sec) => ({
      kind: sec.match(/^m=(\S+)/)[1],
      port: Number(sec.match(/^m=\S+ (\d+)/)[1]),
      dir: (sec.match(/^a=(sendrecv|sendonly|recvonly|inactive)\r?$/m) || [, "sendrecv"])[1],
      mid: (sec.match(/^a=mid:(\S+)/m) || [, null])[1],
      rtx: /^a=rtpmap:\d+ rtx\//im.test(sec),
    }));
  }

  // The payload types of the sections a description accepts (port not 0, RFC 3264 section 6).
  function sdpPayloadTypes(sdp) {
    const pts = new Set();
    for (const m of (sdp || "").matchAll(/^m=\S+ (\d+) \S+((?: \d+)*)\r?$/gm)) {
      if (m[1] !== "0") m[2].trim().split(/\s+/).filter(Boolean).forEach((pt) => pts.add(Number(pt)));
    }
    return pts;
  }

  // What the Rust side received on a payload type description `sdp` does not have
  // (interop-peer's `wireRtp.received`, counted from the SRTP header before the engine looks
  // at it): [{ payloadType, packets }]. Against the answer: media an offerer must not send (RFC
  // 3264 section 7: "It MUST send using a media format listed in the answer"), which the engine
  // ignores (RFC 3550 section 5.1). Against the browser's own offer: also a format the answer
  // added beyond the offer (RFC 9429 section 5.3.1), which the browser may send with.
  function receivedOutside(report, sdp) {
    const listed = sdpPayloadTypes(sdp);
    return Object.entries(report?.wireRtp?.received || {})
      .filter(([pt]) => !listed.has(Number(pt)))
      .map(([pt, c]) => ({ payloadType: Number(pt), packets: c.packets }));
  }

  // The `kind` section's format lines (m=, a=rtpmap, a=fmtp) of a description.
  function codecLines(sdp, kind) {
    const section = (sdp || "").split(/\r?\n(?=m=)/).find((m) => m.startsWith(`m=${kind} `)) || "";
    return section.split(/\r?\n/).filter((l) => /^(m=|a=rtpmap:|a=fmtp:)/.test(l));
  }

  // How this side sends `kind`, at one moment: the sender's negotiated codecs
  // (RTCRtpSendParameters.codecs) and what its outbound-rtp says it sends with (codecId ->
  // RTCCodecStats payloadType / mimeType / sdpFmtpLine, encoderImplementation), and every
  // codec stats entry the browser reports.
  async function codecView(pc, kind = "video") {
    const view = { t: Math.round(performance.now()) };
    const sender = pc.getSenders().find((x) => x.track && x.track.kind === kind);
    try {
      const p = sender.getParameters();
      view.senderCodecs = (p.codecs || []).map((c) => `${c.payloadType} ${c.mimeType} ${c.sdpFmtpLine || ""}`.trim());
      view.encodingCodecs = (p.encodings || []).map((e) => (e.codec ? e.codec.mimeType : null));
    } catch (e) {
      view.senderCodecs = String(e);
    }
    const stats = await pc.getStats();
    const codecs = new Map();
    stats.forEach((x) => {
      if (x.type === "codec") codecs.set(x.id, x);
    });
    stats.forEach((x) => {
      if (x.type === "outbound-rtp" && x.kind === kind) {
        const c = codecs.get(x.codecId);
        view.sending = {
          ssrc: x.ssrc,
          packetsSent: x.packetsSent,
          encoderImplementation: x.encoderImplementation,
          codec: c ? `${c.payloadType} ${c.mimeType} ${c.sdpFmtpLine || ""}`.trim() : x.codecId || null,
        };
      }
    });
    view.codecStats = [...codecs.values()].map((c) => `${c.payloadType} ${c.mimeType} ${c.sdpFmtpLine || ""}`.trim());
    return view;
  }

  // The browser's own `kind` format table: the format lines of an offer made without codec
  // preferences (what each payload type number means to it).
  async function defaultCodecLines(kind = "video") {
    const pc = new RTCPeerConnection();
    try {
      pc.addTransceiver(kind);
      return codecLines((await pc.createOffer()).sdp, kind);
    } finally {
      pc.close();
    }
  }

  // The BUNDLE layout of a description: its BUNDLE groups (lists of mids), whether it has
  // a=cryptex (session or media level) and a session-level a=fingerprint and, per m= section,
  // its kind, port, mid, a=bundle-only, a=rtcp-mux, a=ice-ufrag and a=sctp-port (null when
  // absent).
  function bundleLayout(sdp) {
    const [session, ...media] = sdp.split(/\r?\nm=/);
    return {
      groups: [...session.matchAll(/^a=group:BUNDLE([^\r\n]*)/gm)].map((g) => g[1].split(" ").filter(Boolean)),
      cryptex: /^a=cryptex\r?$/m.test(sdp),
      sessionFingerprint: /^a=fingerprint:/m.test(session),
      sections: media.map((m) => ({
        kind: m.split(" ")[0],
        port: Number(m.split(" ")[1]),
        mid: (m.match(/^a=mid:(\S+)/m) || [, null])[1],
        bundleOnly: /^a=bundle-only\r?$/m.test(m),
        rtcpMux: /^a=rtcp-mux\r?$/m.test(m),
        iceUfrag: (m.match(/^a=ice-ufrag:(\S+)/m) || [, null])[1],
        sctpPort: (m.match(/^a=sctp-port:(\d+)/m) || [, null])[1],
      })),
    };
  }

  async function transport(pc) {
    const stats = await pc.getStats();
    let t = null;
    stats.forEach((r) => {
      if (r.type === "transport") t = r;
    });
    return t;
  }

  function sink(stream) {
    const isVideo = stream.getVideoTracks().length > 0;
    const v = document.createElement(isVideo ? "video" : "audio");
    v.muted = true;
    v.autoplay = true;
    v.playsInline = true;
    v.setAttribute("muted", "");
    v.setAttribute("autoplay", "");
    v.setAttribute("playsinline", "");
    if (isVideo) {
      // Explicit visible non-zero layout geometry so iOS WebKit / Mobile Safari does not
      // treat the remote <video> as 0x0 or offscreen and stall VideoToolbox decoding.
      v.width = 160;
      v.height = 120;
      v.style.width = "160px";
      v.style.height = "120px";
      v.style.position = "fixed";
      v.style.top = "0";
      v.style.left = "0";
    }
    v.srcObject = stream;
    document.body.appendChild(v);
    v.play().catch(() => {});
  }

  // XOR every encoded frame's payload past its first bytes (the "SFrame-like" end-to-end
  // transform): the Rust peer forwards bytes it cannot decode, the receiving transform undoes it.
  function xorTransform() {
    return new TransformStream({
      transform(frame, ctl) {
        const d = new Uint8Array(frame.data);
        for (let i = 10; i < d.length; i++) d[i] ^= 0x5a;
        frame.data = d.buffer;
        ctl.enqueue(frame);
      },
    });
  }

  function attachTransform(senderOrReceiver) {
    if (senderOrReceiver.createEncodedStreams) {
      const { readable, writable } = senderOrReceiver.createEncodedStreams();
      readable.pipeThrough(xorTransform()).pipeTo(writable);
      return "createEncodedStreams";
    }
    if (window.RTCRtpScriptTransform) {
      const src = `onrtctransform = (e) => { const t = e.transformer; t.readable.pipeThrough(new TransformStream({
        transform(frame, ctl) { const d = new Uint8Array(frame.data); for (let i = 10; i < d.length; i++) d[i] ^= 0x5a;
        frame.data = d.buffer; ctl.enqueue(frame); } })).pipeTo(t.writable); };`;
      const w = new Worker(URL.createObjectURL(new Blob([src], { type: "text/javascript" })));
      senderOrReceiver.transform = new RTCRtpScriptTransform(w, {});
      return "RTCRtpScriptTransform";
    }
    return null;
  }

  const bindUnlock = () => {
    const btn = document.getElementById("unlock");
    if (btn && !btn.__interopUnlockBound) {
      btn.__interopUnlockBound = true;
      btn.addEventListener("click", () => {
        unlockAudio();
      });
    }
  };
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bindUnlock, { once: true });
  } else {
    bindUnlock();
  }

  window.Interop = {
    open, echo, until, sleep, canvasStream, unlockAudio, audioContextInfo, audioStream, videoSource, audioSource,
    hasCodec, prefer, inbound, transport, sink, attachTransform, selectedPair, wrongFingerprint, mlines,
    transportLines, sdpPayloadTypes, receivedOutside, codecLines, codecView, defaultCodecLines, bundleLayout,
  };
})();
