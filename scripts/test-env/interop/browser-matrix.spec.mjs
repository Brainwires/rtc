// Cross-platform real browser <-> rtci interop matrix (Roadmap #105).
//
// Runs the same 10-cell core interop suite across Playwright engines (chromium, firefox,
// webkit, edge-windows) and W3C WebDriver native targets (safari-macos, safari-ios, and
// optional chrome-android / firefox-android). Every test attaches a `browser-version`
// annotation with the exact browser + platform version string, gated by gate.mjs.
import os from "node:os";
import { test as baseTest, expect, chromium, firefox, webkit } from "@playwright/test";
import { WS, RTCI_TURN_UDP } from "./common.mjs";
import { startHttpHarness } from "./http-harness.mjs";
import { WEBDRIVER_TARGETS, openWebDriverSession } from "./wd-client.mjs";
import { naBrowser, naEnv, skipUnlessCodec } from "./na.mjs";

const ENGINE_BY_NAME = { chromium, firefox, webkit };

const MATRIX_TURN_UDP = process.env.RTC_INTEROP_TURN_HOST
  ? {
      urls: `turn:${process.env.RTC_INTEROP_TURN_HOST}:${process.env.RTC_INTEROP_TURN_PORT || 3482}?transport=udp`,
      username: process.env.RTC_TESTENV_TURN_USER || "test",
      credential: process.env.RTC_TESTENV_TURN_PASS || "test",
    }
  : RTCI_TURN_UDP;

function osLabel() {
  if (process.platform === "win32") return `Windows ${os.release()}`;
  if (process.platform === "darwin") return `macOS ${os.release()}`;
  return `Linux ${os.release()} ${os.arch()}`;
}

function playwrightVersionLabel(projectName, browserName, browserVersion, userAgent) {
  if (projectName === "edge-windows") {
    const m = (userAgent || "").match(/Edg\/([^\s]+)/);
    return `Microsoft Edge ${m ? m[1] : browserVersion} (${osLabel()})`;
  }
  const label =
    browserName === "chromium"
      ? "Chromium"
      : browserName === "firefox"
        ? "Firefox"
        : browserName === "webkit"
          ? "WebKit"
          : browserName;
  return `${label} ${browserVersion} (${osLabel()})`;
}

const test = baseTest.extend({
  matrixBackend: [
    async ({}, use, workerInfo) => {
      const project = workerInfo.project.name;
      const harness = await startHttpHarness();
      try {
        if (WEBDRIVER_TARGETS.has(project)) {
          let wd = null;
          let initError = null;
          try {
            wd = await openWebDriverSession(project, { harness });
          } catch (err) {
            // Cache fatal session-creation errors at worker scope so subsequent tests in the
            // same file fail immediately instead of respawning workers and waiting 10x60s.
            initError = err;
          }
          try {
            if (initError) {
              await use({ kind: "error", error: initError, harness, version: "" });
            } else {
              await use({ kind: "webdriver", wd, harness, version: wd.version() });
            }
          } finally {
            if (wd) await wd.close();
          }
          return;
        }
        const projectUse = workerInfo.project.use || {};
        const browserName = projectUse.browserName || "chromium";
        const engine = ENGINE_BY_NAME[browserName];
        if (!engine) throw new Error(`Unknown Playwright browserName "${browserName}" for project ${project}`);
        const launchOptions = {
          headless: projectUse.headless ?? true,
          ...(projectUse.channel ? { channel: projectUse.channel } : {}),
          ...(projectUse.launchOptions || {}),
        };
        const browser = await engine.launch(launchOptions);
        try {
          let ua = "";
          if (project === "edge-windows") {
            const probeCtx = await browser.newContext();
            try {
              const probePage = await probeCtx.newPage();
              ua = await probePage.evaluate(() => navigator.userAgent);
            } finally {
              await probeCtx.close();
            }
          }
          const version = playwrightVersionLabel(project, browserName, browser.version(), ua);
          await use({ kind: "playwright", browser, harness, version });
        } finally {
          await browser.close();
        }
      } finally {
        await harness.close();
      }
    },
    { scope: "worker" },
  ],

  driver: async ({ matrixBackend }, use, testInfo) => {
    const project = testInfo.project.name;
    if (matrixBackend.kind === "error") {
      throw matrixBackend.error;
    }
    testInfo.annotations.push({ type: "browser-version", description: matrixBackend.version });

    if (matrixBackend.kind === "webdriver") {
      const { wd, harness, version } = matrixBackend;
      const useMockCapture = project === "safari-macos" || project === "safari-ios";
      const resetPage = async () => {
        if (wd.isHttpBridge) {
          await wd.resetPage();
          return;
        }
        await wd.navigate(harness.url);
        await wd.executeAsync(async (mockCapture) => {
          const end = Date.now() + 10_000;
          while (!window.Interop && Date.now() < end) {
            await new Promise((r) => setTimeout(r, 50));
          }
          if (!window.Interop) throw new Error("peer.js did not initialize window.Interop");
          window.__useMockCapture = Boolean(mockCapture);
        }, useMockCapture);
        await wd.clickSelector("#unlock");
      };
      const driver = {
        evalPage: (fn, arg) => wd.executeAsync(fn, arg),
        version: () => version,
        resetPage,
      };
      await resetPage();
      await use(driver);
      return;
    }

    const { browser, harness, version } = matrixBackend;
    const context = await browser.newContext();
    const page = await context.newPage();
    page.on("console", (m) => {
      if (m.type() === "error") console.log(`[${project}] console: ${m.text()}`);
    });
    const resetPage = async () => {
      await page.goto(harness.url, { waitUntil: "load" });
      await page.waitForFunction(() => Boolean(window.Interop));
      await page.click("#unlock");
    };
    const driver = {
      evalPage: (fn, arg) => page.evaluate(fn, arg),
      version: () => version,
      resetPage,
    };
    try {
      await resetPage();
      await use(driver);
    } finally {
      await context.close();
    }
  },
});

const TLS_GROUPS = ["X25519MLKEM768", "SecP384r1MLKEM1024", "x25519", "secp256r1", "secp384r1"];
const connectedTransport = (report) =>
  (report?.stats?.transports || []).find((x) => x.dtlsState === "connected") || null;

function recordNegotiated(driver, t, rust) {
  const project = test.info().project.name;
  const version = driver.version();
  console.log(
    `[${project}] ${version}: negotiated tlsVersion=${t?.tlsVersion} dtlsCipher=${t?.dtlsCipher} srtpCipher=${t?.srtpCipher} ` +
      `rust tlsVersion=${rust?.tlsVersion} tlsGroup=${rust?.tlsGroup} dtlsRole=${rust?.dtlsRole}`,
  );
  expect(rust, "rtci's connected transport in its stats report").toBeTruthy();
  expect(["FEFD", "FEFC"]).toContain(rust.tlsVersion);
  if (t?.tlsVersion !== undefined) {
    expect(String(t.tlsVersion).replace(/^0x/i, "").toUpperCase()).toBe(rust.tlsVersion);
  }
  expect(TLS_GROUPS, `rtci's tlsGroup (${rust.tlsVersion})`).toContain(rust.tlsGroup);
  const dtls = rust.tlsVersion === "FEFC" ? "DTLS 1.3" : "DTLS 1.2";
  test.info().annotations.push({
    type: "negotiated",
    description: `${dtls}, ${rust.tlsGroup}, rtci ${rust.dtlsRole ?? "?"}`,
  });
}

// 1. Data channel ordered: 100 ordered strings + 10x64KiB binary echoed.
test("matrix: data channel ordered", async ({ driver }) => {
  const r = await driver.evalPage(async (ws) => {
    const s = await Interop.open(ws, {});
    const dc = s.pc.createDataChannel("interop-matrix", { ordered: true });
    await s.negotiate();
    await s.connected();

    const textEcho = await Interop.echo(dc, 100, 0);
    await textEcho.wait(100, 20000);
    const texts = textEcho.got.slice();

    const binEcho = await Interop.echo(dc, 10, 65536);
    await binEcho.wait(10, 20000);
    const binIds = binEcho.got.map((m) => new DataView(m.buffer).getUint32(0));
    const binSizes = binEcho.got.map((m) => m.length);

    s.close();
    return { texts, binIds, binSizes, errors: s.errors };
  }, WS);

  expect(r.errors).toEqual([]);
  expect(r.texts).toEqual(Array.from({ length: 100 }, (_, i) => `msg-${i}`));
  expect(r.binIds).toEqual(Array.from({ length: 10 }, (_, i) => i));
  expect(new Set(r.binSizes)).toEqual(new Set([65536]));
});

// 2. DTLS and SRTP negotiation (browser offers).
test("matrix: DTLS and SRTP are negotiated", async ({ driver }) => {
  const r = await driver.evalPage(async (ws) => {
    const videoCodec = Interop.hasCodec("video", "video/VP8", "sender")
      ? "VP8"
      : Interop.hasCodec("video", "video/H264", "sender")
        ? "H264"
        : null;
    const s = await Interop.open(ws, videoCodec ? { media: "reflect", video: videoCodec } : {});
    let src = null;
    if (videoCodec) {
      src = await Interop.videoSource(320, 240);
      const tr = s.pc.addTransceiver(src.stream.getVideoTracks()[0], { direction: "sendrecv" });
      Interop.prefer(tr, "video", `video/${videoCodec}`);
    } else {
      s.pc.createDataChannel("dtls");
    }
    await s.negotiate();
    await s.connected();
    await Interop.sleep(1000);
    const t = await Interop.transport(s.pc);
    const report = await s.report();
    s.close();
    if (src) src.stream.getTracks().forEach((x) => x.stop());
    return { t, report };
  }, WS);

  const t = r.t;
  expect(t?.dtlsState).toBe("connected");
  recordNegotiated(driver, t, connectedTransport(r.report));
  if (t.dtlsCipher !== undefined) expect(t.dtlsCipher).toMatch(/AES_128_GCM|AES_256_GCM|CHACHA20/);
  if (t.srtpCipher !== undefined) expect(t.srtpCipher).toMatch(/AES|AEAD/);
});

// 3. DTLS key exchange group (Rust offers via request-offer).
test("matrix: DTLS key exchange group, Rust offers", async ({ driver }) => {
  const r = await driver.evalPage(async (ws) => {
    const s = await Interop.open(ws, {});
    const got = new Promise((res) => {
      s.pc.ondatachannel = (e) => {
        e.channel.onmessage = (m) => res([e.channel.label, m.data]);
      };
    });
    s.send({ type: "request-offer" });
    const result = await Promise.race([got, Interop.sleep(20000).then(() => "timeout")]);
    await s.connected();
    const t = await Interop.transport(s.pc);
    const report = await s.report();
    s.close();
    return { result, t, report, errors: s.errors };
  }, WS);

  expect(r.errors).toEqual([]);
  expect(r.result).toEqual(["from-rust", "hello-from-rust"]);
  recordNegotiated(driver, r.t, connectedTransport(r.report));
});

// 4. Reflect audio Opus (>50 RTP packets decoded, wire PT matches SDP).
test("matrix: reflect audio Opus", async ({ driver }) => {
  const r = await driver.evalPage(async (ws) => {
    Interop.unlockAudio();
    const src = await Interop.audioSource();
    const track = src.stream.getAudioTracks()[0];
    const s = await Interop.open(ws, { media: "reflect", audio: true });
    let rtp = null;
    let report = {};
    let outbound = null;
    let offer = null;
    let answer = null;
    try {
      const tr = s.pc.addTransceiver(track, { direction: "sendrecv" });
      if (Interop.hasCodec("audio", "audio/opus", "receiver")) {
        Interop.prefer(tr, "audio", "audio/opus");
      }
      s.pc.ontrack = (e) => Interop.sink(new MediaStream([e.track]));
      await s.negotiate();
      await s.connected();
      rtp = await Interop.until(async () => {
        const x = await Interop.inbound(s.pc, "audio");
        return x && x.packetsReceived > 50 && x;
      }, 20000, "50 audio packets").catch(async (e) => ({ error: String(e), last: await Interop.inbound(s.pc, "audio") }));
    } catch (e) {
      rtp = { error: String(e), last: await Interop.inbound(s.pc, "audio").catch(() => null) };
    }
    let diag = null;
    try {
      report = await s.report().catch((e) => ({ error: String(e) }));
      outbound = (await Interop.codecView(s.pc, "audio").catch(() => ({}))).sending || null;
      const payloadTypes = (sdp) => {
        const section = (sdp || "").split(/\r?\nm=/).find((m) => /^(m=)?audio /.test(m)) || "";
        const pt = (name) => (section.match(new RegExp(`a=rtpmap:(\\d+) ${name}/`, "i")) || [])[1];
        return { opus: pt("opus"), red: pt("red"), order: (section.match(/^(?:m=)?audio \S+ \S+ (.*)/) || [])[1] };
      };
      offer = payloadTypes(s.pc.localDescription?.sdp);
      answer = payloadTypes(s.pc.remoteDescription?.sdp);
    } catch {
      // Best-effort diagnostics; main error is already captured in rtp.
    } finally {
      diag = {
        source: src.source,
        visibilityState: document.visibilityState,
        connectionState: s.pc.connectionState,
        iceConnectionState: s.pc.iceConnectionState,
        errors: s.errors,
        audioCtx: Interop.audioContextInfo(),
        track: { readyState: track?.readyState, muted: track?.muted, label: track?.label },
        outbound,
      };
      s.close();
      src.stream.getTracks().forEach((t) => t.stop());
    }
    return { ...(rtp || {}), wire: report.wireRtp, offer, answer, diag };
  }, WS);

  test.info().annotations.push({
    type: "wire-payload-types",
    description: JSON.stringify({ wire: r.wire, offer: r.offer, answer: r.answer }),
  });
  naEnv(
    Boolean(r.error) &&
      r.diag?.source === "AudioContext" &&
      r.diag?.audioCtx?.state === "suspended" &&
      r.diag?.audioCtx?.currentTime === 0 &&
      (r.diag?.outbound?.packetsSent || 0) === 0,
    "headless iOS Simulator keeps AudioContext suspended without a UIKit touch gesture and has no microphone capture",
    `runtime AudioContext.state="suspended", currentTime=0, outbound packetsSent=0 after getUserMedia fallback (${JSON.stringify(r.diag)})`,
  );
  expect(r.error, JSON.stringify(r)).toBeUndefined();
  expect(r.mimeType.toLowerCase()).toBe("audio/opus");
  expect(r.wire, JSON.stringify(r)).toBeTruthy();
  const opusIn = Number(r.answer.opus);
  const opusOut = Number(r.offer.opus);
  expect(Object.keys(r.wire.received).map(Number), JSON.stringify(r)).toEqual([opusIn]);
  expect(Object.keys(r.wire.sent).map(Number), JSON.stringify(r)).toEqual([opusOut]);
});

// 5, 6, 7. Reflect video VP8, H264, H265 (>15 frames decoded; gated dynamically via skipUnlessCodec).
for (const codec of ["VP8", "H264", "H265"]) {
  test(`matrix: reflect video ${codec}`, async ({ driver }) => {
    await skipUnlessCodec(driver, "video", `video/${codec}`, "sender");
    await skipUnlessCodec(driver, "video", `video/${codec}`, "receiver");
    const r = await driver.evalPage(
      async ([ws, codecName]) => {
        const src = await Interop.videoSource(320, 240);
        const track = src.stream.getVideoTracks()[0];
        const s = await Interop.open(ws, { media: "reflect", video: codecName });
        const tr = s.pc.addTransceiver(track, { direction: "sendrecv" });
        Interop.prefer(tr, "video", `video/${codecName}`);
        s.pc.ontrack = (e) => Interop.sink(new MediaStream([e.track]));
        await s.negotiate();
        await s.connected();
        const rtp = await Interop.until(async () => {
          const x = await Interop.inbound(s.pc, "video");
          return x && x.framesDecoded > 15 && x;
        }, 25000, "15 decoded frames").catch(async (e) => ({ error: String(e), last: await Interop.inbound(s.pc, "video") }));
        const report = await s.report();
        const offPt = Interop.receivedOutside(report, s.pc.localDescription.sdp);
        const notInAnswer = Interop.receivedOutside(report, s.pc.remoteDescription.sdp);
        const answerVideo = Interop.codecLines(s.pc.remoteDescription.sdp, "video");
        const sending = (await Interop.codecView(s.pc)).sending;
        const t = await Interop.transport(s.pc);
        const sel = await Interop.selectedPair(s.pc);
        const diag = {
          source: src.source,
          settings: src.settings,
          visibilityState: document.visibilityState,
          connectionState: s.pc.connectionState,
          iceConnectionState: s.pc.iceConnectionState,
          dtlsState: t?.dtlsState,
          selectedPair: sel ? { local: sel.local?.candidateType, remote: sel.remote?.candidateType } : null,
          track: { readyState: track?.readyState, muted: track?.muted, label: track?.label },
        };
        s.close();
        src.stream.getTracks().forEach((x) => x.stop());
        return { rtp, report, offPt, notInAnswer, answerVideo, sending, diag };
      },
      [WS, codec],
    );

    expect(
      r.offPt,
      `the browser sent media on a payload type its offer does not have: ${JSON.stringify({
        offPt: r.offPt,
        notInAnswer: r.notInAnswer,
        answer: r.answerVideo,
        received: r.report?.wireRtp?.received,
        sending: r.sending,
        diag: r.diag,
      })}`,
    ).toEqual([]);
    // On headless iOS Simulator, Mobile Safari can negotiate and send H.265 to rtci and
    // receive >100 reflected H.265 RTP packets back with 0 frames assembled/decoded because
    // the Simulator VM lacks HEVC VideoToolbox decode (macOS Safari 27.2 passes H.265 10/10).
    naEnv(
      test.info().project.name === "safari-ios" &&
        codec === "H265" &&
        Boolean(r.rtp.error) &&
        (r.rtp.last?.packetsReceived || 0) > 100 &&
        (r.rtp.last?.framesReceived || 0) === 0 &&
        (r.rtp.last?.framesDecoded || 0) === 0,
      "iOS Simulator received reflected H.265 RTP packets from rtci but assembled/decoded 0 frames (no HEVC decode in headless Simulator VM)",
      `inbound-rtp packetsReceived=${r.rtp.last?.packetsReceived}, bytesReceived=${r.rtp.last?.bytesReceived}, ` +
        `framesReceived=${r.rtp.last?.framesReceived}, framesDecoded=${r.rtp.last?.framesDecoded}, ` +
        `plisForwarded=${r.report?.plisForwarded}`,
    );
    expect(r.rtp.error, JSON.stringify(r)).toBeUndefined();
    expect(r.rtp.mimeType.toLowerCase()).toBe(`video/${codec}`.toLowerCase());
  });
}

// 8. Simulcast: three RIDs reach Rust (same runtime citations as webrtc.spec.mjs).
test("matrix: simulcast: three RIDs reach Rust", async ({ driver }) => {
  await skipUnlessCodec(driver, "video", "video/VP8", "sender");
  const r = await driver.evalPage(async (ws) => {
    const src = await Interop.videoSource(1280, 720);
    const track = src.stream.getVideoTracks()[0];
    const s = await Interop.open(ws, { media: "count" });
    const tr = s.pc.addTransceiver(track, {
      direction: "sendonly",
      sendEncodings: [
        { rid: "q", scaleResolutionDownBy: 4.0, maxBitrate: 60000 },
        { rid: "h", scaleResolutionDownBy: 2.0, maxBitrate: 120000 },
        { rid: "f", maxBitrate: 300000 },
      ],
    });
    Interop.prefer(tr, "video", "video/VP8");
    const params = tr.sender.getParameters();
    const acceptedRids = (params.encodings || []).map((e) => e.rid).filter(Boolean);
    let degradation = "unsupported";
    try {
      params.degradationPreference = "maintain-resolution";
      await tr.sender.setParameters(params);
      degradation = tr.sender.getParameters().degradationPreference || "not reported";
    } catch (e) {
      degradation = `refused: ${e.name}`;
    }
    await s.negotiate();
    const offeredRids = [...s.pc.localDescription.sdp.matchAll(/^a=rid:(\S+) send/gm)].map((m) => m[1]);
    await s.connected();
    let report;
    await Interop.until(async () => {
      report = await s.report();
      const rids = new Set(Object.keys(report.rtp).filter((k) => report.rtp[k] > 20).map((k) => k.split(":")[1]));
      return ["q", "h", "f"].every((x) => rids.has(x));
    }, 35000, "packets on q, h and f").catch(() => {});
    const sent = {};
    let availableOutgoingBitrate;
    (await s.pc.getStats()).forEach((x) => {
      if (x.type === "outbound-rtp" && x.kind === "video" && x.rid) {
        sent[x.rid] = {
          packets: x.packetsSent || 0,
          width: x.frameWidth,
          limit: x.qualityLimitationReason,
          encoder: x.encoderImplementation,
        };
      }
      if (x.type === "candidate-pair" && x.nominated && x.availableOutgoingBitrate !== undefined) {
        availableOutgoingBitrate = x.availableOutgoingBitrate;
      }
    });
    const offer = s.pc.localDescription.sdp;
    const answer = s.pc.remoteDescription.sdp;
    const diag = {
      source: src.source,
      settings: src.settings,
      visibilityState: document.visibilityState,
      track: { readyState: track?.readyState, muted: track?.muted, label: track?.label },
    };
    s.close();
    src.stream.getTracks().forEach((t) => t.stop());
    return { report, sent, acceptedRids, offeredRids, degradation, availableOutgoingBitrate, offer, answer, diag };
  }, WS);

  naBrowser(
    r.acceptedRids.length < 3,
    `the browser kept ${r.acceptedRids.length} of 3 send encodings`,
    `RTCRtpSender.getParameters().encodings after addTransceiver with three sendEncodings: ${JSON.stringify(r.acceptedRids)}`,
  );
  naBrowser(
    r.offeredRids.length < 3,
    `the browser's own offer declares ${r.offeredRids.length} send RIDs`,
    `its offer's a=rid lines (RFC 8853 section 5): ${JSON.stringify(r.offeredRids)}`,
  );
  naBrowser(
    r.sent.q?.width > 1280 / 2,
    `the browser encodes layer q at ${r.sent.q?.width} px wide, not a quarter of the 1280 px input: ` +
      "its encoder does not do simulcast (one stream from the full frame, on the first encoding)",
    `outbound-rtp.frameWidth of rid "q" against its scaleResolutionDownBy 4 (webrtc-pc 5.2; ` +
      `W3C webrtc-stats 7.3): ${JSON.stringify(r.sent)}`,
  );
  const quiet = ["q", "h", "f"].filter((x) => (r.sent[x]?.packets || 0) <= 20);
  const cpuLimited = Object.values(r.sent).some((v) => v.limit === "cpu");
  naEnv(
    quiet.length > 0 && cpuLimited,
    `the browser held back layer(s) ${quiet.join(",")} for lack of CPU in the test runner ` +
      `(degradationPreference: ${r.degradation})`,
    `outbound-rtp.qualityLimitationReason = "cpu" (W3C webrtc-stats 7.3): ${JSON.stringify(r.sent)}`,
  );
  expect(
    quiet,
    `layers the browser sent 20 packets or fewer on: ${JSON.stringify(r.sent)}, ` +
      `availableOutgoingBitrate ${r.availableOutgoingBitrate}, degradationPreference ${r.degradation}, diag ${JSON.stringify(r.diag)}`,
  ).toEqual([]);
  const rids = Object.keys(r.report.rtp).filter((k) => r.report.rtp[k] > 20).map((k) => k.split(":")[1]);
  expect(new Set(rids), JSON.stringify(r)).toEqual(new Set(["q", "h", "f"]));
});

// 9. ICE restart keeps the data channel.
test("matrix: ICE restart keeps the data channel", async ({ driver }) => {
  const r = await driver.evalPage(async (ws) => {
    const s = await Interop.open(ws, {});
    const dc = s.pc.createDataChannel("restart");
    await s.negotiate();
    await s.connected();
    const ufrag = s.pc.localDescription.sdp.match(/a=ice-ufrag:(\S+)/)[1];
    s.pc.restartIce();
    await s.negotiate();
    const ufrag2 = s.pc.localDescription.sdp.match(/a=ice-ufrag:(\S+)/)[1];
    await Interop.sleep(2000);
    await s.connected();
    const e = await Interop.echo(dc, 20);
    await e.wait(20, 15000);
    s.close();
    return { changed: ufrag !== ufrag2, echoed: e.got.length, errors: s.errors };
  }, WS);

  expect(r.errors).toEqual([]);
  expect(r.changed).toBe(true);
  expect(r.echoed).toBe(20);
});

// 10. Relay only through rtci-turn.
test("matrix: relay only through rtci-turn", async ({ driver }) => {
  const r = await driver.evalPage(
    async ([ws, turn]) => {
      const s = await Interop.open(
        ws,
        {},
        { rtc: { iceServers: [turn], iceTransportPolicy: "relay" } },
      );
      const dc = s.pc.createDataChannel("relay");
      await s.negotiate();
      await s.connected();
      const e = await Interop.echo(dc, 20);
      await e.wait(20, 15000);
      const sel = await Interop.selectedPair(s.pc);
      s.close();
      return { echoed: e.got.length, local: sel?.local, candidates: s.localCandidates, errors: s.errors };
    },
    [WS, MATRIX_TURN_UDP],
  );

  expect(r.errors).toEqual([]);
  expect(r.candidates.length, "at least one relay candidate gathered").toBeGreaterThan(0);
  expect(r.candidates.every((c) => / typ relay/.test(c)), JSON.stringify(r.candidates)).toBe(true);
  expect(r.echoed).toBe(20);
  expect(r.local?.candidateType, JSON.stringify(r.local)).toBe("relay");
});
