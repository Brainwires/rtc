#!/usr/bin/env node
/**
 * Browser-in-the-loop W3C RTCPeerConnection.getStats() quality driver for `rtci`.
 *
 * Launches real headless Chromium against `rtci-bench-browser-peer`, runs either:
 *   - `send` (`rtci -> browser` live video+audio)
 *   - `echo` (`browser -> rtci -> browser` SFU loopback echo)
 * polls `RTCPeerConnection.getStats()` every 500 ms, optionally steps Linux `tc-netem`
 * bandwidth profiles mid-call via `benchmarks/compare/netem.sh`, and writes a structured
 * JSON report with FPS, freezes, jitter-buffer delay, RTT, loss, NACK/PLI/RTX, and BWE
 * ramp-up / post-cap recovery times.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

async function loadChromium() {
  try {
    const pw = await import("playwright");
    return pw.chromium;
  } catch {
    const candidates = [
      process.env.PLAYWRIGHT_MODULE,
      path.resolve(
        path.dirname(new URL(import.meta.url).pathname),
        "../../scripts/test-env/interop/node_modules/@playwright/test/index.mjs",
      ),
    ].filter(Boolean);
    for (const alt of candidates) {
      if (fs.existsSync(alt)) {
        const pw = await import(alt);
        return pw.chromium;
      }
    }
    throw new Error(
      "playwright is not installed; run `npm install` in benchmarks/browser-quality",
    );
  }
}

function parseArgs(argv) {
  const opts = {
    peerUrl: "http://127.0.0.1:18910",
    mode: "echo",
    profile: "clean",
    duration: 20,
    pollMs: 500,
    netemScript: null,
    phasesJson: null,
    outJson: null,
    executablePath: process.env.CHROMIUM_EXECUTABLE || null,
  };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--peer-url" && argv[i + 1]) opts.peerUrl = argv[++i];
    else if (a === "--mode" && argv[i + 1]) opts.mode = argv[++i];
    else if (a === "--profile" && argv[i + 1]) opts.profile = argv[++i];
    else if (a === "--duration" && argv[i + 1]) opts.duration = Number(argv[++i]);
    else if (a === "--poll-ms" && argv[i + 1]) opts.pollMs = Number(argv[++i]);
    else if (a === "--netem-script" && argv[i + 1]) opts.netemScript = argv[++i];
    else if (a === "--phases-json" && argv[i + 1]) opts.phasesJson = argv[++i];
    else if (a === "--out-json" && argv[i + 1]) opts.outJson = argv[++i];
    else if (a === "--executable-path" && argv[i + 1]) opts.executablePath = argv[++i];
    else throw new Error(`unknown argument: ${a}`);
  }
  return opts;
}

function percentile(values, p) {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.round((sorted.length - 1) * p)));
  return sorted[idx];
}

function mean(values) {
  if (!values.length) return null;
  return values.reduce((acc, v) => acc + v, 0) / values.length;
}

function applyNetem(netemScript, args) {
  if (!netemScript) return;
  if (!args || args.length === 0) {
    execFileSync(netemScript, ["clear"], { stdio: "pipe" });
  } else {
    execFileSync(netemScript, ["apply", ...args], { stdio: "pipe" });
  }
}

function computeMetrics(samples, phases) {
  const fpsVals = [];
  const jbMsVals = [];
  const rttMsVals = [];
  const rxKbpsSeries = [];
  const availOutKbpsSeries = [];

  for (let i = 0; i < samples.length; i++) {
    const cur = samples[i];
    const prev = i > 0 ? samples[i - 1] : null;
    const dt = prev ? Math.max(0.05, (cur.t_ms - prev.t_ms) / 1000) : null;

    if (cur.inboundVideo) {
      let fps = cur.inboundVideo.framesPerSecond;
      if (
        (fps === null || fps === undefined) &&
        prev?.inboundVideo &&
        dt &&
        cur.inboundVideo.framesDecoded >= prev.inboundVideo.framesDecoded
      ) {
        fps = (cur.inboundVideo.framesDecoded - prev.inboundVideo.framesDecoded) / dt;
      }
      if (typeof fps === "number" && Number.isFinite(fps) && cur.inboundVideo.framesDecoded > 0) {
        fpsVals.push(fps);
      }

      if (prev?.inboundVideo) {
        const dDelay = cur.inboundVideo.jitterBufferDelay - prev.inboundVideo.jitterBufferDelay;
        const dEmitted =
          cur.inboundVideo.jitterBufferEmittedCount - prev.inboundVideo.jitterBufferEmittedCount;
        if (dEmitted > 0 && dDelay >= 0) {
          jbMsVals.push((dDelay / dEmitted) * 1000);
        }
        const dBytes = cur.inboundVideo.bytesReceived - prev.inboundVideo.bytesReceived;
        if (dt && dBytes >= 0) {
          rxKbpsSeries.push({
            t_s: cur.t_ms / 1000,
            phase: cur.phase,
            kbps: (dBytes * 8) / dt / 1000,
          });
        }
      }
    }

    const rttSec =
      cur.pair?.currentRoundTripTime ??
      cur.remoteInboundVideo?.roundTripTime ??
      null;
    if (typeof rttSec === "number" && Number.isFinite(rttSec) && rttSec >= 0) {
      rttMsVals.push(rttSec * 1000);
    }

    const availOut = cur.pair?.availableOutgoingBitrate;
    if (typeof availOut === "number" && Number.isFinite(availOut) && availOut > 0) {
      availOutKbpsSeries.push({
        t_s: cur.t_ms / 1000,
        phase: cur.phase,
        kbps: availOut / 1000,
      });
    }
  }

  const last = samples[samples.length - 1] || {};
  const lastIn = last.inboundVideo || {};
  const lastOut = last.outboundVideo || {};
  const lastAudioIn = last.inboundAudio || {};

  const pktsRx = lastIn.packetsReceived || 0;
  const pktsLost = Math.max(0, lastIn.packetsLost || 0);
  const packetsLostPct = pktsRx + pktsLost > 0 ? (pktsLost / (pktsRx + pktsLost)) * 100 : 0;

  const jbCumMs =
    lastIn.jitterBufferEmittedCount > 0
      ? (lastIn.jitterBufferDelay / lastIn.jitterBufferEmittedCount) * 1000
      : null;

  // Compute ramp-up time (time to reach >=70% of Phase 1 steady-state bitrate) and
  // post-cap recovery time (for step-down: time from Phase 3 start to >=70% of Phase 1 steady-state).
  const firstPhaseName = phases[0]?.name || "steady";
  const p1Rx = rxKbpsSeries.filter((p) => p.phase === firstPhaseName).map((p) => p.kbps);
  const p1Out = availOutKbpsSeries.filter((p) => p.phase === firstPhaseName).map((p) => p.kbps);
  const steadyRx = percentile(p1Rx, 0.75) ?? mean(p1Rx) ?? 0;
  const steadyOut = percentile(p1Out, 0.75) ?? mean(p1Out) ?? 0;

  const useSeries = rxKbpsSeries.length >= 2 ? rxKbpsSeries : availOutKbpsSeries;
  const steadyTarget =
    (rxKbpsSeries.length >= 2 ? steadyRx : steadyOut) * 0.7;

  let rampUpTimeS = null;
  if (steadyTarget > 10) {
    const hit = useSeries.find((p) => p.kbps >= steadyTarget);
    if (hit) rampUpTimeS = hit.t_s;
  }

  let recoveryTimeS = null;
  const recPhase = phases.find((p) => p.name === "recovery");
  if (recPhase && steadyTarget > 10) {
    const recThreshold = Math.max(steadyTarget, 0.7 * (steadyRx || steadyOut));
    const hit = useSeries.find(
      (p) => p.t_s >= recPhase.start_s && p.kbps >= recThreshold,
    );
    if (hit) {
      recoveryTimeS = Math.max(0, hit.t_s - recPhase.start_s);
    }
  }

  // Per-phase summaries
  const phaseSummaries = {};
  for (const ph of phases) {
    const phSamples = samples.filter((s) => s.phase === ph.name);
    const phFps = phSamples
      .map((s) => s.inboundVideo?.framesPerSecond)
      .filter((v) => typeof v === "number" && Number.isFinite(v));
    const phRx = rxKbpsSeries.filter((p) => p.phase === ph.name).map((p) => p.kbps);
    const phOut = availOutKbpsSeries.filter((p) => p.phase === ph.name).map((p) => p.kbps);
    const firstS = phSamples[0];
    const lastS = phSamples[phSamples.length - 1];
    phaseSummaries[ph.name] = {
      samples: phSamples.length,
      fps_mean: mean(phFps),
      rx_bitrate_kbps_mean: mean(phRx),
      available_outgoing_bitrate_kbps_mean: mean(phOut),
      freezes_delta:
        firstS?.inboundVideo && lastS?.inboundVideo
          ? Math.max(0, lastS.inboundVideo.freezeCount - firstS.inboundVideo.freezeCount)
          : 0,
    };
  }

  return {
    samples_collected: samples.length,
    video_fps_mean: mean(fpsVals),
    video_fps_p5: percentile(fpsVals, 0.05),
    frames_decoded: lastIn.framesDecoded || 0,
    frames_dropped: lastIn.framesDropped || 0,
    key_frames_decoded: lastIn.keyFramesDecoded || 0,
    resolution:
      lastIn.frameWidth && lastIn.frameHeight
        ? `${lastIn.frameWidth}x${lastIn.frameHeight}`
        : null,
    freeze_count: lastIn.freezeCount || 0,
    total_freezes_duration_s: lastIn.totalFreezesDuration || 0,
    jitter_buffer_delay_ms_mean: mean(jbMsVals) ?? jbCumMs,
    jitter_buffer_delay_ms_p95: percentile(jbMsVals, 0.95) ?? jbCumMs,
    jitter_buffer_delay_ms_cumulative: jbCumMs,
    rtt_ms_mean: mean(rttMsVals),
    rtt_ms_p95: percentile(rttMsVals, 0.95),
    packets_received: pktsRx,
    packets_lost: pktsLost,
    packets_lost_pct: packetsLostPct,
    nack_count: (lastIn.nackCount || 0) + (lastOut.nackCount || 0),
    inbound_nack_count: lastIn.nackCount || 0,
    outbound_nack_count: lastOut.nackCount || 0,
    pli_count: (lastIn.pliCount || 0) + (lastOut.pliCount || 0),
    inbound_pli_count: lastIn.pliCount || 0,
    outbound_pli_count: lastOut.pliCount || 0,
    retransmitted_packets_sent: lastOut.retransmittedPacketsSent || 0,
    rx_bitrate_kbps_mean: mean(rxKbpsSeries.map((p) => p.kbps)),
    rx_bitrate_kbps_peak: rxKbpsSeries.length
      ? Math.max(...rxKbpsSeries.map((p) => p.kbps))
      : null,
    available_outgoing_bitrate_kbps_mean: mean(availOutKbpsSeries.map((p) => p.kbps)),
    available_outgoing_bitrate_kbps_peak: availOutKbpsSeries.length
      ? Math.max(...availOutKbpsSeries.map((p) => p.kbps))
      : null,
    ramp_up_time_s: rampUpTimeS,
    recovery_time_s: recoveryTimeS,
    audio_packets_received: lastAudioIn.packetsReceived || 0,
    audio_packets_lost: Math.max(0, lastAudioIn.packetsLost || 0),
    phases: phaseSummaries,
  };
}

async function main() {
  const opts = parseArgs(process.argv);
  const phases = opts.phasesJson
    ? JSON.parse(opts.phasesJson)
    : [{ name: "steady", start_s: 0, end_s: opts.duration, netem: null }];

  const chromium = await loadChromium();
  const launchOpts = {
    headless: true,
    args: [
      "--use-fake-device-for-media-stream",
      "--use-fake-ui-for-media-stream",
      "--autoplay-policy=no-user-gesture-required",
      "--disable-features=WebRtcHideLocalIpsWithMdns",
      "--no-sandbox",
      "--disable-dev-shm-usage",
    ],
  };
  if (opts.executablePath) {
    launchOpts.executablePath = opts.executablePath;
  }

  const browser = await chromium.launch(launchOpts);
  let sessionId = null;

  try {
    const context = await browser.newContext({
      permissions: ["camera", "microphone"],
    });
    const page = await context.newPage();
    await page.goto(`${opts.peerUrl}/bench.html`, { waitUntil: "domcontentloaded" });

    // Apply initial profile netem (if any) before connecting or right before media flows.
    if (opts.netemScript && phases[0]?.netem) {
      applyNetem(opts.netemScript, phases[0].netem);
    }

    const setup = await page.evaluate(
      async ({ peerUrl, mode }) => {
        const pc = new RTCPeerConnection();
        window.__benchPc = pc;
        window.__remoteTracks = [];

        pc.ontrack = (e) => {
          window.__remoteTracks.push(e.track.kind);
          const el = document.createElement(e.track.kind === "video" ? "video" : "audio");
          el.muted = true;
          el.autoplay = true;
          if (e.track.kind === "video") {
            el.playsInline = true;
            el.width = 640;
            el.height = 360;
          }
          el.srcObject = new MediaStream([e.track]);
          document.body.appendChild(el);
          el.play().catch(() => {});
        };

        if (mode === "echo") {
          const stream = await navigator.mediaDevices.getUserMedia({
            video: {
              width: { ideal: 640 },
              height: { ideal: 360 },
              frameRate: { ideal: 30 },
            },
            audio: true,
          });
          window.__localStream = stream;
          for (const track of stream.getTracks()) {
            pc.addTrack(track, stream);
          }
        } else {
          pc.addTransceiver("video", { direction: "recvonly" });
          pc.addTransceiver("audio", { direction: "recvonly" });
        }

        const pendingCandidates = [];
        let activeSessionId = null;
        pc.onicecandidate = (e) => {
          if (!e.candidate) return;
          const payload = {
            candidate: {
              candidate: e.candidate.candidate,
              sdpMid: e.candidate.sdpMid,
              sdpMLineIndex: e.candidate.sdpMLineIndex,
            },
          };
          if (activeSessionId) {
            fetch(`${peerUrl}/session/${activeSessionId}/candidate`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(payload),
            }).catch(() => {});
          } else {
            pendingCandidates.push(payload);
          }
        };

        const offer = await pc.createOffer();
        await pc.setLocalDescription(offer);

        await new Promise((resolve) => {
          if (pc.iceGatheringState === "complete") return resolve();
          const check = () => {
            if (
              pc.iceGatheringState === "complete" ||
              /^a=candidate:\S+ \d+ udp \d+ \S+ \d+ typ host/im.test(
                pc.localDescription?.sdp || "",
              )
            ) {
              pc.removeEventListener("icegatheringstatechange", check);
              pc.removeEventListener("icecandidate", check);
              resolve();
            }
          };
          pc.addEventListener("icegatheringstatechange", check);
          pc.addEventListener("icecandidate", check);
          setTimeout(resolve, 3000);
        });

        const resp = await fetch(`${peerUrl}/session`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ mode, sdp: pc.localDescription.sdp }),
        });
        if (!resp.ok) {
          throw new Error(`POST /session failed (${resp.status}): ${await resp.text()}`);
        }
        const data = await resp.json();
        activeSessionId = data.id;
        await pc.setRemoteDescription({ type: "answer", sdp: data.sdp });

        for (const payload of pendingCandidates) {
          await fetch(`${peerUrl}/session/${activeSessionId}/candidate`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          }).catch(() => {});
        }

        // Wait for connected state.
        await new Promise((resolve, reject) => {
          const ok = () =>
            pc.connectionState === "connected" ||
            pc.iceConnectionState === "connected" ||
            pc.iceConnectionState === "completed";
          if (ok()) return resolve();
          const onChange = () => {
            if (ok()) {
              cleanup();
              resolve();
            } else if (
              pc.connectionState === "failed" ||
              pc.iceConnectionState === "failed"
            ) {
              cleanup();
              reject(
                new Error(
                  `WebRTC failed: conn=${pc.connectionState}, ice=${pc.iceConnectionState}`,
                ),
              );
            }
          };
          const timer = setTimeout(() => {
            cleanup();
            reject(
              new Error(
                `WebRTC connect timeout: conn=${pc.connectionState}, ice=${pc.iceConnectionState}`,
              ),
            );
          }, 15000);
          const cleanup = () => {
            clearTimeout(timer);
            pc.removeEventListener("connectionstatechange", onChange);
            pc.removeEventListener("iceconnectionstatechange", onChange);
          };
          pc.addEventListener("connectionstatechange", onChange);
          pc.addEventListener("iceconnectionstatechange", onChange);
        });

        return {
          sessionId: activeSessionId,
          connectionState: pc.connectionState,
          iceConnectionState: pc.iceConnectionState,
          userAgent: navigator.userAgent,
        };
      },
      { peerUrl: opts.peerUrl, mode: opts.mode },
    );

    sessionId = setup.sessionId;
    const t0 = Date.now();
    const totalMs = opts.duration * 1000;
    const samples = [];
    let currentPhaseIdx = 0;

    while (true) {
      const elapsedMs = Date.now() - t0;
      const elapsedS = elapsedMs / 1000;

      // Transition netem phases when crossing boundaries.
      for (let i = currentPhaseIdx + 1; i < phases.length; i++) {
        if (elapsedS >= phases[i].start_s) {
          currentPhaseIdx = i;
          if (opts.netemScript && phases[i].netem) {
            applyNetem(opts.netemScript, phases[i].netem);
          }
        }
      }

      const snap = await page.evaluate(async () => {
        const pc = window.__benchPc;
        const stats = await pc.getStats();
        let inboundVideo = null;
        let inboundAudio = null;
        let outboundVideo = null;
        let remoteInboundVideo = null;
        let selectedPairId = null;
        const pairs = new Map();

        stats.forEach((r) => {
          if (r.type === "transport" && r.selectedCandidatePairId) {
            selectedPairId = r.selectedCandidatePairId;
          } else if (r.type === "candidate-pair") {
            pairs.set(r.id, r);
          } else if (r.type === "inbound-rtp" && r.kind === "video") {
            if (!inboundVideo || (r.packetsReceived || 0) >= (inboundVideo.packetsReceived || 0)) {
              inboundVideo = r;
            }
          } else if (r.type === "inbound-rtp" && r.kind === "audio") {
            if (!inboundAudio || (r.packetsReceived || 0) >= (inboundAudio.packetsReceived || 0)) {
              inboundAudio = r;
            }
          } else if (r.type === "outbound-rtp" && r.kind === "video") {
            if (!outboundVideo || (r.packetsSent || 0) >= (outboundVideo.packetsSent || 0)) {
              outboundVideo = r;
            }
          } else if (r.type === "remote-inbound-rtp" && r.kind === "video") {
            remoteInboundVideo = r;
          }
        });

        let pair = selectedPairId ? pairs.get(selectedPairId) : null;
        if (!pair) {
          for (const p of pairs.values()) {
            if (p.nominated && p.state === "succeeded") {
              pair = p;
              break;
            }
          }
        }

        return {
          connectionState: pc.connectionState,
          inboundVideo: inboundVideo && {
            bytesReceived: inboundVideo.bytesReceived ?? 0,
            packetsReceived: inboundVideo.packetsReceived ?? 0,
            packetsLost: inboundVideo.packetsLost ?? 0,
            framesReceived: inboundVideo.framesReceived ?? 0,
            framesDecoded: inboundVideo.framesDecoded ?? 0,
            framesDropped: inboundVideo.framesDropped ?? 0,
            keyFramesDecoded: inboundVideo.keyFramesDecoded ?? 0,
            framesPerSecond: inboundVideo.framesPerSecond ?? null,
            freezeCount: inboundVideo.freezeCount ?? 0,
            totalFreezesDuration: inboundVideo.totalFreezesDuration ?? 0,
            jitterBufferDelay: inboundVideo.jitterBufferDelay ?? 0,
            jitterBufferEmittedCount: inboundVideo.jitterBufferEmittedCount ?? 0,
            nackCount: inboundVideo.nackCount ?? 0,
            pliCount: inboundVideo.pliCount ?? 0,
            firCount: inboundVideo.firCount ?? 0,
            jitter: inboundVideo.jitter ?? null,
            frameWidth: inboundVideo.frameWidth ?? 0,
            frameHeight: inboundVideo.frameHeight ?? 0,
          },
          inboundAudio: inboundAudio && {
            bytesReceived: inboundAudio.bytesReceived ?? 0,
            packetsReceived: inboundAudio.packetsReceived ?? 0,
            packetsLost: inboundAudio.packetsLost ?? 0,
            jitterBufferDelay: inboundAudio.jitterBufferDelay ?? 0,
            jitterBufferEmittedCount: inboundAudio.jitterBufferEmittedCount ?? 0,
          },
          outboundVideo: outboundVideo && {
            bytesSent: outboundVideo.bytesSent ?? 0,
            packetsSent: outboundVideo.packetsSent ?? 0,
            retransmittedPacketsSent: outboundVideo.retransmittedPacketsSent ?? 0,
            retransmittedBytesSent: outboundVideo.retransmittedBytesSent ?? 0,
            nackCount: outboundVideo.nackCount ?? 0,
            pliCount: outboundVideo.pliCount ?? 0,
            framesEncoded: outboundVideo.framesEncoded ?? 0,
            framesPerSecond: outboundVideo.framesPerSecond ?? null,
            targetBitrate: outboundVideo.targetBitrate ?? null,
            qualityLimitationReason: outboundVideo.qualityLimitationReason ?? null,
          },
          remoteInboundVideo: remoteInboundVideo && {
            packetsLost: remoteInboundVideo.packetsLost ?? 0,
            fractionLost: remoteInboundVideo.fractionLost ?? null,
            roundTripTime: remoteInboundVideo.roundTripTime ?? null,
          },
          pair: pair && {
            currentRoundTripTime: pair.currentRoundTripTime ?? null,
            availableOutgoingBitrate: pair.availableOutgoingBitrate ?? null,
            availableIncomingBitrate: pair.availableIncomingBitrate ?? null,
            bytesSent: pair.bytesSent ?? 0,
            bytesReceived: pair.bytesReceived ?? 0,
          },
        };
      });

      samples.push({
        t_ms: elapsedMs,
        phase: phases[currentPhaseIdx]?.name || "steady",
        ...snap,
      });

      if (elapsedMs >= totalMs) break;
      const nextTick = Math.min(opts.pollMs, Math.max(10, totalMs - (Date.now() - t0)));
      await new Promise((r) => setTimeout(r, nextTick));
    }

    let peerStats = null;
    try {
      const r = await fetch(`${opts.peerUrl}/session/${sessionId}/stats`);
      if (r.ok) peerStats = await r.json();
    } catch {}

    await page.evaluate(() => {
      try {
        window.__localStream?.getTracks().forEach((t) => t.stop());
      } catch {}
      try {
        window.__benchPc?.close();
      } catch {}
    });

    const summary = computeMetrics(samples, phases);
    const result = {
      status: "ok",
      mode: opts.mode,
      profile: opts.profile,
      duration_s: opts.duration,
      poll_ms: opts.pollMs,
      browser_user_agent: setup.userAgent,
      summary,
      peer_stats: peerStats,
      timeline: samples,
    };

    if (opts.outJson) {
      fs.mkdirSync(path.dirname(opts.outJson), { recursive: true });
      fs.writeFileSync(opts.outJson, JSON.stringify(result, null, 2) + "\n");
    }
    // Print compact single-line summary JSON to stdout for run.py consumption.
    console.log(JSON.stringify({ ...result, timeline: undefined }));
  } finally {
    if (sessionId) {
      await fetch(`${opts.peerUrl}/session/${sessionId}`, { method: "DELETE" }).catch(() => {});
    }
    if (opts.netemScript) {
      try {
        applyNetem(opts.netemScript, null);
      } catch {}
    }
    await browser.close().catch(() => {});
  }
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
