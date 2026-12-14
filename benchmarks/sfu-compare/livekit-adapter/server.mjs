#!/usr/bin/env node
/**
 * Zero-dependency LiveKit signaling adapter exposing the shared benchmark HTTP JSON SDP contract
 * in front of a local `livekit-server --dev` instance.
 *
 * Only WebSocket signaling passes through this adapter; all WebRTC ICE/DTLS/SRTP media packets
 * flow directly between `sfu-loadgen` and `livekit-server`.
 *
 * Requires Node.js >= 22 (built-in `WebSocket` and `node:crypto`).
 */

import crypto from "node:crypto";
import http from "node:http";

const args = process.argv.slice(2);
let httpHost = "127.0.0.1";
let httpPort = 18082;
let livekitUrl = "ws://127.0.0.1:7880";
let apiKey = "devkey";
let apiSecret = "secret";

for (let i = 0; i < args.length; i++) {
  if (args[i] === "--http" && args[i + 1]) {
    const [h, p] = args[++i].split(":");
    httpHost = h || "127.0.0.1";
    httpPort = Number(p) || 18082;
  } else if (args[i] === "--livekit-url" && args[i + 1]) {
    livekitUrl = args[++i];
  } else if (args[i] === "--api-key" && args[i + 1]) {
    apiKey = args[++i];
  } else if (args[i] === "--api-secret" && args[i + 1]) {
    apiSecret = args[++i];
  }
}

// --- Minimal HS256 JWT minting for livekit-server --dev ---
function b64url(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function mintToken(room, identity, canPublish, canSubscribe) {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64url(
    JSON.stringify({
      iss: apiKey,
      sub: identity,
      nbf: now - 5,
      exp: now + 3600,
      video: {
        roomJoin: true,
        room,
        canPublish,
        canSubscribe,
      },
    })
  );
  const sig = b64url(
    crypto.createHmac("sha256", apiSecret).update(`${header}.${payload}`).digest()
  );
  return `${header}.${payload}.${sig}`;
}

// --- Minimal Protobuf wire encoder / decoder for livekit_rtc.proto ---
function encodeVarint(value) {
  const out = [];
  let v = BigInt(value);
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
  return Buffer.from(out);
}

function pbTag(fieldNum, wireType) {
  return encodeVarint((fieldNum << 3) | wireType);
}

function pbVarint(fieldNum, value) {
  if (!value) return Buffer.alloc(0);
  return Buffer.concat([pbTag(fieldNum, 0), encodeVarint(value)]);
}

function pbBytes(fieldNum, buf) {
  if (!buf || buf.length === 0) return Buffer.alloc(0);
  return Buffer.concat([pbTag(fieldNum, 2), encodeVarint(buf.length), buf]);
}

function pbString(fieldNum, str) {
  if (!str) return Buffer.alloc(0);
  return pbBytes(fieldNum, Buffer.from(str, "utf8"));
}

function decodeFields(buf) {
  const fields = [];
  let pos = 0;
  while (pos < buf.length) {
    let tag = 0n;
    let shift = 0n;
    while (pos < buf.length) {
      const b = buf[pos++];
      tag |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) break;
      shift += 7n;
    }
    const fieldNum = Number(tag >> 3n);
    const wireType = Number(tag & 7n);
    if (wireType === 0) {
      let val = 0n;
      let s = 0n;
      while (pos < buf.length) {
        const b = buf[pos++];
        val |= BigInt(b & 0x7f) << s;
        if ((b & 0x80) === 0) break;
        s += 7n;
      }
      fields.push({ fieldNum, wireType, val: Number(val) });
    } else if (wireType === 2) {
      let len = 0n;
      let s = 0n;
      while (pos < buf.length) {
        const b = buf[pos++];
        len |= BigInt(b & 0x7f) << s;
        if ((b & 0x80) === 0) break;
        s += 7n;
      }
      const slice = buf.subarray(pos, pos + Number(len));
      pos += Number(len);
      fields.push({ fieldNum, wireType, buf: slice });
    } else if (wireType === 1) {
      pos += 8;
    } else if (wireType === 5) {
      pos += 4;
    } else {
      break;
    }
  }
  return fields;
}

function encodeSessionDescription(type, sdp) {
  return Buffer.concat([pbString(1, type), pbString(2, sdp)]);
}

function encodeTrickleRequest(candidateInitJson, target) {
  return Buffer.concat([pbString(1, candidateInitJson), pbVarint(2, target)]);
}

function encodeVideoLayer(quality, width, height, bitrate) {
  // VideoLayer: quality=1 (LOW=0, MEDIUM=1, HIGH=2), width=2, height=3, bitrate=4
  return Buffer.concat([
    pbVarint(1, quality),
    pbVarint(2, width),
    pbVarint(3, height),
    pbVarint(4, bitrate),
  ]);
}

function encodeAddTrackVideo(cid, name, stream) {
  // AddTrackRequest: cid=1, name=2, type=3 (VIDEO=1), width=4, height=5,
  // source=8 (CAMERA=1), layers=9, stream=15
  return Buffer.concat([
    pbString(1, cid),
    pbString(2, name),
    pbVarint(3, 1),
    pbVarint(4, 1280),
    pbVarint(5, 720),
    pbVarint(8, 1),
    pbBytes(9, encodeVideoLayer(2, 1280, 720, 1500000)),
    pbString(15, stream || ""),
  ]);
}

function encodeUpdateSubscription(trackSid, subscribe) {
  return Buffer.concat([pbString(1, trackSid), pbVarint(2, subscribe ? 1 : 0)]);
}

function encodeSignalRequest(fieldNum, innerBuf) {
  return pbBytes(fieldNum, innerBuf);
}

function decodeSessionDescription(buf) {
  let type = "";
  let sdp = "";
  for (const f of decodeFields(buf)) {
    if (f.fieldNum === 1 && f.buf) type = f.buf.toString("utf8");
    if (f.fieldNum === 2 && f.buf) sdp = f.buf.toString("utf8");
  }
  return { type, sdp };
}

function decodeTrickle(buf) {
  let candidateInit = "";
  let target = 0;
  for (const f of decodeFields(buf)) {
    if (f.fieldNum === 1 && f.buf) candidateInit = f.buf.toString("utf8");
    if (f.fieldNum === 2) target = f.val;
  }
  return { candidateInit, target };
}

function decodeTrackPublished(buf) {
  let cid = "";
  let trackSid = "";
  for (const f of decodeFields(buf)) {
    if (f.fieldNum === 1 && f.buf) cid = f.buf.toString("utf8");
    if (f.fieldNum === 2 && f.buf) {
      for (const tf of decodeFields(f.buf)) {
        if (tf.fieldNum === 1 && tf.buf) trackSid = tf.buf.toString("utf8");
      }
    }
  }
  return { cid, trackSid };
}

function extractSdpCandidates(sdp) {
  const cands = [];
  let mid = "0";
  for (const raw of sdp.split(/\r?\n/)) {
    const line = raw.trim();
    const mm = line.match(/^a=mid:(\S+)$/);
    if (mm) mid = mm[1];
    if (line.startsWith("a=candidate:")) {
      cands.push({
        candidate: line.slice("a=".length),
        sdpMid: mid,
        sdpMLineIndex: 0,
      });
    }
  }
  return cands;
}

function extractMsid(sdp) {
  for (const raw of sdp.split(/\r?\n/)) {
    const m = raw.trim().match(/^a=msid:(\S+)\s+(\S+)$/);
    if (m) return { stream: m[1] === "-" ? "" : m[1], cid: m[2] };
  }
  for (const raw of sdp.split(/\r?\n/)) {
    const m = raw.trim().match(/^a=ssrc:\d+\s+msid:(\S+)\s+(\S+)$/);
    if (m) return { stream: m[1] === "-" ? "" : m[1], cid: m[2] };
  }
  return { stream: "", cid: `video-${Math.random().toString(36).slice(2, 10)}` };
}

function hasVideoMediaLine(sdp) {
  return /(?:^|\r?\n)m=video\s/i.test(sdp || "");
}

function filterLoopbackUdpCandidates(candLines) {
  const loopbackUdp = candLines.filter(
    (c) => /\budp\b/i.test(c) && /\b127\.0\.0\.1\b/.test(c)
  );
  return loopbackUdp.length > 0 ? loopbackUdp : candLines;
}

function injectCandidatesIntoSdp(sdp, candidateLines) {
  const filtered = filterLoopbackUdpCandidates(candidateLines);
  // Strip unreachable non-loopback/TCP candidates already embedded in renegotiated offers
  // when a loopback UDP candidate is present so ICE connects immediately.
  let baseLines = sdp.split(/\r?\n/).filter((l) => l.length > 0);
  const allCandLines = [
    ...baseLines.filter((l) => l.startsWith("a=candidate:")),
    ...filtered.map((c) => (c.startsWith("a=") ? c : `a=${c}`)),
  ];
  const hasLoopbackUdp = allCandLines.some(
    (c) => /\budp\b/i.test(c) && /\b127\.0\.0\.1\b/.test(c)
  );
  if (hasLoopbackUdp) {
    baseLines = baseLines.filter(
      (l) => !l.startsWith("a=candidate:") || (/\budp\b/i.test(l) && /\b127\.0\.0\.1\b/.test(l))
    );
  }
  const existing = new Set(baseLines.map((l) => l.trim()));
  const toAdd = filtered
    .map((c) => (c.startsWith("a=") ? c : `a=${c}`))
    .filter((c) => !existing.has(c));
  if (!existing.has("a=end-of-candidates")) {
    toAdd.push("a=end-of-candidates");
  }
  return `${[...baseLines, ...toAdd].join("\r\n")}\r\n`;
}

async function waitForLoopbackCandidate(state, target, maxMs = 1000, sdp = "") {
  if (/a=candidate:[^\r\n]*\budp\b[^\r\n]*\b127\.0\.0\.1\b/i.test(sdp || "")) {
    return;
  }
  const deadline = Date.now() + maxMs;
  while (Date.now() < deadline) {
    const found = state.trickles.some((t) => {
      if (t.target !== target || !t.candidateInit) return false;
      try {
        const c = JSON.parse(t.candidateInit).candidate || "";
        return /\budp\b/i.test(c) && /\b127\.0\.0\.1\b/.test(c);
      } catch {
        return false;
      }
    });
    if (found) return;
    await new Promise((r) => setTimeout(r, 5));
  }
}

// --- Active WebSocket session management ---
const sessions = new Map();
let seq = 1;

function openSignalWs(room, identity, canPublish, canSubscribe) {
  const token = mintToken(room, identity, canPublish, canSubscribe);
  const wsUrl = `${livekitUrl.replace(/\/$/, "")}/rtc?access_token=${encodeURIComponent(token)}&auto_subscribe=0&sdk=js&version=2.0.0&protocol=12`;

  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    ws.binaryType = "arraybuffer";
    const state = {
      ws,
      waiters: [],
      buffered: new Map(), // fieldNum -> Buffer[]
      trickles: [],
      closed: false,
      targetTrackId: null,
      hasVideoOffer: false,
    };

    const failTimer = setTimeout(() => {
      try {
        ws.close();
      } catch {
        // ignore
      }
      reject(new Error(`timed out connecting to livekit at ${wsUrl}`));
    }, 10000);

    ws.addEventListener("error", (e) => {
      clearTimeout(failTimer);
      reject(new Error(`livekit ws error: ${e?.message || "connection failed"}`));
    });

    ws.addEventListener("close", () => {
      state.closed = true;
    });

    ws.addEventListener("message", (ev) => {
      const buf = Buffer.from(ev.data);
      const top = decodeFields(buf);
      for (const f of top) {
        if (f.fieldNum === 4 && f.buf) {
          const tr = decodeTrickle(f.buf);
          state.trickles.push(tr);
        }
        // Resolve matching waiter, or buffer so early offers/responses are never dropped.
        const idx = state.waiters.findIndex((w) => w.fieldNum === f.fieldNum);
        if (idx >= 0) {
          const waiter = state.waiters.splice(idx, 1)[0];
          clearTimeout(waiter.timer);
          waiter.resolve(f.buf);
        } else if (f.buf && (f.fieldNum === 1 || f.fieldNum === 2 || f.fieldNum === 3 || f.fieldNum === 6)) {
          let q = state.buffered.get(f.fieldNum);
          if (!q) {
            q = [];
            state.buffered.set(f.fieldNum, q);
          }
          q.push(f.buf);
        }
      }
    });

    state.waitFor = (fieldNum, timeoutMs = 10000) => {
      const q = state.buffered.get(fieldNum);
      if (q && q.length > 0) {
        return Promise.resolve(q.shift());
      }
      return new Promise((res, rej) => {
        const timer = setTimeout(
          () => rej(new Error(`timed out waiting for SignalResponse field ${fieldNum}`)),
          timeoutMs
        );
        state.waiters.push({ fieldNum, resolve: res, timer });
      });
    };

    state.send = (buf) => {
      if (!state.closed && ws.readyState === WebSocket.OPEN) {
        ws.send(buf);
      }
    };

    // Wait for JoinResponse (field 1)
    state
      .waitFor(1, 10000)
      .then(() => {
        clearTimeout(failTimer);
        resolve(state);
      })
      .catch((err) => {
        clearTimeout(failTimer);
        reject(err);
      });
  });
}

async function handlePublish({ room, peer_id: peerId, sdp }) {
  const sessionId = `lk-pub-${seq++}`;
  const state = await openSignalWs(room, peerId || sessionId, true, false);
  sessions.set(sessionId, state);

  const { stream, cid } = extractMsid(sdp);
  const trackPubPromise = state.waitFor(6, 10000);
  state.send(encodeSignalRequest(4, encodeAddTrackVideo(cid, "video", stream)));
  const trackPubBuf = await trackPubPromise;
  const { trackSid } = decodeTrackPublished(trackPubBuf);

  const answerPromise = state.waitFor(2, 10000);
  state.send(encodeSignalRequest(1, encodeSessionDescription("offer", sdp)));
  for (const c of extractSdpCandidates(sdp)) {
    state.send(encodeSignalRequest(3, encodeTrickleRequest(JSON.stringify(c), 0)));
  }

  const answerBuf = await answerPromise;
  const { sdp: rawAnswer } = decodeSessionDescription(answerBuf);
  await waitForLoopbackCandidate(state, 0, 1000, rawAnswer);
  const candLines = state.trickles
    .filter((t) => t.target === 0 && t.candidateInit)
    .map((t) => {
      try {
        return JSON.parse(t.candidateInit).candidate;
      } catch {
        return "";
      }
    })
    .filter(Boolean);
  const answerSdp = injectCandidatesIntoSdp(rawAnswer, candLines);

  return {
    type: "answer",
    session_id: sessionId,
    track_id: trackSid,
    sdp: answerSdp,
  };
}

async function handleSubscribe({ room, peer_id: peerId, track_id: trackId }) {
  const sessionId = `lk-sub-${seq++}`;
  const state = await openSignalWs(room, peerId || sessionId, false, true);
  state.targetTrackId = trackId;
  sessions.set(sessionId, state);

  state.send(encodeSignalRequest(6, encodeUpdateSubscription(trackId, true)));
  const offerBuf = await state.waitFor(3, 10000);
  const { sdp: rawOffer } = decodeSessionDescription(offerBuf);
  state.hasVideoOffer = hasVideoMediaLine(rawOffer);

  await waitForLoopbackCandidate(state, 1, 1000, rawOffer);
  const candLines = state.trickles
    .filter((t) => t.target === 1 && t.candidateInit)
    .map((t) => {
      try {
        return JSON.parse(t.candidateInit).candidate;
      } catch {
        return "";
      }
    })
    .filter(Boolean);
  const offerSdp = injectCandidatesIntoSdp(rawOffer, candLines);

  return {
    type: "offer",
    session_id: sessionId,
    sdp: offerSdp,
  };
}

async function handleSubscribeAnswer(sessionId, { sdp }) {
  const state = sessions.get(sessionId);
  if (!state) throw new Error(`unknown session ${sessionId}`);
  state.send(encodeSignalRequest(2, encodeSessionDescription("answer", sdp)));
  for (const c of extractSdpCandidates(sdp)) {
    state.send(encodeSignalRequest(3, encodeTrickleRequest(JSON.stringify(c), 1)));
  }
  if (!state.hasVideoOffer && state.targetTrackId) {
    // Initial subscriber offer had only the data channel; re-issue UpdateSubscription and wait
    // for LiveKit's renegotiation offer containing the video track.
    state.send(encodeSignalRequest(6, encodeUpdateSubscription(state.targetTrackId, true)));
    for (let attempt = 0; attempt < 3; attempt++) {
      const offerBuf = await state.waitFor(3, 10000);
      const { sdp: rawOffer } = decodeSessionDescription(offerBuf);
      if (hasVideoMediaLine(rawOffer)) {
        state.hasVideoOffer = true;
        await waitForLoopbackCandidate(state, 1, 1000, rawOffer);
        const candLines = state.trickles
          .filter((t) => t.target === 1 && t.candidateInit)
          .map((t) => {
            try {
              return JSON.parse(t.candidateInit).candidate;
            } catch {
              return "";
            }
          })
          .filter(Boolean);
        return {
          ok: true,
          renegotiate_sdp: injectCandidatesIntoSdp(rawOffer, candLines),
        };
      }
    }
  }
  return { ok: true };
}

function closeSession(sid) {
  const s = sessions.get(sid);
  if (!s) return;
  sessions.delete(sid);
  try {
    s.send(encodeSignalRequest(8, Buffer.alloc(0)));
    s.ws.close();
  } catch {
    // ignore
  }
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve(text ? JSON.parse(text) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
    Connection: "close",
  });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = req.url || "/";
    if (req.method === "GET" && url === "/health") {
      return sendJson(res, 200, { status: "ok", server: "livekit" });
    }
    if (req.method === "POST" && url === "/publish") {
      const body = await readJsonBody(req);
      return sendJson(res, 200, await handlePublish(body));
    }
    if (req.method === "POST" && url === "/subscribe") {
      const body = await readJsonBody(req);
      return sendJson(res, 200, await handleSubscribe(body));
    }
    const ansMatch = url.match(/^\/subscribe\/([^/]+)\/answer$/);
    if (req.method === "POST" && ansMatch) {
      const body = await readJsonBody(req);
      return sendJson(res, 200, await handleSubscribeAnswer(ansMatch[1], body));
    }
    if (req.method === "POST" && url === "/reset") {
      for (const sid of Array.from(sessions.keys())) closeSession(sid);
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === "DELETE" && url.startsWith("/session/")) {
      closeSession(url.slice("/session/".length));
      return sendJson(res, 200, { ok: true });
    }
    sendJson(res, 404, { error: "not found" });
  } catch (err) {
    sendJson(res, 400, { error: String(err?.message || err) });
  }
});

server.listen(httpPort, httpHost, () => {
  console.error(
    `livekit-adapter listening on http://${httpHost}:${httpPort} -> ${livekitUrl}`
  );
});
