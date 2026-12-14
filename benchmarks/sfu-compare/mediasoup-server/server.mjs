#!/usr/bin/env node
/**
 * Minimal mediasoup WebRTC SFU server exposing the shared benchmark HTTP JSON SDP contract:
 *   GET  /health
 *   POST /publish   {"room","peer_id","sdp"} -> {"type":"answer","session_id","track_id","sdp"}
 *   POST /subscribe {"room","peer_id","track_id","sdp"} -> {"type":"answer","session_id","sdp"}
 *   DELETE /session/:id
 *   POST /reset
 */

import http from "node:http";
import * as mediasoup from "mediasoup";

const args = process.argv.slice(2);
let httpHost = "127.0.0.1";
let httpPort = 18081;
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--http" && args[i + 1]) {
    const [h, p] = args[++i].split(":");
    httpHost = h || "127.0.0.1";
    httpPort = Number(p) || 18081;
  }
}

const MEDIA_CODECS = [
  {
    kind: "video",
    mimeType: "video/VP8",
    clockRate: 90000,
    preferredPayloadType: 96,
    parameters: {},
  },
];

let worker;
const rooms = new Map(); // room -> { router, tracks: Map<trackId, producer> }
const sessions = new Map(); // sessionId -> { transport, producer?, consumer?, room, trackId? }
let seq = 1;

function nextId(prefix) {
  return `${prefix}-${seq++}`;
}

async function getRoom(roomName) {
  let entry = rooms.get(roomName);
  if (!entry) {
    const router = await worker.createRouter({ mediaCodecs: MEDIA_CODECS });
    entry = { router, tracks: new Map() };
    rooms.set(roomName, entry);
  }
  return entry;
}

function parseOfferSdp(sdp) {
  const lines = sdp.split(/\r?\n/);
  let fingerprint = null;
  let mid = "0";
  let vp8Pt = 96;
  let ssrc = null;
  let cname = "pub";
  const headerExtensions = [];

  for (const raw of lines) {
    const line = raw.trim();
    const fpMatch = line.match(/^a=fingerprint:sha-256\s+([0-9A-Fa-f:]+)$/);
    if (fpMatch) fingerprint = fpMatch[1].toUpperCase();
    const midMatch = line.match(/^a=mid:(\S+)$/);
    if (midMatch) mid = midMatch[1];
    const rtpMatch = line.match(/^a=rtpmap:(\d+)\s+VP8\/90000/i);
    if (rtpMatch) vp8Pt = Number(rtpMatch[1]);
    const ssrcMatch = line.match(/^a=ssrc:(\d+)\s+(.*)$/);
    if (ssrcMatch) {
      if (ssrc === null) ssrc = Number(ssrcMatch[1]);
      const cnameMatch = ssrcMatch[2].match(/^cname:(\S+)/);
      if (cnameMatch) cname = cnameMatch[1];
    }
    const extMatch = line.match(/^a=extmap:(\d+)(?:\/\S+)?\s+(\S+)/);
    if (extMatch) {
      const id = Number(extMatch[1]);
      const uri = extMatch[2];
      if (
        uri === "urn:ietf:params:rtp-hdrext:sdes:mid" ||
        uri === "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time" ||
        uri === "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01"
      ) {
        headerExtensions.push({ uri, id });
      }
    }
  }
  if (!fingerprint) {
    throw new Error("missing a=fingerprint:sha-256 in offer SDP");
  }
  return { fingerprint, mid, vp8Pt, ssrc, cname, headerExtensions };
}

function buildAnswerSdp({ transport, mid, vp8Pt, direction, ssrc }) {
  const sha256 =
    transport.dtlsParameters.fingerprints.find((f) => f.algorithm === "sha-256") ||
    transport.dtlsParameters.fingerprints[0];
  const lines = [
    "v=0",
    "o=mediasoup 1000 2 IN IP4 127.0.0.1",
    "s=-",
    "t=0 0",
    `a=group:BUNDLE ${mid}`,
    "a=msid-semantic: WMS mediasoup",
    `m=video 9 UDP/TLS/RTP/SAVPF ${vp8Pt}`,
    "c=IN IP4 127.0.0.1",
    "a=rtcp:9 IN IP4 0.0.0.0",
    `a=ice-ufrag:${transport.iceParameters.usernameFragment}`,
    `a=ice-pwd:${transport.iceParameters.password}`,
    "a=ice-options:trickle",
    `a=fingerprint:${sha256.algorithm} ${sha256.value}`,
    "a=setup:passive",
    `a=mid:${mid}`,
    `a=${direction}`,
    "a=rtcp-mux",
    `a=rtpmap:${vp8Pt} VP8/90000`,
  ];
  if (ssrc) {
    lines.push(`a=msid:mediasoup ms-${ssrc}`);
    lines.push(`a=ssrc:${ssrc} cname:mediasoup`);
  }
  for (const c of transport.iceCandidates) {
    lines.push(
      `a=candidate:${c.foundation} 1 ${c.protocol} ${c.priority} ${c.ip} ${c.port} typ ${c.type}`
    );
  }
  lines.push("a=end-of-candidates");
  return lines.join("\r\n") + "\r\n";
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

async function handlePublish(body) {
  const { room, sdp } = body;
  const offer = parseOfferSdp(sdp);
  const roomState = await getRoom(room);
  const transport = await roomState.router.createWebRtcTransport({
    listenInfos: [{ protocol: "udp", ip: "127.0.0.1" }],
    enableUdp: true,
    enableTcp: false,
    preferUdp: true,
    initialAvailableOutgoingBitrate: 100_000_000,
  });
  await transport.connect({
    dtlsParameters: {
      role: "client",
      fingerprints: [{ algorithm: "sha-256", value: offer.fingerprint }],
    },
  });
  const encodings = offer.ssrc ? [{ ssrc: offer.ssrc }] : [{}];
  const producer = await transport.produce({
    kind: "video",
    rtpParameters: {
      mid: offer.mid,
      codecs: [
        {
          mimeType: "video/VP8",
          payloadType: offer.vp8Pt,
          clockRate: 90000,
          parameters: {},
        },
      ],
      headerExtensions: offer.headerExtensions,
      encodings,
      rtcp: { cname: offer.cname, reducedSize: true },
    },
  });

  const sessionId = nextId("pub");
  const trackId = producer.id;
  roomState.tracks.set(trackId, producer);
  sessions.set(sessionId, { transport, producer, room, trackId });

  const answerSdp = buildAnswerSdp({
    transport,
    mid: offer.mid,
    vp8Pt: offer.vp8Pt,
    direction: "recvonly",
    ssrc: null,
  });
  return { type: "answer", session_id: sessionId, track_id: trackId, sdp: answerSdp };
}

async function handleSubscribe(body) {
  const { room, track_id: trackId, sdp } = body;
  const offer = parseOfferSdp(sdp);
  const roomState = rooms.get(room);
  if (!roomState || !roomState.tracks.has(trackId)) {
    throw new Error(`unknown track_id ${trackId}`);
  }
  const producer = roomState.tracks.get(trackId);
  const transport = await roomState.router.createWebRtcTransport({
    listenInfos: [{ protocol: "udp", ip: "127.0.0.1" }],
    enableUdp: true,
    enableTcp: false,
    preferUdp: true,
    initialAvailableOutgoingBitrate: 100_000_000,
  });
  await transport.connect({
    dtlsParameters: {
      role: "client",
      fingerprints: [{ algorithm: "sha-256", value: offer.fingerprint }],
    },
  });
  const consumer = await transport.consume({
    producerId: producer.id,
    rtpCapabilities: {
      codecs: [
        {
          kind: "video",
          mimeType: "video/VP8",
          clockRate: 90000,
          preferredPayloadType: offer.vp8Pt,
        },
      ],
    },
    paused: false,
  });
  if (consumer.paused) {
    await consumer.resume();
  }
  // Trigger a keyframe request once DTLS connects so SimpleConsumer opens its sync gate immediately.
  transport.on("dtlsstatechange", (dtlsState) => {
    if (dtlsState === "connected" && !consumer.closed) {
      consumer.requestKeyFrame().catch(() => {});
    }
  });
  const outSsrc = consumer.rtpParameters.encodings?.[0]?.ssrc || 0x22334455;
  const outPt = consumer.rtpParameters.codecs?.[0]?.payloadType || offer.vp8Pt;

  const sessionId = nextId("sub");
  sessions.set(sessionId, { transport, consumer, room });

  const answerSdp = buildAnswerSdp({
    transport,
    mid: offer.mid,
    vp8Pt: outPt,
    direction: "sendonly",
    ssrc: outSsrc,
  });
  return { type: "answer", session_id: sessionId, sdp: answerSdp };
}

function closeSession(sid) {
  const s = sessions.get(sid);
  if (!s) return;
  sessions.delete(sid);
  if (s.trackId) {
    const r = rooms.get(s.room);
    if (r) r.tracks.delete(s.trackId);
  }
  try {
    s.producer?.close();
    s.consumer?.close();
    s.transport?.close();
  } catch {
    // ignore cleanup errors
  }
}

async function main() {
  worker = await mediasoup.createWorker({
    logLevel: "warn",
    rtcMinPort: 40000,
    rtcMaxPort: 49999,
  });

  const server = http.createServer(async (req, res) => {
    try {
      const url = req.url || "/";
      if (req.method === "GET" && url === "/health") {
        return sendJson(res, 200, { status: "ok", server: "mediasoup" });
      }
      if (req.method === "POST" && url === "/publish") {
        const body = await readJsonBody(req);
        const resp = await handlePublish(body);
        return sendJson(res, 200, resp);
      }
      if (req.method === "POST" && url === "/subscribe") {
        const body = await readJsonBody(req);
        const resp = await handleSubscribe(body);
        return sendJson(res, 200, resp);
      }
      if (req.method === "POST" && url === "/reset") {
        for (const sid of Array.from(sessions.keys())) closeSession(sid);
        for (const r of rooms.values()) r.router.close();
        rooms.clear();
        return sendJson(res, 200, { ok: true });
      }
      if (req.method === "DELETE" && url.startsWith("/session/")) {
        const sid = url.slice("/session/".length);
        closeSession(sid);
        return sendJson(res, 200, { ok: true });
      }
      sendJson(res, 404, { error: "not found" });
    } catch (err) {
      sendJson(res, 400, { error: String(err?.message || err) });
    }
  });

  server.listen(httpPort, httpHost, () => {
    console.error(`mediasoup-bench-server listening on http://${httpHost}:${httpPort} (worker pid=${worker.pid})`);
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
