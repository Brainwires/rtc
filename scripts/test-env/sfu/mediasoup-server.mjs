// Standalone mediasoup SFU test server for rtci external SFU interop tests.
// Runs in the `open-b` namespace (203.0.113.51) and exposes a tiny HTTP JSON API:
//   GET  /health            -> { ok, version }
//   POST /publish           -> { sdp, audio, video, data } -> { answerSdp, producerIds, dataProducerId }
//   POST /subscribe         -> { audio, video, data } -> { offerSdp, dataStreamId }
//   POST /subscribe-answer  -> { answerSdp } -> { ok }
//   GET  /stats             -> { producers, consumers, dataProducers, dataConsumers }
//
// Translates standard Unified Plan SDP <-> mediasoup RTP/SCTP/DTLS/ICE parameters so rtci
// publishes real Opus audio, VP8 video, and SCTP DataChannels into mediasoup and subscribes
// them back in a second rtci PeerConnection.
import http from "node:http";
import os from "node:os";
import { existsSync } from "node:fs";
import * as sdpTransform from "sdp-transform";

function arg(name, def) {
  const idx = process.argv.indexOf(name);
  return idx >= 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : def;
}

const LISTEN_IP = arg("--ip", "203.0.113.51");
const HTTP_PORT = Number(arg("--port", "19100"));
const RTC_MIN = Number(arg("--rtc-min", "40000"));
const RTC_MAX = Number(arg("--rtc-max", "40050"));

// Select kernel-matched prebuilt worker BEFORE importing mediasoup (which reads
// MEDIASOUP_WORKER_BIN at module load time).
if (!process.env.MEDIASOUP_WORKER_BIN) {
  const kmaj = os.release().split(".")[0];
  const candidate = `/opt/sfu/workers/mediasoup-worker-kernel${kmaj}`;
  process.env.MEDIASOUP_WORKER_BIN = existsSync(candidate)
    ? candidate
    : "/opt/sfu/workers/mediasoup-worker-kernel6";
}

const mediasoup = await import("mediasoup");

const MEDIA_CODECS = [
  {
    kind: "audio",
    mimeType: "audio/opus",
    clockRate: 48000,
    channels: 2,
  },
  {
    kind: "video",
    mimeType: "video/VP8",
    clockRate: 90000,
    parameters: {},
  },
];

function parseDtlsFromSdp(parsed) {
  const m0 = parsed.media[0] || {};
  const fp = m0.fingerprint || parsed.fingerprint;
  if (!fp) throw new Error("SDP missing fingerprint");
  const setup = m0.setup || parsed.setup || "actpass";
  // If remote says active -> remote is client; passive -> remote is server; actpass -> auto.
  const role = setup === "active" ? "client" : setup === "passive" ? "server" : "auto";
  return {
    role,
    fingerprints: [{ algorithm: fp.type, value: fp.hash }],
  };
}

function parseFmtp(configStr) {
  const out = {};
  if (!configStr) return out;
  for (const part of configStr.split(";")) {
    const t = part.trim();
    if (!t) continue;
    const eq = t.indexOf("=");
    if (eq < 0) continue;
    const k = t.slice(0, eq).trim();
    const v = t.slice(eq + 1).trim();
    out[k] = /^-?\d+$/.test(v) ? Number(v) : v;
  }
  return out;
}

function extractProducerRtpParameters(media, kind, routerCaps) {
  const wantCodecName = kind === "audio" ? "opus" : "vp8";
  const rtpEntry = (media.rtp || []).find((r) => r.codec.toLowerCase() === wantCodecName);
  if (!rtpEntry) throw new Error(`offer ${kind} section missing ${wantCodecName} codec`);

  const fmtpEntry = (media.fmtp || []).find((f) => f.payload === rtpEntry.payload);
  const rtcpFb = (media.rtcpFb || [])
    .filter((fb) => Number(fb.payload) === rtpEntry.payload || fb.payload === "*")
    .map((fb) => ({ type: fb.type, parameter: fb.subtype || "" }))
    .filter((fb) => ["nack", "ccm", "goog-remb", "transport-cc"].includes(fb.type));

  const codecs = [
    {
      mimeType: kind === "audio" ? "audio/opus" : "video/VP8",
      payloadType: rtpEntry.payload,
      clockRate: rtpEntry.rate,
      ...(kind === "audio" ? { channels: rtpEntry.encoding || 2 } : {}),
      parameters: parseFmtp(fmtpEntry?.config),
      rtcpFeedback: rtcpFb,
    },
  ];

  // Include RTX if the offer has an rtx format associated with this payload type.
  const rtxFmtp = (media.fmtp || []).find(
    (f) => f.config && new RegExp(`(?:^|;)apt=${rtpEntry.payload}(?:$|;)`).test(f.config),
  );
  if (rtxFmtp) {
    const rtxRtp = (media.rtp || []).find((r) => r.payload === rtxFmtp.payload);
    if (rtxRtp) {
      codecs.push({
        mimeType: `${kind}/rtx`,
        payloadType: rtxRtp.payload,
        clockRate: rtxRtp.rate,
        parameters: { apt: rtpEntry.payload },
        rtcpFeedback: [],
      });
    }
  }

  // Only keep header extensions supported by the router for this kind (deduplicated by URI,
  // skipping RFC 6904 encrypted duplicates so the SDP answer never assigns two IDs to one URI).
  const supportedExts = new Set(
    routerCaps.headerExtensions.filter((e) => e.kind === kind).map((e) => e.uri),
  );
  const seenUris = new Set();
  const headerExtensions = [];
  for (const e of media.ext || []) {
    if (e.encryptUri || !supportedExts.has(e.uri) || seenUris.has(e.uri)) continue;
    seenUris.add(e.uri);
    headerExtensions.push({ uri: e.uri, id: e.value, encrypt: false, parameters: {} });
  }

  // Extract primary SSRC (and FID RTX SSRC if present).
  let ssrc = null;
  let rtxSsrc = null;
  let cname = "rtci-pub";
  const fidGroup = (media.ssrcGroups || []).find((g) => g.semantics === "FID");
  if (fidGroup && fidGroup.ssrcs) {
    const parts = fidGroup.ssrcs.trim().split(/\s+/).map(Number);
    if (parts.length >= 2) {
      ssrc = parts[0];
      rtxSsrc = parts[1];
    }
  }
  for (const s of media.ssrcs || []) {
    if (ssrc === null) ssrc = Number(s.id);
    if (s.attribute === "cname" && Number(s.id) === ssrc) cname = s.value;
  }
  if (!ssrc) throw new Error(`offer ${kind} section missing a=ssrc`);

  const enc = { ssrc };
  if (rtxSsrc && rtxFmtp) enc.rtx = { ssrc: rtxSsrc };

  return {
    mid: String(media.mid ?? "0"),
    codecs,
    headerExtensions,
    encodings: [enc],
    rtcp: { cname, reducedSize: true },
  };
}

function formatTransportMediaCommon(transport, setupRole) {
  const fp = transport.dtlsParameters.fingerprints.find((f) => f.algorithm === "sha-256")
    || transport.dtlsParameters.fingerprints[0];
  const candidates = transport.iceCandidates.map((c) => ({
    foundation: c.foundation,
    component: 1,
    transport: c.protocol,
    priority: c.priority,
    ip: c.address || c.ip,
    port: c.port,
    type: c.type,
  }));
  return {
    connection: { version: 4, ip: LISTEN_IP },
    iceUfrag: transport.iceParameters.usernameFragment,
    icePwd: transport.iceParameters.password,
    iceOptions: "renomination",
    fingerprint: { type: fp.algorithm, hash: fp.value },
    setup: setupRole,
    candidates,
    endOfCandidates: "end-of-candidates",
  };
}

function buildPublishAnswerSdp(offerParsed, transport, producers) {
  const common = formatTransportMediaCommon(transport, "passive");
  const mids = [];
  const media = [];

  for (const m of offerParsed.media) {
    const mid = String(m.mid ?? media.length);
    mids.push(mid);
    if (m.type === "audio" || m.type === "video") {
      const prod = producers[m.type];
      if (!prod) {
        media.push({
          type: m.type,
          port: 0,
          protocol: m.protocol,
          payloads: String(m.payloads).split(" ")[0],
          mid,
          direction: "inactive",
        });
        continue;
      }
      const p = prod.rtpParameters;
      const payloads = p.codecs.map((c) => c.payloadType).join(" ");
      const rtp = p.codecs.map((c) => ({
        payload: c.payloadType,
        codec: c.mimeType.split("/")[1],
        rate: c.clockRate,
        ...(c.channels > 1 ? { encoding: c.channels } : {}),
      }));
      const fmtp = p.codecs
        .filter((c) => c.parameters && Object.keys(c.parameters).length > 0)
        .map((c) => ({
          payload: c.payloadType,
          config: Object.entries(c.parameters)
            .map(([k, v]) => `${k}=${v}`)
            .join(";"),
        }));
      const rtcpFb = [];
      for (const c of p.codecs) {
        for (const fb of c.rtcpFeedback || []) {
          rtcpFb.push({ payload: c.payloadType, type: fb.type, ...(fb.parameter ? { subtype: fb.parameter } : {}) });
        }
      }
      const ext = (p.headerExtensions || []).map((e) => ({ value: e.id, uri: e.uri }));
      media.push({
        type: m.type,
        port: 9,
        protocol: "UDP/TLS/RTP/SAVPF",
        payloads,
        ...common,
        mid,
        direction: "recvonly",
        rtcpMux: "rtcp-mux",
        rtcpRsize: "rtcp-rsize",
        rtp,
        fmtp,
        rtcpFb,
        ext,
      });
    } else if (m.type === "application") {
      const sctp = transport.sctpParameters;
      media.push({
        type: "application",
        port: 9,
        protocol: "UDP/DTLS/SCTP",
        payloads: "webrtc-datachannel",
        ...common,
        mid,
        sctpPort: sctp ? sctp.port : 5000,
        maxMessageSize: sctp ? sctp.maxMessageSize : 262144,
      });
    }
  }

  return sdpTransform.write({
    version: 0,
    origin: { username: "mediasoup", sessionId: 10001, sessionVersion: 1, netType: "IN", ipVer: 4, address: "0.0.0.0" },
    name: "-",
    timing: { start: 0, stop: 0 },
    icelite: "ice-lite",
    groups: [{ type: "BUNDLE", mids: mids.join(" ") }],
    msidSemantic: { semantic: "WMS", token: "*" },
    media,
  });
}

function buildSubscribeOfferSdp(transport, consumers, hasData) {
  const common = formatTransportMediaCommon(transport, "actpass");
  const mids = [];
  const media = [];

  for (const kind of ["audio", "video"]) {
    const cons = consumers[kind];
    if (!cons) continue;
    const p = cons.rtpParameters;
    const mid = String(p.mid ?? media.length);
    mids.push(mid);
    const payloads = p.codecs.map((c) => c.payloadType).join(" ");
    const rtp = p.codecs.map((c) => ({
      payload: c.payloadType,
      codec: c.mimeType.split("/")[1],
      rate: c.clockRate,
      ...(c.channels > 1 ? { encoding: c.channels } : {}),
    }));
    const fmtp = p.codecs
      .filter((c) => c.parameters && Object.keys(c.parameters).length > 0)
      .map((c) => ({
        payload: c.payloadType,
        config: Object.entries(c.parameters)
          .map(([k, v]) => `${k}=${v}`)
          .join(";"),
      }));
    const rtcpFb = [];
    for (const c of p.codecs) {
      for (const fb of c.rtcpFeedback || []) {
        rtcpFb.push({ payload: c.payloadType, type: fb.type, ...(fb.parameter ? { subtype: fb.parameter } : {}) });
      }
    }
    const ext = (p.headerExtensions || []).map((e) => ({ value: e.id, uri: e.uri }));
    const enc = p.encodings[0];
    const cname = p.rtcp?.cname || "mediasoup-sfu";
    const ssrcs = [
      { id: enc.ssrc, attribute: "cname", value: cname },
      { id: enc.ssrc, attribute: "msid", value: `ms-stream ms-${kind}` },
    ];
    const ssrcGroups = [];
    if (enc.rtx?.ssrc) {
      ssrcs.push({ id: enc.rtx.ssrc, attribute: "cname", value: cname });
      ssrcs.push({ id: enc.rtx.ssrc, attribute: "msid", value: `ms-stream ms-${kind}` });
      ssrcGroups.push({ semantics: "FID", ssrcs: `${enc.ssrc} ${enc.rtx.ssrc}` });
    }
    media.push({
      type: kind,
      port: 9,
      protocol: "UDP/TLS/RTP/SAVPF",
      payloads,
      ...common,
      mid,
      direction: "sendonly",
      rtcpMux: "rtcp-mux",
      rtcpRsize: "rtcp-rsize",
      rtp,
      fmtp,
      rtcpFb,
      ext,
      ssrcs,
      ...(ssrcGroups.length ? { ssrcGroups } : {}),
    });
  }

  if (hasData) {
    const mid = String(media.length);
    mids.push(mid);
    const sctp = transport.sctpParameters;
    media.push({
      type: "application",
      port: 9,
      protocol: "UDP/DTLS/SCTP",
      payloads: "webrtc-datachannel",
      ...common,
      mid,
      sctpPort: sctp ? sctp.port : 5000,
      maxMessageSize: sctp ? sctp.maxMessageSize : 262144,
    });
  }

  return sdpTransform.write({
    version: 0,
    origin: { username: "mediasoup", sessionId: 20001, sessionVersion: 1, netType: "IN", ipVer: 4, address: "0.0.0.0" },
    name: "-",
    timing: { start: 0, stop: 0 },
    icelite: "ice-lite",
    groups: [{ type: "BUNDLE", mids: mids.join(" ") }],
    msidSemantic: { semantic: "WMS", token: "*" },
    media,
  });
}

async function readBody(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return Buffer.concat(chunks).toString("utf8");
}

async function main() {
  const worker = await mediasoup.createWorker({
    logLevel: "warn",
    rtcMinPort: RTC_MIN,
    rtcMaxPort: RTC_MAX,
  });
  const router = await worker.createRouter({ mediaCodecs: MEDIA_CODECS });

  let pubTransport = null;
  let subTransport = null;
  const producers = {};
  const consumers = {};
  let dataProducer = null;
  let dataConsumer = null;

  const server = http.createServer(async (req, res) => {
    const sendJson = (status, obj) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(obj));
    };
    try {
      if (req.method === "GET" && req.url === "/health") {
        return sendJson(200, { ok: true, version: mediasoup.version });
      }
      if (req.method === "POST" && req.url === "/publish") {
        const body = JSON.parse(await readBody(req));
        const parsed = sdpTransform.parse(body.sdp);
        pubTransport = await router.createWebRtcTransport({
          listenInfos: [{ protocol: "udp", ip: LISTEN_IP }],
          enableUdp: true,
          enableTcp: false,
          enableSctp: !!body.data,
          numSctpStreams: { OS: 1024, MIS: 1024 },
        });
        const dtls = parseDtlsFromSdp(parsed);
        // Answer is passive, so the remote publisher (rtci) acts as DTLS client.
        await pubTransport.connect({
          dtlsParameters: { role: "client", fingerprints: dtls.fingerprints },
        });
        for (const m of parsed.media) {
          if ((m.type === "audio" && body.audio) || (m.type === "video" && body.video)) {
            const rtpParameters = extractProducerRtpParameters(m, m.type, router.rtpCapabilities);
            producers[m.type] = await pubTransport.produce({ kind: m.type, rtpParameters });
          } else if (m.type === "application" && body.data) {
            const streamId = body.dataStreamId ?? 0;
            dataProducer = await pubTransport.produceData({
              sctpStreamParameters: { streamId, ordered: true },
              label: body.dataLabel || "chat",
              protocol: "",
            });
          }
        }
        const answerSdp = buildPublishAnswerSdp(parsed, pubTransport, producers);
        return sendJson(200, {
          answerSdp,
          producers: Object.fromEntries(Object.entries(producers).map(([k, v]) => [k, v.id])),
          dataProducerId: dataProducer?.id ?? null,
        });
      }
      if (req.method === "POST" && req.url === "/subscribe") {
        const body = JSON.parse(await readBody(req));
        subTransport = await router.createWebRtcTransport({
          listenInfos: [{ protocol: "udp", ip: LISTEN_IP }],
          enableUdp: true,
          enableTcp: false,
          enableSctp: !!body.data,
          numSctpStreams: { OS: 1024, MIS: 1024 },
        });
        for (const kind of ["audio", "video"]) {
          if (body[kind] && producers[kind]) {
            consumers[kind] = await subTransport.consume({
              producerId: producers[kind].id,
              rtpCapabilities: router.rtpCapabilities,
              paused: false,
            });
          }
        }
        if (body.data && dataProducer) {
          dataConsumer = await subTransport.consumeData({
            dataProducerId: dataProducer.id,
          });
        }
        const offerSdp = buildSubscribeOfferSdp(subTransport, consumers, !!dataConsumer);
        return sendJson(200, {
          offerSdp,
          dataStreamId: dataConsumer?.sctpStreamParameters?.streamId ?? null,
        });
      }
      if (req.method === "POST" && req.url === "/subscribe-answer") {
        const body = JSON.parse(await readBody(req));
        const parsed = sdpTransform.parse(body.answerSdp);
        const dtls = parseDtlsFromSdp(parsed);
        await subTransport.connect({ dtlsParameters: dtls });
        if (consumers.video) {
          await consumers.video.requestKeyFrame();
        }
        return sendJson(200, { ok: true });
      }
      if (req.method === "GET" && req.url === "/stats") {
        const prodStats = {};
        for (const [k, p] of Object.entries(producers)) prodStats[k] = await p.getStats();
        const consStats = {};
        for (const [k, c] of Object.entries(consumers)) consStats[k] = await c.getStats();
        return sendJson(200, {
          producers: prodStats,
          consumers: consStats,
          dataProducer: dataProducer ? await dataProducer.getStats() : null,
          dataConsumer: dataConsumer ? await dataConsumer.getStats() : null,
        });
      }
      sendJson(404, { error: "not found" });
    } catch (e) {
      console.error("[mediasoup-server]", e);
      sendJson(500, { error: String(e?.stack || e) });
    }
  });

  server.listen(HTTP_PORT, LISTEN_IP, () => {
    console.log(`mediasoup-server listening on http://${LISTEN_IP}:${HTTP_PORT} (worker ${process.env.MEDIASOUP_WORKER_BIN})`);
  });

  const shutdown = () => {
    server.close();
    worker.close();
    process.exit(0);
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
