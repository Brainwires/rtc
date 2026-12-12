// Spawns LiveKit server (v1.14.0) in `open-b` (203.0.113.51) and provides a minimal protobuf
// WebSocket signaling client (@livekit/protocol) for publishing and subscribing audio, video,
// and `_reliable` DataChannel DataPackets from rtci.
import { spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const requireFromSfu = createRequire("/opt/sfu/package.json");
const WebSocket = requireFromSfu("ws");
const lk = await import("/opt/sfu/node_modules/@livekit/protocol/dist/index.mjs");

const API_KEY = "devkey";
const API_SECRET = "secret-interop-key-for-rtci-testenv-0123456789";

function b64url(input) {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

export function signLiveKitToken({ room, identity }) {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64url(
    JSON.stringify({
      iss: API_KEY,
      sub: identity,
      nbf: now - 10,
      exp: now + 3600,
      video: {
        room,
        roomJoin: true,
        canPublish: true,
        canSubscribe: true,
        canPublishData: true,
      },
    }),
  );
  const sig = createHmac("sha256", API_SECRET)
    .update(`${header}.${payload}`)
    .digest("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
  return `${header}.${payload}.${sig}`;
}

export async function spawnLiveKit({ ip = "203.0.113.51", httpPort = 19300, rtpMin = 42000, rtpMax = 42050 } = {}) {
  const cfgPath = `/tmp/livekit-${httpPort}-${process.pid}.yaml`;
  writeFileSync(
    cfgPath,
    `port: ${httpPort}
bind_addresses:
  - "${ip}"
rtc:
  port_range_start: ${rtpMin}
  port_range_end: ${rtpMax}
  tcp_port: 0
  use_external_ip: false
  node_ip: "${ip}"
keys:
  ${API_KEY}: "${API_SECRET}"
logging:
  level: info
`,
  );

  let logs = "";
  const proc = spawn("ip", ["netns", "exec", "open-b", "livekit-server", "--config", cfgPath], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  proc.stdout.on("data", (d) => {
    logs += d.toString();
  });
  proc.stderr.on("data", (d) => {
    logs += d.toString();
  });

  const httpUrl = `http://${ip}:${httpPort}`;
  const wsUrl = `ws://${ip}:${httpPort}`;
  const deadline = Date.now() + 15_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) break;
    try {
      const r = await fetch(httpUrl);
      if (r.status === 200 || r.status === 404) {
        ready = true;
        break;
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  if (!ready) {
    try {
      proc.kill("SIGKILL");
    } catch {}
    rmSync(cfgPath, { force: true });
    throw new Error(`livekit-server failed to start on ${httpUrl}; logs:\n${logs.slice(-3000)}`);
  }

  return {
    wsUrl,
    httpUrl,
    logs: () => logs,
    async stop() {
      if (proc.exitCode === null && proc.signalCode === null) {
        const exited = new Promise((res) => proc.once("exit", res));
        try {
          proc.kill("SIGTERM");
        } catch {}
        await Promise.race([exited, new Promise((r) => setTimeout(r, 3000))]);
        if (proc.exitCode === null && proc.signalCode === null) {
          try {
            proc.kill("SIGKILL");
          } catch {}
          await Promise.race([exited, new Promise((r) => setTimeout(r, 1000))]);
        }
      }
      rmSync(cfgPath, { force: true });
    },
  };
}

export class LiveKitSignalClient {
  constructor() {
    this.ws = null;
    this.queue = [];
    this.waiters = [];
    this.closed = false;
  }

  async connect(wsUrl, { room, identity, autoSubscribe = true }) {
    const token = signLiveKitToken({ room, identity });
    const url = `${wsUrl}/rtc?access_token=${encodeURIComponent(token)}&auto_subscribe=${autoSubscribe ? 1 : 0}&sdk=js&version=2.0.0&protocol=15`;
    this.ws = new WebSocket(url);
    this.ws.binaryType = "nodebuffer";

    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`LiveKit WS connect timeout (${identity})`)), 10_000);
      this.ws.once("open", () => {
        clearTimeout(t);
        resolve();
      });
      this.ws.once("error", (e) => {
        clearTimeout(t);
        reject(e);
      });
    });

    this.ws.on("message", (data) => {
      const buf = Buffer.isBuffer(data) ? new Uint8Array(data) : new Uint8Array(Buffer.from(data));
      const resp = lk.SignalResponse.fromBinary(buf);
      for (let i = 0; i < this.waiters.length; i++) {
        if (this.waiters[i].pred(resp)) {
          const [w] = this.waiters.splice(i, 1);
          w.resolve(resp);
          return;
        }
      }
      this.queue.push(resp);
    });
    this.ws.on("close", () => {
      this.closed = true;
      for (const w of this.waiters.splice(0)) {
        w.reject(new Error("LiveKit signaling WS closed"));
      }
    });
  }

  send(message) {
    const req = new lk.SignalRequest({ message });
    this.ws.send(req.toBinary());
  }

  sendOffer(sdp) {
    this.send({ case: "offer", value: new lk.SessionDescription({ type: "offer", sdp }) });
  }

  sendAnswer(sdp, id = 0) {
    this.send({ case: "answer", value: new lk.SessionDescription({ type: "answer", sdp, id }) });
  }

  sendTrickle({ candidate, sdpMid, sdpMLineIndex }, target) {
    this.send({
      case: "trickle",
      value: new lk.TrickleRequest({
        candidateInit: JSON.stringify({
          candidate,
          sdpMid: sdpMid ?? "0",
          sdpMLineIndex: sdpMLineIndex ?? 0,
        }),
        target,
      }),
    });
  }

  sendAddTrack({ cid, name, type, width = 0, height = 0 }) {
    const isVideo = type === lk.TrackType.VIDEO;
    this.send({
      case: "addTrack",
      value: new lk.AddTrackRequest({
        cid,
        name,
        type,
        width,
        height,
        source: isVideo ? lk.TrackSource.CAMERA : lk.TrackSource.MICROPHONE,
        ...(isVideo
          ? {
              layers: [
                new lk.VideoLayer({
                  quality: lk.VideoQuality.HIGH,
                  width: width || 640,
                  height: height || 480,
                  bitrate: 800_000,
                }),
              ],
            }
          : {}),
      }),
    });
  }

  waitFor(caseName, timeoutMs = 15_000) {
    const pred = (r) => r.message?.case === caseName;
    const idx = this.queue.findIndex(pred);
    if (idx >= 0) return Promise.resolve(this.queue.splice(idx, 1)[0].message.value);
    if (this.closed) return Promise.reject(new Error(`WS closed before ${caseName}`));
    return new Promise((resolve, reject) => {
      const entry = {
        pred,
        resolve: (r) => {
          clearTimeout(t);
          resolve(r.message.value);
        },
        reject: (e) => {
          clearTimeout(t);
          reject(e);
        },
      };
      const t = setTimeout(() => {
        const p = this.waiters.indexOf(entry);
        if (p >= 0) this.waiters.splice(p, 1);
        reject(new Error(`LiveKit timed out waiting for SignalResponse.${caseName}`));
      }, timeoutMs);
      this.waiters.push(entry);
    });
  }

  drainTrickles(target, onCand) {
    for (let i = this.queue.length - 1; i >= 0; i--) {
      const r = this.queue[i];
      if (r.message?.case === "trickle" && r.message.value.target === target) {
        this.queue.splice(i, 1);
        try {
          const parsed = JSON.parse(r.message.value.candidateInit);
          onCand(parsed);
        } catch {}
      }
    }
  }

  close() {
    try {
      this.ws?.close();
    } catch {}
  }
}

export function encodeUserDataPacket(text, topic = "interop") {
  const pkt = new lk.DataPacket({
    kind: lk.DataPacket_Kind.RELIABLE,
    value: {
      case: "user",
      value: new lk.UserPacket({
        payload: new TextEncoder().encode(text),
        topic,
      }),
    },
  });
  return Buffer.from(pkt.toBinary()).toString("base64");
}

export function decodeUserDataPacket(base64) {
  const raw = new Uint8Array(Buffer.from(base64, "base64"));
  const pkt = lk.DataPacket.fromBinary(raw);
  if (pkt.value?.case === "user") {
    return {
      topic: pkt.value.value.topic || "",
      text: new TextDecoder().decode(pkt.value.value.payload),
    };
  }
  return null;
}

export const TrackType = lk.TrackType;
export const SignalTarget = lk.SignalTarget;
