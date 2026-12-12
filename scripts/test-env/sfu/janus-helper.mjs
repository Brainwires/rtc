// Spawns Janus WebRTC Server (1.1.2) with the VideoRoom plugin and HTTP transport in the
// `open-b` namespace (203.0.113.51) and provides a minimal HTTP JSON client for publishing and
// subscribing audio, video, and SCTP DataChannels from rtci.
import { spawn } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";

export async function spawnJanus({ ip = "203.0.113.51", httpPort = 19200, rtpMin = 41000, rtpMax = 41050 } = {}) {
  const confDir = `/tmp/janus-conf-${httpPort}-${process.pid}`;
  mkdirSync(confDir, { recursive: true });

  writeFileSync(
    `${confDir}/janus.jcfg`,
    `general: {
  configs_folder = "${confDir}"
  debug_level = 4
  debug_timestamps = true
  debug_colors = false
}
nat: {
  ice_lite = true
  ice_tcp = false
  nat_1_1_mapping = "${ip}"
}
media: {
  rtp_port_range = "${rtpMin}-${rtpMax}"
}
plugins: {
  disable = "libjanus_audiobridge.so,libjanus_duktape.so,libjanus_echotest.so,libjanus_lua.so,libjanus_nosip.so,libjanus_recordplay.so,libjanus_sip.so,libjanus_streaming.so,libjanus_textroom.so,libjanus_videocall.so,libjanus_voicemail.so"
}
transports: {
  disable = "libjanus_mqtt.so,libjanus_nanomsg.so,libjanus_pfunix.so,libjanus_rabbitmq.so,libjanus_websockets.so"
}
events: {
  broadcast = false
}
`,
  );

  writeFileSync(
    `${confDir}/janus.transport.http.jcfg`,
    `general: {
  json = "compact"
  base_path = "/janus"
  http = true
  port = ${httpPort}
  ip = "${ip}"
  https = false
}
admin: {
  admin_http = false
  admin_https = false
}
cors: {
  allow_origin = "*"
}
`,
  );

  writeFileSync(
    `${confDir}/janus.plugin.videoroom.jcfg`,
    `general: {
  events = true
}
room-1234: {
  description = "rtci-interop-room"
  is_private = false
  publishers = 6
  bitrate = 1000000
  fir_freq = 5
  audiocodec = "opus"
  videocodec = "vp8"
  record = false
}
`,
  );

  let logs = "";
  const proc = spawn("ip", ["netns", "exec", "open-b", "janus", "-F", confDir], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  proc.stdout.on("data", (d) => {
    logs += d.toString();
  });
  proc.stderr.on("data", (d) => {
    logs += d.toString();
  });

  const baseUrl = `http://${ip}:${httpPort}/janus`;
  const deadline = Date.now() + 15_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) break;
    try {
      const r = await fetch(`${baseUrl}/info`);
      if (r.ok) {
        const j = await r.json();
        if (j.janus === "server_info") {
          ready = true;
          break;
        }
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  if (!ready) {
    try {
      proc.kill("SIGKILL");
    } catch {}
    rmSync(confDir, { recursive: true, force: true });
    throw new Error(`Janus failed to start on ${baseUrl}; logs:\n${logs.slice(-3000)}`);
  }

  return {
    baseUrl,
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
      rmSync(confDir, { recursive: true, force: true });
    },
  };
}

export class JanusClient {
  constructor(baseUrl) {
    this.baseUrl = baseUrl;
    this.sessionId = null;
    this.handleId = null;
  }

  async post(path, body) {
    const tx = randomUUID();
    const res = await fetch(`${this.baseUrl}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ transaction: tx, ...body }),
    });
    if (!res.ok) {
      throw new Error(`Janus POST ${path} HTTP ${res.status}: ${await res.text()}`);
    }
    const json = await res.json();
    if (json.janus === "error") {
      throw new Error(`Janus error on ${path}: ${JSON.stringify(json)}`);
    }
    return json;
  }

  async create() {
    const r = await this.post("", { janus: "create" });
    this.sessionId = r.data.id;
    return this.sessionId;
  }

  async attachVideoRoom() {
    const r = await this.post(`/${this.sessionId}`, {
      janus: "attach",
      plugin: "janus.plugin.videoroom",
    });
    this.handleId = r.data.id;
    return this.handleId;
  }

  async message(body, jsep = undefined) {
    return this.post(`/${this.sessionId}/${this.handleId}`, {
      janus: "message",
      body,
      ...(jsep ? { jsep } : {}),
    });
  }

  async trickle(candidate) {
    return this.post(`/${this.sessionId}/${this.handleId}`, {
      janus: "trickle",
      candidate,
    });
  }

  async pollEvent(pred, timeoutMs = 15_000, desc = "Janus event") {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const rem = Math.max(1000, deadline - Date.now());
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), Math.min(rem, 4000));
      try {
        const res = await fetch(`${this.baseUrl}/${this.sessionId}?maxev=10`, { signal: ctrl.signal });
        clearTimeout(t);
        if (!res.ok) continue;
        const data = await res.json();
        const evs = Array.isArray(data) ? data : [data];
        for (const ev of evs) {
          if (ev.janus === "keepalive") continue;
          if (pred(ev)) return ev;
        }
      } catch {
        clearTimeout(t);
      }
    }
    throw new Error(`Janus timed out waiting for ${desc}`);
  }

  async destroy() {
    if (!this.sessionId) return;
    try {
      await this.post(`/${this.sessionId}`, { janus: "destroy" });
    } catch {}
    this.sessionId = null;
  }
}
