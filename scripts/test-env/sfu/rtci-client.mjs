// Thin Node.js wrapper around the `sfu-interop-client` Rust binary (examples/sfu-interop-client).
// Spawns one rtci RTCPeerConnection in the current namespace (open-a, 203.0.113.50) and drives it
// over stdin/stdout JSON lines.
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";

export const SFU_CLIENT_BIN = process.env.RTC_INTEROP_SFU_CLIENT_BIN || "";
export const MEDIA_DIR = process.env.RTC_TESTENV_MEDIA || "/run/rtc-env/media";

export class RtciSfuClient {
  constructor(name, { iceIp = "203.0.113.50", mediaDir = MEDIA_DIR, profile = "default" } = {}) {
    if (!SFU_CLIENT_BIN || !existsSync(SFU_CLIENT_BIN)) {
      throw new Error(`sfu-interop-client binary not built (RTC_INTEROP_SFU_CLIENT_BIN=${SFU_CLIENT_BIN})`);
    }
    this.name = name;
    this.proc = spawn(SFU_CLIENT_BIN, ["--ice-ip", iceIp, "--media-dir", mediaDir, "--profile", profile], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.stderrLogs = "";
    this.events = [];
    this.waiters = [];
    this.candidates = [];
    this.onCandidate = null;
    this.state = "new";
    this.dcOpen = new Set();
    this.dcMessages = [];
    this.exited = false;
    this.exitInfo = null;

    let buf = "";
    this.proc.stdout.on("data", (chunk) => {
      buf += chunk.toString();
      let idx;
      while ((idx = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        let ev;
        try {
          ev = JSON.parse(line);
        } catch {
          this.stderrLogs += `[stdout] ${line}\n`;
          continue;
        }
        this._handleEvent(ev);
      }
    });
    this.proc.stderr.on("data", (chunk) => {
      this.stderrLogs += chunk.toString();
    });
    this.proc.on("exit", (code, signal) => {
      this.exited = true;
      this.exitInfo = { code, signal };
      for (const w of this.waiters.splice(0)) {
        w.reject(new Error(`${this.name} exited (${signal || code}); logs:\n${this.stderrLogs.slice(-2000)}`));
      }
    });
  }

  _handleEvent(ev) {
    if (ev.event === "candidate") {
      this.candidates.push(ev);
      if (this.onCandidate) this.onCandidate(ev);
    } else if (ev.event === "state") {
      this.state = ev.state;
    } else if (ev.event === "dc_open") {
      this.dcOpen.add(ev.label);
    } else if (ev.event === "dc_message") {
      this.dcMessages.push(ev);
    }
    for (let i = 0; i < this.waiters.length; i++) {
      if (this.waiters[i].pred(ev)) {
        const [w] = this.waiters.splice(i, 1);
        w.resolve(ev);
        return;
      }
    }
    this.events.push(ev);
  }

  _send(obj) {
    if (this.exited) {
      throw new Error(`${this.name} already exited (${JSON.stringify(this.exitInfo)})`);
    }
    this.proc.stdin.write(`${JSON.stringify(obj)}\n`);
  }

  waitForEvent(pred, timeoutMs = 15_000, label = "event") {
    const idx = this.events.findIndex(pred);
    if (idx >= 0) {
      return Promise.resolve(this.events.splice(idx, 1)[0]);
    }
    if (this.exited) {
      return Promise.reject(new Error(`${this.name} exited before ${label}; logs:\n${this.stderrLogs.slice(-2000)}`));
    }
    return new Promise((resolve, reject) => {
      const entry = {
        pred,
        resolve: (v) => {
          clearTimeout(timer);
          resolve(v);
        },
        reject: (e) => {
          clearTimeout(timer);
          reject(e);
        },
      };
      const timer = setTimeout(() => {
        const pos = this.waiters.indexOf(entry);
        if (pos >= 0) this.waiters.splice(pos, 1);
        reject(new Error(`${this.name} timed out after ${timeoutMs}ms waiting for ${label}; state=${this.state}; logs:\n${this.stderrLogs.slice(-2000)}`));
      }, timeoutMs);
      this.waiters.push(entry);
    });
  }

  async createOffer({ audio = false, video = false, recv_audio = false, recv_video = false, datachannel = null } = {}) {
    this._send({ cmd: "create_offer", audio, video, recv_audio, recv_video, datachannel });
    const ev = await this.waitForEvent((e) => e.event === "offer" || e.event === "error", 15_000, "offer");
    if (ev.event === "error") throw new Error(`${this.name} create_offer error: ${ev.error}`);
    return ev;
  }

  async setRemoteOffer(sdp, { datachannel = null } = {}) {
    this._send({ cmd: "set_remote_offer", sdp, datachannel });
    const ev = await this.waitForEvent((e) => e.event === "answer" || e.event === "error", 15_000, "answer");
    if (ev.event === "error") throw new Error(`${this.name} set_remote_offer error: ${ev.error}`);
    return ev;
  }

  async setRemoteAnswer(sdp) {
    this._send({ cmd: "set_remote_answer", sdp });
    const ev = await this.waitForEvent((e) => e.event === "ok" || e.event === "error", 15_000, "set_remote_answer");
    if (ev.event === "error") throw new Error(`${this.name} set_remote_answer error: ${ev.error}`);
  }

  addCandidate({ candidate, sdpMid = null, sdpMLineIndex = null }) {
    if (!candidate) return;
    this._send({ cmd: "add_candidate", candidate, sdpMid, sdpMLineIndex });
  }

  async sendDc({ label, text, base64 }) {
    this._send({ cmd: "send_dc", label, ...(base64 !== undefined ? { base64 } : { text }) });
    const ev = await this.waitForEvent((e) => e.event === "sent_dc" || e.event === "error", 10_000, "sent_dc");
    if (ev.event === "error") throw new Error(`${this.name} send_dc error: ${ev.error}`);
  }

  async waitConnected(timeoutMs = 20_000) {
    if (this.state === "connected") return;
    if (this.state === "failed") throw new Error(`${this.name} entered failed state`);
    const ev = await this.waitForEvent(
      (e) => e.event === "state" && (e.state === "connected" || e.state === "failed"),
      timeoutMs,
      "connected",
    );
    if (ev.state === "failed") throw new Error(`${this.name} connection failed`);
  }

  async waitDcOpen(label, timeoutMs = 15_000) {
    if (label ? this.dcOpen.has(label) : this.dcOpen.size > 0) return;
    await this.waitForEvent(
      (e) => e.event === "dc_open" && (!label || e.label === label),
      timeoutMs,
      `dc_open(${label || "any"})`,
    );
  }

  async waitDcMessage(pred, timeoutMs = 15_000, desc = "dc_message") {
    const existing = this.dcMessages.find(pred);
    if (existing) return existing;
    return this.waitForEvent((e) => e.event === "dc_message" && pred(e), timeoutMs, desc);
  }

  async report() {
    this._send({ cmd: "report" });
    return this.waitForEvent((e) => e.event === "report", 10_000, "report");
  }

  async waitForRtp(kind, minPackets, timeoutMs = 20_000) {
    const deadline = Date.now() + timeoutMs;
    let last = null;
    while (Date.now() < deadline) {
      last = await this.report();
      const got = last.rtp?.[kind]?.packets || 0;
      if (got >= minPackets) return last;
      await new Promise((r) => setTimeout(r, 200));
    }
    throw new Error(
      `${this.name} timed out waiting for ${minPackets} ${kind} RTP packets; last report: ${JSON.stringify(last)}`,
    );
  }

  async close() {
    if (!this.exited) {
      try {
        this._send({ cmd: "close" });
      } catch {}
      await new Promise((resolve) => {
        const t = setTimeout(() => {
          try {
            this.proc.kill("SIGKILL");
          } catch {}
          resolve();
        }, 3000);
        this.proc.once("exit", () => {
          clearTimeout(t);
          resolve();
        });
      });
    }
  }
}
