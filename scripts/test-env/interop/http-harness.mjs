// Zero-dependency HTTP harness serving the interop page and peer.js on http://127.0.0.1:<port>
// (accessed as http://localhost:<port>/index.html, a W3C Secure Context on macOS Safari, iOS
// Simulator Safari, Windows Edge, Android, and Linux browsers), plus a long-poll HTTP RPC
// bridge (/ios-bridge.html, /ios-ready, /ios-cmd, /ios-res) for Mobile Safari on iOS Simulator.
import http from "node:http";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const PEER_JS_PATH = new URL("./peer.js", import.meta.url);

const INDEX_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>rtci interop</title>
</head>
<body>
  <button id="unlock" type="button">unlock</button>
  <script src="/peer.js"></script>
</body>
</html>
`;

const IOS_BRIDGE_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>rtci interop (iOS bridge)</title>
</head>
<body>
  <button id="unlock" type="button">unlock</button>
  <script src="/peer.js"></script>
  <script>
  (() => {
    window.__useMockCapture = true;
    async function postJson(path, body) {
      await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        cache: "no-store",
      });
    }
    function resetPageState() {
      if (Array.isArray(window.__interopActiveSessions)) {
        for (const sess of window.__interopActiveSessions.slice()) {
          try { sess.close(); } catch {}
        }
        window.__interopActiveSessions.length = 0;
      }
      if (Array.isArray(window.__interopActiveStreams)) {
        for (const stream of window.__interopActiveStreams) {
          try {
            stream.getTracks().forEach((t) => { try { t.stop(); } catch {} });
          } catch {}
        }
        window.__interopActiveStreams.length = 0;
      }
      for (const el of Array.from(document.body.children)) {
        if (el.tagName === "SCRIPT" || el.id === "unlock") continue;
        if (el.srcObject && typeof el.srcObject.getTracks === "function") {
          el.srcObject.getTracks().forEach((t) => { try { t.stop(); } catch {} });
          el.srcObject = null;
        }
        el.remove();
      }
      window.__interopDescriptions = [];
      window.S = null;
    }
    async function loop() {
      await postJson("/ios-ready", {
        userAgent: navigator.userAgent,
        platform: navigator.platform || "",
      });
      while (true) {
        try {
          const res = await fetch("/ios-cmd", { cache: "no-store" });
          if (res.status === 204) continue;
          if (!res.ok) {
            await new Promise((r) => setTimeout(r, 250));
            continue;
          }
          const cmd = await res.json();
          if (cmd.kind === "reset") {
            resetPageState();
            await postJson("/ios-res", { id: cmd.id, ok: true, value: true });
            continue;
          }
          try {
            const fn = new Function("return (" + cmd.fnSource + ");")();
            const value = await fn(cmd.arg);
            await postJson("/ios-res", { id: cmd.id, ok: true, value });
          } catch (err) {
            await postJson("/ios-res", {
              id: cmd.id,
              ok: false,
              message: err && err.message ? err.message : String(err),
              stack: err && err.stack ? String(err.stack) : "",
            });
          }
        } catch {
          await new Promise((r) => setTimeout(r, 250));
        }
      }
    }
    loop();
  })();
  </script>
</body>
</html>
`;

async function readJsonBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const text = Buffer.concat(chunks).toString("utf8");
  return text ? JSON.parse(text) : {};
}

/**
 * Starts the local HTTP harness on 127.0.0.1:<port> (default port 0 = ephemeral).
 * Returns `{ server, host, port, baseUrl, url, iosBridge, close }`.
 */
export async function startHttpHarness(opts = {}) {
  const host = opts.host || "127.0.0.1";
  const requestedPort =
    opts.port !== undefined
      ? Number(opts.port)
      : process.env.RTC_INTEROP_HTTP_PORT
        ? Number(process.env.RTC_INTEROP_HTTP_PORT)
        : 0;
  const peerJs = readFileSync(PEER_JS_PATH, "utf8");

  // iOS HTTP RPC bridge state (long-poll /ios-cmd + /ios-res).
  let readyInfo = null;
  const readyWaiters = new Set();
  const cmdQueue = [];
  let cmdWaiter = null;
  const inFlight = new Map();
  let nextCmdId = 1;
  let closed = false;

  const flushCmd = () => {
    if (!cmdWaiter || cmdQueue.length === 0) return;
    const { res, timer } = cmdWaiter;
    cmdWaiter = null;
    clearTimeout(timer);
    const cmd = cmdQueue.shift();
    if (!res.writableEnded) {
      res.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(JSON.stringify(cmd));
    }
  };

  const server = http.createServer(async (req, res) => {
    const pathname = new URL(req.url || "/", "http://localhost").pathname;
    if (pathname === "/" || pathname === "/index.html") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(INDEX_HTML);
      return;
    }
    if (pathname === "/ios-bridge.html") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(IOS_BRIDGE_HTML);
      return;
    }
    if (pathname === "/peer.js") {
      res.writeHead(200, {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(peerJs);
      return;
    }
    if (pathname === "/health") {
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("ok\n");
      return;
    }
    if (pathname === "/ios-ready" && req.method === "POST") {
      try {
        readyInfo = await readJsonBody(req);
        for (const w of readyWaiters) {
          clearTimeout(w.timer);
          w.resolve(readyInfo);
        }
        readyWaiters.clear();
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end('{"ok":true}');
      } catch (err) {
        res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
        res.end(String(err));
      }
      return;
    }
    if (pathname === "/ios-cmd" && req.method === "GET") {
      if (cmdQueue.length > 0) {
        const cmd = cmdQueue.shift();
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(JSON.stringify(cmd));
        return;
      }
      if (cmdWaiter) {
        clearTimeout(cmdWaiter.timer);
        if (!cmdWaiter.res.writableEnded) {
          cmdWaiter.res.writeHead(204, { "Cache-Control": "no-store" });
          cmdWaiter.res.end();
        }
        cmdWaiter = null;
      }
      const timer = setTimeout(() => {
        if (cmdWaiter && cmdWaiter.res === res) {
          cmdWaiter = null;
          if (!res.writableEnded) {
            res.writeHead(204, { "Cache-Control": "no-store" });
            res.end();
          }
        }
      }, 25_000);
      timer.unref?.();
      cmdWaiter = { res, timer };
      req.once("close", () => {
        if (cmdWaiter && cmdWaiter.res === res) {
          clearTimeout(cmdWaiter.timer);
          cmdWaiter = null;
        }
      });
      return;
    }
    if (pathname === "/ios-res" && req.method === "POST") {
      try {
        const payload = await readJsonBody(req);
        const pending = inFlight.get(payload.id);
        if (pending) {
          inFlight.delete(payload.id);
          clearTimeout(pending.timer);
          if (payload.ok) {
            pending.resolve(payload.value);
          } else {
            const err = new Error(payload.message || "iOS bridge script rejected");
            if (payload.stack) err.stack = `${err.message}\n${payload.stack}`;
            pending.reject(err);
          }
        }
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end('{"ok":true}');
      } catch (err) {
        res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
        res.end(String(err));
      }
      return;
    }
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("not found\n");
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(requestedPort, host, () => {
      server.off("error", reject);
      resolve();
    });
  });

  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : requestedPort;
  const baseUrl = `http://localhost:${port}`;
  const url = `${baseUrl}/index.html`;

  const waitForReady = (timeoutMs = 45_000) => {
    if (readyInfo) return Promise.resolve(readyInfo);
    if (closed) return Promise.reject(new Error("HTTP harness closed before iOS bridge connected"));
    return new Promise((resolve, reject) => {
      const waiter = {
        resolve,
        reject,
        timer: setTimeout(() => {
          readyWaiters.delete(waiter);
          reject(new Error(`Timed out after ${timeoutMs}ms waiting for /ios-ready from Mobile Safari`));
        }, timeoutMs),
      };
      waiter.timer.unref?.();
      readyWaiters.add(waiter);
    });
  };

  const sendCommand = (cmdSpec, timeoutMs = 50_000) => {
    if (closed) return Promise.reject(new Error("HTTP harness is closed"));
    const id = nextCmdId++;
    const cmd = { id, ...cmdSpec };
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        inFlight.delete(id);
        reject(new Error(`iOS bridge command ${cmd.kind} (#${id}) timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      timer.unref?.();
      inFlight.set(id, { resolve, reject, timer });
      cmdQueue.push(cmd);
      flushCmd();
    });
  };

  const iosBridge = {
    url: `${baseUrl}/ios-bridge.html`,
    waitForReady,
    evalPage: (fn, arg, timeoutMs = 50_000) =>
      sendCommand({ kind: "eval", fnSource: fn.toString(), arg }, timeoutMs),
    resetPage: (timeoutMs = 15_000) => sendCommand({ kind: "reset" }, timeoutMs),
  };

  const close = () => {
    closed = true;
    for (const w of readyWaiters) {
      clearTimeout(w.timer);
      w.reject(new Error("HTTP harness closed"));
    }
    readyWaiters.clear();
    if (cmdWaiter) {
      clearTimeout(cmdWaiter.timer);
      if (!cmdWaiter.res.writableEnded) {
        cmdWaiter.res.writeHead(204);
        cmdWaiter.res.end();
      }
      cmdWaiter = null;
    }
    for (const [id, p] of inFlight) {
      clearTimeout(p.timer);
      p.reject(new Error(`HTTP harness closed while command #${id} was in flight`));
    }
    inFlight.clear();
    return new Promise((resolve) => {
      server.closeAllConnections?.();
      server.close(() => resolve());
    });
  };

  return { server, host, port, baseUrl, url, iosBridge, close };
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const harness = await startHttpHarness();
  console.log(`interop http harness listening on ${harness.url} (${harness.host}:${harness.port})`);
  const shutdown = async () => {
    await harness.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
