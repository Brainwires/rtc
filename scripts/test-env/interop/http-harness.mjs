// Zero-dependency HTTP harness serving the interop page and peer.js on http://127.0.0.1:<port>
// (accessed as http://localhost:<port>/index.html, a W3C Secure Context on macOS Safari, iOS
// Simulator Safari, Windows Edge, Android, and Linux browsers).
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

/**
 * Starts the local HTTP harness on 127.0.0.1:<port> (default port 0 = ephemeral).
 * Returns `{ server, port, baseUrl, url, close }`.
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

  const server = http.createServer((req, res) => {
    const pathname = new URL(req.url || "/", "http://localhost").pathname;
    if (pathname === "/" || pathname === "/index.html") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(INDEX_HTML);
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

  const close = () =>
    new Promise((resolve) => {
      server.closeAllConnections?.();
      server.close(() => resolve());
    });

  return { server, host, port, baseUrl, url, close };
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
