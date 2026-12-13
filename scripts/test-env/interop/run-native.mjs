#!/usr/bin/env node
// Cross-platform native runner for browser-matrix.spec.mjs on macOS, Windows, and Linux/Android.
//
// Builds (unless --skip-build / RTC_INTEROP_SKIP_BUILD=1) and starts `examples/interop-peer`
// and `examples/turn-server` on loopback, runs Playwright for the requested `--target` project,
// and generates `interop-results.json`, `interop-summary.json`, `interop-matrix.md`, and
// `interop-gate.txt` in `target/test-env/` (matching the Linux Docker shard layout).
import { createWriteStream, existsSync, mkdirSync, writeFileSync } from "node:fs";
import net from "node:net";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { WEBDRIVER_TARGETS } from "./wd-client.mjs";
import { startHttpHarness } from "./http-harness.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "../../..");
const EXE = process.platform === "win32" ? ".exe" : "";

function parseArgs(argv) {
  const opts = {
    target: process.env.RTC_INTEROP_TARGET || "",
    artifactsDir: process.env.RTC_TESTENV_ARTIFACTS_DIR || path.join(REPO_ROOT, "target", "test-env"),
    skipBuild: process.env.RTC_INTEROP_SKIP_BUILD === "1",
    wsPort: Number(process.env.RTC_INTEROP_WS_PORT || 8080),
    turnPort: Number(process.env.RTC_INTEROP_TURN_PORT || 3482),
    smokeOnly: false,
    extra: [],
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--target" && argv[i + 1]) opts.target = argv[++i];
    else if (a === "--artifacts-dir" && argv[i + 1]) opts.artifactsDir = path.resolve(argv[++i]);
    else if (a === "--skip-build") opts.skipBuild = true;
    else if (a === "--ws-port" && argv[i + 1]) opts.wsPort = Number(argv[++i]);
    else if (a === "--turn-port" && argv[i + 1]) opts.turnPort = Number(argv[++i]);
    else if (a === "--smoke-only") opts.smokeOnly = true;
    else if (a === "--") {
      opts.extra.push(...argv.slice(i + 1));
      break;
    } else {
      opts.extra.push(a);
    }
  }
  return opts;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function probeTcp(host, port, timeoutMs = 500) {
  return new Promise((resolve) => {
    const sock = net.createConnection({ host, port });
    const done = (ok) => {
      sock.destroy();
      resolve(ok);
    };
    sock.setTimeout(timeoutMs, () => done(false));
    sock.once("connect", () => done(true));
    sock.once("error", () => done(false));
  });
}

async function waitForPort(host, port, proc, label, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`${label} exited early with code ${proc.exitCode}`);
    }
    if (await probeTcp(host, port)) return;
    await sleep(150);
  }
  throw new Error(`Timed out waiting for ${label} on ${host}:${port}`);
}

async function stopChild(proc) {
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) return;
  const exited = new Promise((resolve) => proc.once("exit", resolve));
  try {
    proc.kill("SIGTERM");
  } catch {}
  await Promise.race([exited, sleep(4000)]);
  if (proc.exitCode === null && proc.signalCode === null) {
    try {
      proc.kill("SIGKILL");
    } catch {}
    await Promise.race([exited, sleep(1000)]);
  }
}

function runSync(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, { stdio: "inherit", ...opts });
  if (res.error) throw res.error;
  return res.status ?? 1;
}

function runCapture(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, { encoding: "utf8", ...opts });
  if (res.error) throw res.error;
  return { status: res.status ?? 1, stdout: res.stdout || "", stderr: res.stderr || "" };
}

function spawnLogged(bin, args, logPath, env) {
  const log = createWriteStream(logPath, { flags: "w" });
  const proc = spawn(bin, args, { stdio: ["ignore", "pipe", "pipe"], env });
  proc.stdout.pipe(log);
  proc.stderr.pipe(log);
  return { proc, log };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!opts.target && !opts.smokeOnly) {
    console.error("Usage: node run-native.mjs --target <safari-macos|safari-ios|edge-windows|...> [--skip-build] [--artifacts-dir DIR]");
    process.exit(2);
  }
  const target = opts.target || "smoke";

  mkdirSync(opts.artifactsDir, { recursive: true });
  const targetDir = process.env.CARGO_TARGET_DIR || path.join(REPO_ROOT, "target");
  const examplesDir = path.join(targetDir, "debug", "examples");
  const peerBin = path.join(examplesDir, `interop-peer${EXE}`);
  const turnBin = path.join(examplesDir, `turn-server${EXE}`);

  if (!opts.skipBuild) {
    console.log("Building examples/interop-peer and examples/turn-server...");
    const rc = runSync("cargo", ["build", "--example", "interop-peer", "--example", "turn-server"], {
      cwd: REPO_ROOT,
      env: process.env,
    });
    if (rc !== 0) process.exit(rc);
  }
  if (!existsSync(peerBin)) throw new Error(`Missing interop-peer binary: ${peerBin}`);
  if (!existsSync(turnBin)) throw new Error(`Missing turn-server binary: ${turnBin}`);

  const peerLog = path.join(opts.artifactsDir, `interop-peer-${target}.log`);
  const turnLog = path.join(opts.artifactsDir, `rtci-turn-${target}.log`);

  const peer = spawnLogged(
    peerBin,
    ["--listen", `127.0.0.1:${opts.wsPort}`, "--ice-ip", "127.0.0.1"],
    peerLog,
    { ...process.env, RUST_LOG: process.env.RUST_LOG || "info" },
  );
  const turn = spawnLogged(
    turnBin,
    [
      "--listening-ip", "127.0.0.1",
      "--relay-ip", "127.0.0.1",
      "--listening-port", String(opts.turnPort),
      "--no-tls",
      "--realm", "rtc.test",
      "--user", "test:test",
      "--allowed-peer-ip", "127.0.0.0/8",
      "--min-port", "45000",
      "--max-port", "49151",
    ],
    turnLog,
    { ...process.env, RUST_LOG: process.env.RUST_LOG || "info" },
  );

  const cleanup = async () => {
    await Promise.all([stopChild(peer.proc), stopChild(turn.proc)]);
    peer.log.end();
    turn.log.end();
  };
  const onSignal = async (sig) => {
    await cleanup();
    process.exit(sig === "SIGINT" ? 130 : 143);
  };
  process.once("SIGINT", () => { onSignal("SIGINT"); });
  process.once("SIGTERM", () => { onSignal("SIGTERM"); });

  let exitCode = 0;
  try {
    await waitForPort("127.0.0.1", opts.wsPort, peer.proc, "interop-peer");
    await waitForPort("127.0.0.1", opts.turnPort, turn.proc, "turn-server");
    console.log(`interop-peer (127.0.0.1:${opts.wsPort}) and turn-server (127.0.0.1:${opts.turnPort}) are ready`);

    if (opts.smokeOnly) {
      const harness = await startHttpHarness();
      try {
        const idx = await fetch(harness.url);
        const js = await fetch(`${harness.baseUrl}/peer.js`);
        if (!idx.ok || !js.ok) {
          throw new Error(`HTTP harness check failed: /index.html=${idx.status}, /peer.js=${js.status}`);
        }
        const idxBody = await idx.text();
        if (!idxBody.includes('id="unlock"') || !idxBody.includes("/peer.js")) {
          throw new Error("HTTP harness /index.html missing #unlock button or /peer.js script");
        }
        console.log(`smoke check passed: ${harness.url} + interop-peer + turn-server`);
      } finally {
        await harness.close();
      }
      return;
    }

    const resultsJson = path.join(opts.artifactsDir, "interop-results.json");
    const summaryJson = path.join(opts.artifactsDir, "interop-summary.json");
    const matrixMd = path.join(opts.artifactsDir, "interop-matrix.md");
    const gateTxt = path.join(opts.artifactsDir, "interop-gate.txt");

    const isWd = WEBDRIVER_TARGETS.has(target);
    const pwEnv = {
      ...process.env,
      RTC_INTEROP_WS: `ws://127.0.0.1:${opts.wsPort}`,
      RTC_TESTENV_RTCI_TURN_UDP: `127.0.0.1:${opts.turnPort}`,
      RTC_TESTENV_RTCI_TURN_TCP: `127.0.0.1:${opts.turnPort}`,
      RTC_TESTENV_TURN_USER: "test",
      RTC_TESTENV_TURN_PASS: "test",
      RTC_INTEROP_JSON: resultsJson,
      RTC_TESTENV_ARTIFACTS_DIR: opts.artifactsDir,
      ...(isWd ? { RTC_INTEROP_WORKERS: "1" } : {}),
    };

    const pwCli = path.join(HERE, "node_modules", "@playwright", "test", "cli.js");
    const pwArgs = [
      "test",
      "--config",
      "playwright.config.mjs",
      "--project",
      target,
      ...(isWd ? ["--workers=1"] : []),
      ...opts.extra,
    ];

    let pwRc = 0;
    if (existsSync(pwCli)) {
      pwRc = runSync(process.execPath, [pwCli, ...pwArgs], { cwd: HERE, env: pwEnv });
    } else {
      const npx = process.platform === "win32" ? "npx.cmd" : "npx";
      pwRc = runSync(npx, ["playwright", ...pwArgs], { cwd: HERE, env: pwEnv });
    }
    if (pwRc !== 0) exitCode = pwRc;

    if (existsSync(resultsJson)) {
      const mat = runCapture(process.execPath, [path.join(HERE, "matrix.mjs"), resultsJson, summaryJson], {
        cwd: HERE,
        env: pwEnv,
      });
      writeFileSync(matrixMd, mat.stdout, "utf8");
      process.stdout.write(mat.stdout);
      if (mat.stderr) process.stderr.write(mat.stderr);
      if (mat.status !== 0 && exitCode === 0) exitCode = mat.status;

      const gate = runCapture(process.execPath, [path.join(HERE, "gate.mjs"), summaryJson], {
        cwd: HERE,
        env: { ...pwEnv, RTC_INTEROP_BROWSERS: target, RTC_INTEROP_PEERS: "", RTC_INTEROP_SFUS: "" },
      });
      const gateOut = `${gate.stdout}${gate.stderr}`;
      writeFileSync(gateTxt, gateOut, "utf8");
      process.stdout.write(gateOut);
      if (gate.status !== 0) exitCode = gate.status;
    } else {
      console.error(`Playwright did not produce ${resultsJson}`);
      if (exitCode === 0) exitCode = 1;
    }
  } finally {
    await cleanup();
  }
  if (exitCode !== 0) process.exit(exitCode);
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
