// Zero-dependency W3C WebDriver client (Node built-in `fetch`) for native browser targets
// outside Playwright's bundled engines: macOS Safari, iOS Simulator Safari, and Android
// Chrome / Firefox.
import net from "node:net";
import os from "node:os";
import { execFileSync, spawn } from "node:child_process";

const W3C_ELEMENT_KEY = "element-6066-11e4-a52e-4f735466cecf";

export const WEBDRIVER_TARGETS = new Set([
  "safari-macos",
  "safari-ios",
  "chrome-android",
  "firefox-android",
]);

function log(msg) {
  process.stderr.write(`[wd-client ${new Date().toISOString()}] ${msg}\n`);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function execText(cmd, args, timeoutMs = 15_000) {
  try {
    return execFileSync(cmd, args, {
      encoding: "utf8",
      timeout: timeoutMs,
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  } catch {
    return "";
  }
}

function macOsVersion() {
  return execText("sw_vers", ["-productVersion"]) || os.release();
}

function androidOsVersion(serial) {
  const args = serial
    ? ["-s", serial, "shell", "getprop", "ro.build.version.release"]
    : ["shell", "getprop", "ro.build.version.release"];
  return execText("adb", args) || "unknown";
}

// Parses `com.apple.CoreSimulator.SimRuntime.iOS-18-2` -> "18.2".
function parseIosRuntimeVersion(runtimeKey) {
  const m = runtimeKey.match(/SimRuntime\.iOS-(\d+(?:-\d+)*)/);
  return m ? m[1].replace(/-/g, ".") : runtimeKey;
}

function compareVersionsDesc(a, b) {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const diff = (pb[i] || 0) - (pa[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function collectIosDevices(simctlArgs) {
  const raw = execFileSync("xcrun", simctlArgs, {
    encoding: "utf8",
    timeout: 30_000,
    stdio: ["ignore", "pipe", "pipe"],
  });
  const parsed = JSON.parse(raw);
  const devicesByRuntime = parsed.devices || {};
  const list = [];
  for (const [runtime, devices] of Object.entries(devicesByRuntime)) {
    if (!/SimRuntime\.iOS-/i.test(runtime)) continue;
    const iosVersion = parseIosRuntimeVersion(runtime);
    for (const dev of devices || []) {
      if (dev.isAvailable === false) continue;
      list.push({ ...dev, runtime, iosVersion });
    }
  }
  return list;
}

/**
 * Selects an available iPhone simulator via `xcrun simctl` without booting it.
 * Checks already-booted devices first (`simctl list devices booted -j`), honours
 * `RTC_INTEROP_IOS_UDID` when set, otherwise picks the newest available iPhone simulator.
 */
export function selectIosSimulator() {
  const forcedUdid = process.env.RTC_INTEROP_IOS_UDID;
  let chosen = null;

  log("safari-ios: checking already-booted simulators");
  try {
    const booted = collectIosDevices(["simctl", "list", "devices", "booted", "-j"]);
    if (forcedUdid) {
      chosen = booted.find((d) => d.udid === forcedUdid) || null;
    } else {
      const bootedIphones = booted.filter((d) => /iPhone/i.test(d.name));
      bootedIphones.sort((a, b) => compareVersionsDesc(a.iosVersion, b.iosVersion));
      chosen = bootedIphones[0] || booted[0] || null;
    }
    if (chosen) {
      log(`safari-ios: reusing booted simulator ${chosen.name} (${chosen.udid}, iOS ${chosen.iosVersion})`);
    }
  } catch (e) {
    log(`safari-ios: booted-device query failed (${e?.message || e}), falling back to available list`);
  }

  if (!chosen) {
    log("safari-ios: listing available simulators");
    const candidates = collectIosDevices(["simctl", "list", "devices", "available", "-j"]);
    if (forcedUdid) {
      chosen = candidates.find((d) => d.udid === forcedUdid);
      if (!chosen) {
        throw new Error(
          `RTC_INTEROP_IOS_UDID=${forcedUdid} not found among available iOS simulators ` +
            `(${candidates.map((d) => `${d.name} [${d.udid}]`).join(", ") || "none"})`,
        );
      }
    } else {
      const iphones = candidates.filter((d) => /iPhone/i.test(d.name));
      iphones.sort((a, b) => {
        if ((a.state === "Booted") !== (b.state === "Booted")) return a.state === "Booted" ? -1 : 1;
        const v = compareVersionsDesc(a.iosVersion, b.iosVersion);
        if (v !== 0) return v;
        return b.name.localeCompare(a.name);
      });
      chosen = iphones[0] || candidates[0] || null;
    }
  }

  if (!chosen) {
    throw new Error(
      "No available iPhone iOS Simulator found via `xcrun simctl list devices available -j`. " +
        "Install an iOS Simulator runtime in Xcode or set RTC_INTEROP_IOS_UDID.",
    );
  }
  return chosen;
}

/**
 * Selects and boots an available iPhone simulator via `xcrun simctl`, waiting up to 5 minutes
 * for `bootstatus -b` and `launchctl` readiness.
 */
export function bootIosSimulator() {
  const chosen = selectIosSimulator();

  if (chosen.state === "Booted") {
    const launchdOk = execText("xcrun", ["simctl", "spawn", chosen.udid, "launchctl", "print", "system"], 15_000);
    if (launchdOk.length > 0) {
      log(
        `safari-ios: simulator ${chosen.udid} already booted & responsive ` +
          `(launchctl output ${launchdOk.length} bytes); skipping bootstatus`,
      );
      return { udid: chosen.udid, name: chosen.name, iosVersion: chosen.iosVersion };
    }
  }

  if (chosen.state !== "Booted") {
    log(`safari-ios: booting ${chosen.name} (${chosen.udid}, iOS ${chosen.iosVersion})`);
    try {
      execFileSync("xcrun", ["simctl", "boot", chosen.udid], {
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 60_000,
      });
    } catch (e) {
      const msg = String(e?.stderr || e?.message || e);
      if (!/Unable to boot device in current state: Booted/i.test(msg)) throw e;
    }
  }

  log(`safari-ios: waiting for simctl bootstatus -b on ${chosen.udid}`);
  execFileSync("xcrun", ["simctl", "bootstatus", chosen.udid, "-b"], {
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 300_000,
  });

  // Verify launchd inside the simulator is responsive before handing off to Mobile Safari.
  log(`safari-ios: probing simulator launchctl readiness on ${chosen.udid}`);
  const launchdOk = execText("xcrun", ["simctl", "spawn", chosen.udid, "launchctl", "print", "system"], 15_000);
  log(`safari-ios: simulator ready (launchctl output ${launchdOk.length} bytes)`);

  return { udid: chosen.udid, name: chosen.name, iosVersion: chosen.iosVersion };
}

async function stopProcess(proc) {
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) return;
  const exited = new Promise((resolve) => proc.once("exit", resolve));
  try {
    proc.kill("SIGTERM");
  } catch {}
  await Promise.race([exited, sleep(3000)]);
  if (proc.exitCode === null && proc.signalCode === null) {
    try {
      proc.kill("SIGKILL");
    } catch {}
    await Promise.race([exited, sleep(1000)]);
  }
}

async function waitForDriver(baseUrl, proc, getLogs, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`WebDriver process exited early (code ${proc.exitCode}): ${getLogs()}`);
    }
    try {
      const res = await fetch(`${baseUrl}/status`, { signal: AbortSignal.timeout(3_000) });
      if (res.ok) return;
    } catch {}
    await sleep(100);
  }
  throw new Error(`Timed out waiting for WebDriver at ${baseUrl}/status: ${getLogs()}`);
}

async function wdFetch(baseUrl, method, path, body, timeoutMs = 15_000) {
  let res;
  try {
    res = await fetch(`${baseUrl}${path}`, {
      method,
      headers: body !== undefined ? { "Content-Type": "application/json; charset=utf-8" } : undefined,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    if (err?.name === "TimeoutError" || err?.name === "AbortError") {
      const te = new Error(`WebDriver ${method} ${path} timed out after ${timeoutMs}ms`);
      te.isTimeout = true;
      throw te;
    }
    throw err;
  }
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    throw new Error(`WebDriver ${method} ${path} returned non-JSON (${res.status}): ${text.slice(0, 300)}`);
  }
  if (!res.ok || (json.value && typeof json.value === "object" && json.value.error)) {
    const code = json.value?.error || `HTTP ${res.status}`;
    const msg = json.value?.message || text.slice(0, 300);
    const err = new Error(`WebDriver ${method} ${path} failed [${code}]: ${msg}`);
    err.wdError = code;
    throw err;
  }
  return json.value;
}

function driverConfigFor(target, port) {
  if (target === "safari-macos") {
    return {
      cmd: process.env.RTC_INTEROP_SAFARIDRIVER || "/usr/bin/safaridriver",
      args: ["-p", String(port)],
      capabilitiesList: [{ alwaysMatch: { browserName: "safari" } }],
      formatVersion: (caps) => {
        const bv = caps.browserVersion || caps.version || "unknown";
        return `Safari ${bv} (macOS ${macOsVersion()})`;
      },
      hint: "On macOS, run `sudo safaridriver --enable` once to authorize Remote Automation.",
    };
  }
  if (target === "safari-ios") {
    const sim = bootIosSimulator();
    return {
      cmd: process.env.RTC_INTEROP_SAFARIDRIVER || "/usr/bin/safaridriver",
      args: ["-p", String(port)],
      capabilitiesList: [
        {
          alwaysMatch: {
            browserName: "Safari",
            platformName: "iOS",
            "safari:useSimulator": true,
            "safari:deviceUDID": sim.udid,
          },
        },
        {
          alwaysMatch: {
            browserName: "Safari",
            platformName: "iOS",
            "safari:useSimulator": true,
            "safari:deviceName": sim.name,
          },
        },
      ],
      formatVersion: (caps) => {
        const bv = caps.browserVersion || caps.version || sim.iosVersion;
        return `Safari ${bv} (iOS ${sim.iosVersion} Simulator, ${sim.name})`;
      },
      hint:
        `Simulator ${sim.name} (${sim.udid}, iOS ${sim.iosVersion}) was booted. ` +
        "Ensure `sudo safaridriver --enable` has been run and Safari Simulator Remote Automation is permitted.",
    };
  }
  if (target === "chrome-android") {
    const serial = process.env.RTC_INTEROP_ANDROID_SERIAL || "";
    const chromeOpts = {
      androidPackage: process.env.RTC_INTEROP_ANDROID_CHROME_PACKAGE || "com.android.chrome",
      args: [
        "--autoplay-policy=no-user-gesture-required",
        "--disable-features=WebRtcHideLocalIpsWithMdns",
      ],
    };
    if (serial) chromeOpts.androidDeviceSerial = serial;
    return {
      cmd: process.env.RTC_INTEROP_CHROMEDRIVER || "chromedriver",
      args: [`--port=${port}`],
      capabilitiesList: [{ alwaysMatch: { browserName: "chrome", "goog:chromeOptions": chromeOpts } }],
      formatVersion: (caps) => {
        const bv = caps.browserVersion || caps.version || "unknown";
        return `Chrome ${bv} (Android ${androidOsVersion(serial)})`;
      },
      hint: "Ensure `chromedriver` matches the Android Chrome major version and `adb devices` shows an online device.",
    };
  }
  if (target === "firefox-android") {
    const serial = process.env.RTC_INTEROP_ANDROID_SERIAL || "";
    const firefoxOpts = {
      androidPackage: process.env.RTC_INTEROP_ANDROID_FIREFOX_PACKAGE || "org.mozilla.firefox",
      prefs: {
        "media.peerconnection.ice.obfuscate_host_addresses": false,
        "media.autoplay.default": 0,
        "media.autoplay.block-webaudio": false,
      },
    };
    if (serial) firefoxOpts.androidDeviceSerial = serial;
    return {
      cmd: process.env.RTC_INTEROP_GECKODRIVER || "geckodriver",
      args: ["--port", String(port)],
      capabilitiesList: [{ alwaysMatch: { browserName: "firefox", "moz:firefoxOptions": firefoxOpts } }],
      formatVersion: (caps) => {
        const bv = caps.browserVersion || caps.version || "unknown";
        return `Firefox ${bv} (Android ${androidOsVersion(serial)})`;
      },
      hint: "Ensure `geckodriver` is installed and `adb devices` shows an online Android device.",
    };
  }
  throw new Error(`Unsupported WebDriver target: ${target}`);
}

/**
 * Opens Mobile Safari inside a booted iOS Simulator using `xcrun simctl openurl` and drives
 * it over `http-harness.mjs`'s `/ios-bridge.html` long-poll HTTP RPC channel (bypassing
 * `safaridriver` Simulator remote-automation prompts that block headless CI runners).
 */
async function openIosSimulatorBridge(harness) {
  if (!harness?.iosBridge) {
    throw new Error("safari-ios requires an http-harness instance with iosBridge");
  }
  const sim = bootIosSimulator();
  const bridgeUrl = harness.iosBridge.url;

  const openUrl = () => {
    log(`safari-ios: opening ${bridgeUrl} on ${sim.name} (${sim.udid})`);
    execFileSync("xcrun", ["simctl", "openurl", sim.udid, bridgeUrl], {
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 45_000,
    });
  };

  openUrl();
  let ready;
  try {
    ready = await harness.iosBridge.waitForReady(25_000);
  } catch {
    log("safari-ios: first openurl did not check in within 25s; restarting Mobile Safari and retrying");
    execText("xcrun", ["simctl", "terminate", sim.udid, "com.apple.mobilesafari"], 10_000);
    await sleep(1500);
    openUrl();
    ready = await harness.iosBridge.waitForReady(45_000);
  }

  const ua = String(ready?.userAgent || "");
  const verMatch = ua.match(/Version\/([^\s]+)/);
  const safariVer = verMatch ? verMatch[1] : sim.iosVersion;
  const statedVersion = `Safari ${safariVer} (iOS ${sim.iosVersion} Simulator, ${sim.name})`;
  log(`safari-ios: Mobile Safari bridge ready — ${statedVersion} (UA: ${ua})`);

  const close = async () => {
    log(`safari-ios: terminating Mobile Safari on ${sim.udid}`);
    execText("xcrun", ["simctl", "terminate", sim.udid, "com.apple.mobilesafari"], 10_000);
  };

  return {
    target: "safari-ios",
    isHttpBridge: true,
    sessionId: sim.udid,
    capabilities: { userAgent: ua, platform: ready?.platform || "iOS", udid: sim.udid },
    version: () => statedVersion,
    resetPage: () => harness.iosBridge.resetPage(15_000),
    navigate: () => harness.iosBridge.resetPage(15_000),
    clickSelector: async () => {},
    executeAsync: (fn, arg) => harness.iosBridge.evalPage(fn, arg, 50_000),
    close,
    driverLogs: () => "",
  };
}

/**
 * Spawns the W3C WebDriver server for `target` (or opens the `simctl openurl` HTTP bridge
 * for `safari-ios`), opens a session, sets timeouts, and returns a unified handle.
 */
export async function openWebDriverSession(target, opts = {}) {
  if (target === "safari-ios") {
    return openIosSimulatorBridge(opts.harness);
  }
  const port = await findFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const cfg = driverConfigFor(target, port);

  let logs = "";
  log(`${target}: spawning ${cfg.cmd} ${cfg.args.join(" ")}`);
  const proc = spawn(cfg.cmd, cfg.args, { stdio: ["ignore", "pipe", "pipe"] });
  proc.stdout?.on("data", (chunk) => { logs += chunk.toString(); });
  proc.stderr?.on("data", (chunk) => { logs += chunk.toString(); });

  let sessionId = null;
  try {
    await waitForDriver(baseUrl, proc, () => logs);
    log(`${target}: driver listening on ${baseUrl}, creating session`);
    let created = null;
    let lastErr = null;
    for (let i = 0; i < cfg.capabilitiesList.length; i++) {
      const capabilities = cfg.capabilitiesList[i];
      try {
        log(`${target}: POST /session (attempt ${i + 1}/${cfg.capabilitiesList.length})`);
        created = await wdFetch(baseUrl, "POST", "/session", { capabilities }, 60_000);
        break;
      } catch (err) {
        lastErr = err;
        log(`${target}: POST /session attempt ${i + 1} failed: ${err?.message || err}`);
        // Do not burn another 60s retrying alternate capabilities if the driver hung/timed out.
        if (err?.isTimeout) break;
      }
    }
    if (!created) {
      throw new Error(
        `${lastErr?.message || "Failed to create WebDriver session"}\n${cfg.hint}\n` +
          `Driver logs: ${logs.trim() || "(empty)"}`,
      );
    }
    sessionId = created.sessionId;
    const capabilities = created.capabilities || {};
    const statedVersion = cfg.formatVersion(capabilities);
    log(`${target}: session ${sessionId} created — ${statedVersion}`);

    await wdFetch(
      baseUrl,
      "POST",
      `/session/${sessionId}/timeouts`,
      {
        script: opts.scriptTimeoutMs ?? 45_000,
        pageLoad: opts.pageLoadTimeoutMs ?? 30_000,
      },
      15_000,
    );

    if (target === "safari-macos") {
      // Keep the Safari window visible, foregrounded, and sized on headless macOS VMs so
      // timers and canvas.captureStream() are not background-throttled. Only activate Safari
      // AFTER safaridriver has created its session (pre-launching Safari blocks safaridriver).
      await wdFetch(
        baseUrl,
        "POST",
        `/session/${sessionId}/window/rect`,
        { x: 0, y: 0, width: 1280, height: 900 },
        15_000,
      ).catch((e) => log(`${target}: window/rect ignored (${e?.message || e})`));
      await wdFetch(baseUrl, "POST", `/session/${sessionId}/window/maximize`, {}, 15_000).catch((e) =>
        log(`${target}: window/maximize ignored (${e?.message || e})`),
      );
      execText("osascript", ["-e", 'tell application "Safari" to activate'], 5_000);
    }

    const navigate = (url) => wdFetch(baseUrl, "POST", `/session/${sessionId}/url`, { url }, 30_000);

    const clickSelector = async (selector) => {
      const elem = await wdFetch(
        baseUrl,
        "POST",
        `/session/${sessionId}/element`,
        { using: "css selector", value: selector },
        15_000,
      );
      const elemId = elem?.[W3C_ELEMENT_KEY] || elem?.ELEMENT;
      if (!elemId) throw new Error(`WebDriver element lookup returned no element ID for ${selector}`);
      await wdFetch(baseUrl, "POST", `/session/${sessionId}/element/${elemId}/click`, {}, 15_000);
    };

    const executeAsync = async (fn, arg) => {
      const script = `
        const __done = arguments[arguments.length - 1];
        const __hasArg = arguments.length > 1;
        const __arg = __hasArg ? arguments[0] : undefined;
        Promise.resolve()
          .then(() => (${fn.toString()})(__arg))
          .then(
            (value) => __done({ __wdOk: true, value }),
            (err) => __done({
              __wdOk: false,
              message: err && err.message ? err.message : String(err),
              stack: err && err.stack ? String(err.stack) : "",
            })
          );
      `;
      const args = arg === undefined ? [] : [arg];
      const out = await wdFetch(
        baseUrl,
        "POST",
        `/session/${sessionId}/execute/async`,
        { script, args },
        50_000,
      );
      if (out && typeof out === "object" && "__wdOk" in out) {
        if (out.__wdOk) return out.value;
        const err = new Error(out.message || "Browser script rejected");
        if (out.stack) err.stack = `${err.message}\n${out.stack}`;
        throw err;
      }
      return out;
    };

    const close = async () => {
      if (sessionId) {
        log(`${target}: closing session ${sessionId}`);
        try {
          await wdFetch(baseUrl, "DELETE", `/session/${sessionId}`, undefined, 10_000);
        } catch {}
        sessionId = null;
      }
      await stopProcess(proc);
    };

    return {
      target,
      sessionId,
      capabilities,
      version: () => statedVersion,
      navigate,
      clickSelector,
      executeAsync,
      close,
      driverLogs: () => logs,
    };
  } catch (err) {
    if (sessionId) {
      try {
        await wdFetch(baseUrl, "DELETE", `/session/${sessionId}`, undefined, 10_000);
      } catch {}
    }
    await stopProcess(proc);
    throw err;
  }
}
