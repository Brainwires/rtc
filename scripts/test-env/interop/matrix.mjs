// Turns Playwright's JSON report into the interop matrix: Markdown on stdout (one row per test,
// one column per browser or peer; an n/a shows its kind and reason, a failure the first line of its
// error) and, when a second path is given, interop-summary.json for gate.mjs:
//
//   node matrix.mjs results.json [interop-summary.json]
//
// Summary cells: { test, file, browser, status, reason?, cite?, detail?, negotiated?,
// browserVersion? } with status "pass",
// "fail", "na-browser", "na-env", "na-peer", "na-uncited" (skipped without a cited na.mjs reason) or
// "missing" (the browser ran tests from that file but not this one).
import { readFileSync, writeFileSync } from "node:fs";
import { NA_PATTERN } from "./na-pattern.mjs";

const report = JSON.parse(readFileSync(process.argv[2], "utf8"));
const cells = [];
const walk = (suite, file) => {
  for (const spec of suite.specs || []) {
    for (const t of spec.tests || []) {
      const res = t.results[t.results.length - 1] || {};
      const cell = { test: spec.title, file: spec.file || file, browser: t.projectName };
      const notes = [...(t.annotations || []), ...(res.annotations || [])];
      const version = notes.find((a) => a.type === "browser-version");
      if (version && version.description) cell.browserVersion = version.description;
      if (t.status === "skipped" || res.status === "skipped") {
        const why = notes.find((a) => a.type === "skip")?.description || "";
        const m = why.match(NA_PATTERN);
        if (m) Object.assign(cell, { status: `na-${m[1]}`, reason: m[2], cite: m[3] });
        else Object.assign(cell, { status: "na-uncited", detail: why || "skipped without a reason" });
      } else if (res.status === "passed" && (t.status === "expected" || t.status === undefined)) {
        cell.status = "pass";
        // A cell that passed on its second attempt after a known browser defect
        // (common.mjs unlessOffFormat) says so in its cell.
        const defect = notes.find((a) => a.type === "known-browser-defect");
        if (defect) cell.detail = defect.description;
        // What a DTLS cell negotiated (webrtc.spec.mjs / browser-matrix.spec.mjs): the DTLS
        // version and key exchange group from rtci's stats, and the browser's build.
        const negotiated = notes.find((a) => a.type === "negotiated");
        if (negotiated) cell.negotiated = negotiated.description;
      } else if (t.status === "expected" && res.status === "failed") {
        // test.fail(): an expected failure, a known gap with its verdict ("engine-gap: <reason>
        // [<citation>]"). Once it passes, Playwright reports it unexpected, and the gate fails
        // until the annotation is taken out.
        const why = notes.find((a) => a.type === "fail")?.description || "";
        const m = why.match(/^engine-gap: (.+) \[(.+)\]$/s);
        Object.assign(cell, m ? { status: "xfail", reason: m[1], cite: m[2] } : { status: "fail", detail: `expected failure without a cited reason: ${why}` });
      } else {
        const first = (res.error?.message || res.status || t.status || "").split("\n")[0];
        Object.assign(cell, { status: "fail", detail: first.slice(0, 300) });
      }
      cells.push(cell);
    }
  }
  for (const s of suite.suites || []) walk(s, s.file || file);
};
for (const s of report.suites || []) walk(s, s.file || s.title);

// A browser that ran a file but has no cell for one of its tests: missing.
const browsersByFile = new Map();
const testsByFile = new Map();
for (const c of cells) {
  if (!browsersByFile.has(c.file)) browsersByFile.set(c.file, new Set());
  if (!testsByFile.has(c.file)) testsByFile.set(c.file, new Set());
  browsersByFile.get(c.file).add(c.browser);
  testsByFile.get(c.file).add(c.test);
}
for (const [file, tests] of testsByFile) {
  for (const test of tests) {
    for (const browser of browsersByFile.get(file)) {
      if (!cells.some((c) => c.file === file && c.test === test && c.browser === browser)) {
        cells.push({ test, file, browser, status: "missing" });
      }
    }
  }
}

// Collect stated browser versions per browser column. Prefer the richer version string from
// browser-matrix.spec.mjs (which includes OS/platform) when a browser ran both suites.
const browserVersions = {};
for (const c of cells) {
  if (/browser-matrix\.spec\.mjs$/.test(c.file || "") && c.browserVersion && !browserVersions[c.browser]) {
    browserVersions[c.browser] = c.browserVersion;
  }
}
for (const c of cells) {
  if (c.browserVersion && !browserVersions[c.browser]) {
    browserVersions[c.browser] = c.browserVersion;
  }
}

if (process.argv[3]) {
  const counts = {};
  for (const c of cells) counts[c.status] = (counts[c.status] || 0) + 1;
  writeFileSync(process.argv[3], JSON.stringify({ counts, browserVersions, cells }, null, 2));
}

const escapeMd = (s) => String(s).replace(/\|/g, "/").replace(/\n/g, " ");

if (Object.keys(browserVersions).length) {
  console.log("### Browser versions\n");
  console.log("| browser | version |");
  console.log("|---|---|");
  for (const [b, v] of Object.entries(browserVersions)) {
    console.log(`| ${escapeMd(b)} | ${escapeMd(v)} |`);
  }
}

// One table per set of columns: cross-platform browser matrix first, then the Linux browser
// specs, then non-browser peers, then external SFUs.
const text = (c) =>
  (c.status === "pass"
    ? c.detail
      ? `pass after a retry (${c.detail})`
      : c.negotiated
        ? `pass (${c.negotiated})`
        : "pass"
    : (c.status.startsWith("na-") && c.status !== "na-uncited") || c.status === "xfail"
      ? `${c.status} (${c.reason})`
      : `${c.status.toUpperCase()}: ${c.detail || ""}`
  ).replace(/\|/g, "/").replace(/\n/g, " ").slice(0, 160);
const groups = new Map();
for (const c of cells) {
  const g = /browser-matrix\.spec\.mjs$/.test(c.file || "")
    ? "matrix"
    : /peers\.spec\.mjs$/.test(c.file || "")
      ? "peers"
      : /sfu-servers\.spec\.mjs$/.test(c.file || "")
        ? "sfus"
        : "browsers";
  if (!groups.has(g)) groups.set(g, []);
  groups.get(g).push(c);
}
const groupTitle = {
  matrix: "Cross-platform browsers",
  browsers: "Browsers",
  peers: "Peers",
  sfus: "External SFUs",
};
const groupOrder = ["matrix", "browsers", "peers", "sfus"];
const orderedKeys = [...groupOrder.filter((k) => groups.has(k)), ...[...groups.keys()].filter((k) => !groupOrder.includes(k))];
for (const g of orderedKeys) {
  const group = groups.get(g);
  const cols = [...new Set(group.map((c) => c.browser))];
  const rows = new Map();
  for (const c of group) {
    if (!rows.has(c.test)) rows.set(c.test, {});
    rows.get(c.test)[c.browser] = text(c);
  }
  if (groups.size > 1 || g === "matrix") console.log(`\n### ${groupTitle[g] || g}\n`);
  console.log(`| test | ${cols.join(" | ")} |`);
  console.log(`|---|${cols.map(() => "---").join("|")}|`);
  for (const [title, r] of rows) console.log(`| ${title} | ${cols.map((c) => r[c] || "-").join(" | ")} |`);
}
// The negotiated DTLS version and key exchange group per browser build (issues #105, #106).
const negotiatedCells = cells.filter((c) => c.negotiated);
if (negotiatedCells.length) {
  console.log("\n### DTLS version and key exchange group (rtci's tlsGroup)\n");
  console.log("| browser | build | test | negotiated |");
  console.log("|---|---|---|---|");
  for (const c of negotiatedCells) {
    console.log(`| ${c.browser} | ${escapeMd(c.browserVersion || browserVersions[c.browser] || "-")} | ${c.test} | ${c.negotiated} |`);
  }
}
const n = (pred) => cells.filter(pred).length;
const cited = ["pass", "na-browser", "na-env", "na-peer", "xfail"];
console.log(
  `\n${n((c) => c.status === "pass")} pass, ${n((c) => !cited.includes(c.status))} fail, ` +
    `${n((c) => c.status === "na-browser")} not applicable (browser), ${n((c) => c.status === "na-peer")} not applicable (peer), ` +
    `${n((c) => c.status === "na-env")} not tested (environment), ${n((c) => c.status === "xfail")} known gaps (expected failures)`,
);
