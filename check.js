#!/usr/bin/env node

"use strict";

const PATCHED_VERSION = [1, 3, 0];
const DEFAULT_TIMEOUT_MS = 7_500;

const ANSI = {
  reset: "\u001b[0m",
  bold: "\u001b[1m",
  dim: "\u001b[2m",
  cyan: "\u001b[38;2;56;189;248m",
  red: "\u001b[38;2;255;77;77m",
  green: "\u001b[38;2;53;208;122m",
  amber: "\u001b[38;2;245;183;65m",
  gray: "\u001b[38;2;143;154;173m",
};

function paint(text, color, enabled) {
  return enabled ? `${ANSI[color] || ""}${text}${ANSI.reset}` : text;
}

function usage() {
  return `
EXPOSECHECK — defensive Langflow self-exposure checker

Usage:
  node check.js http://localhost:7860
  node check.js https://ai-server.example.com --json
  node check.js --demo exposed
  node check.js --demo patched

Only run against servers you own or are authorized to test.
This tool sends a normal GET plus an empty JSON object to the validation
endpoint. It never submits code, executes a payload, or scans target lists.
`.trim();
}

function normalizeBaseUrl(input) {
  let value = String(input || "").trim();
  if (!value) throw new Error("A server URL is required.");
  if (/^[a-z][a-z0-9+.-]*:/i.test(value) && !/^https?:\/\//i.test(value)) {
    throw new Error("Only HTTP and HTTPS URLs are supported.");
  }
  if (!/^https?:\/\//i.test(value)) value = `http://${value}`;

  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("Enter a valid HTTP or HTTPS URL.");
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("Only HTTP and HTTPS URLs are supported.");
  }
  if (url.username || url.password) {
    throw new Error("Do not put credentials in the URL. Test the unauthenticated surface only.");
  }
  if (url.search || url.hash) {
    throw new Error("Use a base URL without a query string or fragment.");
  }

  url.pathname = url.pathname.replace(/\/+$/, "") || "/";
  return url;
}

function endpointUrl(baseUrl, endpoint) {
  const base = new URL(baseUrl.toString());
  base.pathname = `${base.pathname.replace(/\/+$/, "")}/${endpoint.replace(/^\/+/, "")}`;
  return base;
}

async function request(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs || DEFAULT_TIMEOUT_MS);

  try {
    return await fetch(url, {
      method: options.method || "GET",
      headers: {
        Accept: "application/json, text/plain;q=0.9, */*;q=0.1",
        "User-Agent": "exposecheck/1.0 defensive-self-check",
        ...(options.headers || {}),
      },
      body: options.body,
      redirect: "manual",
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

async function readLimited(response, maxBytes = 65_536) {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let output = "";
  let total = 0;

  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      output += decoder.decode(value, { stream: true });
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  return output + decoder.decode();
}

function parseVersion(raw) {
  if (!raw) return null;
  let candidates = [];

  try {
    const data = JSON.parse(raw);
    if (typeof data === "string") candidates.push(data);
    if (data && typeof data === "object") {
      for (const key of ["version", "langflow_version", "package_version", "release"]) {
        if (typeof data[key] === "string") candidates.push(data[key]);
      }
      candidates.push(JSON.stringify(data));
    }
  } catch {
    candidates.push(raw);
  }

  for (const candidate of candidates) {
    const match = String(candidate).match(
      /(?:^|[^0-9])(\d+)\.(\d+)\.(\d+)((?:-?(?:alpha|beta|rc|a|b)[0-9A-Za-z.-]*)|(?:-[0-9A-Za-z.-]+)|(?:\+[0-9A-Za-z.-]+))?/i,
    );
    if (match) {
      return {
        raw: match[0].replace(/^[^0-9]+/, ""),
        parts: [Number(match[1]), Number(match[2]), Number(match[3])],
        prerelease: Boolean(match[4] && !match[4].startsWith("+")),
      };
    }
  }
  return null;
}

function compareVersion(version, minimum = PATCHED_VERSION) {
  for (let i = 0; i < 3; i += 1) {
    if (version.parts[i] > minimum[i]) return 1;
    if (version.parts[i] < minimum[i]) return -1;
  }
  return version.prerelease ? -1 : 0;
}

function classifyHost(url) {
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const localNames = ["localhost", "0.0.0.0", "::1"];

  if (
    localNames.includes(host) ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".test")
  ) {
    return { scope: "local", verdict: "LOCAL", detail: "Loopback or local-only hostname (based on the URL)." };
  }

  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const octets = ipv4.slice(1).map(Number);
    const [a, b] = octets;
    const valid = octets.every((part) => part >= 0 && part <= 255);
    if (!valid) return { scope: "unknown", verdict: "UNKNOWN", detail: "The host does not look like a valid IP address." };

    const privateIp =
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127);
    return privateIp
      ? { scope: "private", verdict: "PRIVATE", detail: "Private, loopback, link-local, or carrier-grade NAT address." }
      : { scope: "public", verdict: "PUBLIC", detail: "Public IP address. Confirm it really needs direct internet access." };
  }

  if (host.includes(":")) {
    const privateIpv6 = host === "::1" || /^f[cd][0-9a-f]{2}:/i.test(host) || /^fe[89ab][0-9a-f]:/i.test(host);
    return privateIpv6
      ? { scope: "private", verdict: "PRIVATE", detail: "Private, loopback, or link-local IPv6 address." }
      : { scope: "public", verdict: "PUBLIC", detail: "Public IPv6 address. Confirm it really needs direct internet access." };
  }

  if (!host.includes(".")) {
    return { scope: "local", verdict: "LOCAL", detail: "Single-label hostname; likely local, but DNS was not resolved." };
  }

  return {
    scope: "public",
    verdict: "PUBLIC HOSTNAME",
    detail: "This looks publicly addressable. This is a URL-only hint; no DNS lookup was performed.",
  };
}

async function checkReachability(baseUrl) {
  try {
    const response = await request(baseUrl);
    await response.body?.cancel().catch(() => {});
    return {
      key: "reachable",
      label: "Server reachable",
      endpoint: baseUrl.toString(),
      state: "pass",
      verdict: `YES · HTTP ${response.status}`,
      detail: "The server returned an HTTP response.",
      status: response.status,
    };
  } catch (error) {
    return {
      key: "reachable",
      label: "Server reachable",
      endpoint: baseUrl.toString(),
      state: "warn",
      verdict: "NO RESPONSE",
      detail: error.name === "AbortError" ? "The request timed out." : `Connection failed: ${error.message}`,
    };
  }
}

async function checkAuth(baseUrl) {
  const url = endpointUrl(baseUrl, "/api/v1/validate/code");
  try {
    const response = await request(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    const status = response.status;
    const location = response.headers.get("location");
    await response.body?.cancel().catch(() => {});

    if (status === 401 || status === 403) {
      return {
        key: "auth",
        label: "Dangerous endpoint auth",
        endpoint: "/api/v1/validate/code",
        state: "pass",
        verdict: `PROTECTED · HTTP ${status}`,
        detail: "The endpoint rejected an unauthenticated empty request.",
        exposure: "protected",
        status,
      };
    }

    if ((status >= 200 && status < 300) || status === 400 || status === 422) {
      return {
        key: "auth",
        label: "Dangerous endpoint auth",
        endpoint: "/api/v1/validate/code",
        state: "fail",
        verdict: `NO AUTH CHALLENGE · HTTP ${status}`,
        detail:
          status === 400 || status === 422
            ? "The empty body reached application validation without an auth challenge. No code was sent."
            : "The endpoint accepted an unauthenticated empty request. No code was sent.",
        exposure: "open",
        status,
      };
    }

    if (status >= 300 && status < 400) {
      return {
        key: "auth",
        label: "Dangerous endpoint auth",
        endpoint: "/api/v1/validate/code",
        state: "warn",
        verdict: `REDIRECTED · HTTP ${status}`,
        detail: location ? `Redirected to ${location}; verify auth manually.` : "Redirected; verify auth manually.",
        exposure: "unknown",
        status,
      };
    }

    return {
      key: "auth",
      label: "Dangerous endpoint auth",
      endpoint: "/api/v1/validate/code",
      state: "warn",
      verdict: `INCONCLUSIVE · HTTP ${status}`,
      detail: status === 404 ? "The endpoint was not found." : "The response did not prove whether authentication is enforced.",
      exposure: "unknown",
      status,
    };
  } catch (error) {
    return {
      key: "auth",
      label: "Dangerous endpoint auth",
      endpoint: "/api/v1/validate/code",
      state: "warn",
      verdict: "INCONCLUSIVE",
      detail: error.name === "AbortError" ? "The request timed out." : `Request failed: ${error.message}`,
      exposure: "unknown",
    };
  }
}

async function checkVersion(baseUrl) {
  const url = endpointUrl(baseUrl, "/api/v1/version");
  try {
    const response = await request(url);
    const raw = await readLimited(response);
    const version = parseVersion(raw);

    if (!response.ok || !version) {
      return {
        key: "version",
        label: "Langflow version",
        endpoint: "/api/v1/version",
        state: "warn",
        verdict: response.ok ? "NOT DETECTED" : `UNKNOWN · HTTP ${response.status}`,
        detail: "Could not confirm a Langflow version. Verify it on the server.",
        versionStatus: "unknown",
        status: response.status,
      };
    }

    const comparison = compareVersion(version);
    if (comparison >= 0) {
      return {
        key: "version",
        label: "Langflow version",
        endpoint: "/api/v1/version",
        state: "pass",
        verdict: `v${version.raw} · PATCHED`,
        detail: "Meets the 1.3.0+ patched-version threshold for CVE-2025-3248.",
        version: version.raw,
        versionStatus: "patched",
        status: response.status,
      };
    }

    return {
      key: "version",
      label: "Langflow version",
      endpoint: "/api/v1/version",
      state: "fail",
      verdict: `v${version.raw} · VULNERABLE`,
      detail: "Older than 1.3.0. Upgrade even if another control currently blocks access.",
      version: version.raw,
      versionStatus: "vulnerable",
      status: response.status,
    };
  } catch (error) {
    return {
      key: "version",
      label: "Langflow version",
      endpoint: "/api/v1/version",
      state: "warn",
      verdict: "NOT DETECTED",
      detail: error.name === "AbortError" ? "The request timed out." : `Request failed: ${error.message}`,
      versionStatus: "unknown",
    };
  }
}

function publicExposureCheck(baseUrl) {
  const result = classifyHost(baseUrl);
  return {
    key: "scope",
    label: "Network exposure hint",
    endpoint: baseUrl.hostname,
    state: result.scope === "public" ? "info" : "pass",
    verdict: result.verdict,
    detail: result.detail,
    scope: result.scope,
  };
}

function overallVerdict(checks) {
  const reachable = checks.find((check) => check.key === "reachable");
  const auth = checks.find((check) => check.key === "auth");
  const version = checks.find((check) => check.key === "version");

  if (reachable?.state === "pass" && auth?.exposure === "open") {
    return {
      verdict: "EXPOSED",
      state: "fail",
      summary: "The validation endpoint answered without authentication.",
      exitCode: 1,
    };
  }

  if (reachable?.state === "pass" && auth?.exposure === "protected" && version?.versionStatus === "patched") {
    return {
      verdict: "PATCHED FOR CVE-2025-3248",
      state: "pass",
      summary: "This narrow check found authentication required and Langflow 1.3.0+. This is not a general server-safety verdict.",
      exitCode: 0,
    };
  }

  return {
    verdict: "NEEDS ATTENTION",
    state: "warn",
    summary: "One or more checks were vulnerable, unavailable, or inconclusive.",
    exitCode: 2,
  };
}

function demoResult(mode) {
  const exposed = mode === "exposed";
  const target = new URL(exposed ? "http://127.0.0.1:7860/" : "http://127.0.0.1:7861/");
  const checks = [
    {
      key: "reachable",
      label: "Server reachable",
      endpoint: target.toString(),
      state: "pass",
      verdict: "YES · HTTP 200",
      detail: "Local demo fixture returned an HTTP response.",
      status: 200,
    },
    exposed
      ? {
          key: "auth",
          label: "Dangerous endpoint auth",
          endpoint: "/api/v1/validate/code",
          state: "fail",
          verdict: "NO AUTH CHALLENGE · HTTP 422",
          detail: "The empty body reached application validation without an auth challenge. No code was sent.",
          exposure: "open",
          status: 422,
        }
      : {
          key: "auth",
          label: "Dangerous endpoint auth",
          endpoint: "/api/v1/validate/code",
          state: "pass",
          verdict: "PROTECTED · HTTP 401",
          detail: "The endpoint rejected an unauthenticated empty request.",
          exposure: "protected",
          status: 401,
        },
    exposed
      ? {
          key: "version",
          label: "Langflow version",
          endpoint: "/api/v1/version",
          state: "fail",
          verdict: "v1.2.0 · VULNERABLE",
          detail: "Older than 1.3.0. Upgrade even if another control currently blocks access.",
          version: "1.2.0",
          versionStatus: "vulnerable",
          status: 200,
        }
      : {
          key: "version",
          label: "Langflow version",
          endpoint: "/api/v1/version",
          state: "pass",
          verdict: "v1.3.0 · PATCHED",
          detail: "Meets the 1.3.0+ patched-version threshold for CVE-2025-3248.",
          version: "1.3.0",
          versionStatus: "patched",
          status: 200,
        },
    {
      key: "scope",
      label: "Network exposure hint",
      endpoint: "127.0.0.1",
      state: "pass",
      verdict: "PRIVATE",
      detail: "Private, loopback, link-local, or carrier-grade NAT address.",
      scope: "private",
    },
  ];

  return { target: target.toString(), demo: true, checks, overall: overallVerdict(checks) };
}

async function runChecks(input) {
  const baseUrl = normalizeBaseUrl(input);
  const [reachable, auth, version] = await Promise.all([
    checkReachability(baseUrl),
    checkAuth(baseUrl),
    checkVersion(baseUrl),
  ]);
  const checks = [reachable, auth, version, publicExposureCheck(baseUrl)];
  return { target: baseUrl.toString(), demo: false, checks, overall: overallVerdict(checks) };
}

function printResult(result) {
  const colors = process.stdout.isTTY && !process.env.NO_COLOR;
  const colorForState = { pass: "green", fail: "red", warn: "amber", info: "cyan" };
  const symbolForState = { pass: "✓", fail: "!", warn: "?", info: "i" };
  const overallColor = colorForState[result.overall.state];

  console.log();
  console.log(paint("EXPOSECHECK", "cyan", colors) + paint("  /  DEFENSIVE SELF-CHECK", "gray", colors));
  console.log(paint("Only run against servers you own or are authorized to test.", "amber", colors));
  console.log();
  console.log(paint(result.overall.verdict, overallColor, colors) + `  ${result.overall.summary}`);
  console.log(paint(result.target, "gray", colors) + (result.demo ? paint("  [LOCAL DEMO]", "cyan", colors) : ""));
  console.log();

  for (const check of result.checks) {
    const color = colorForState[check.state];
    const symbol = symbolForState[check.state];
    console.log(`${paint(symbol, color, colors)} ${check.label.padEnd(25)} ${paint(check.verdict, color, colors)}`);
    console.log(`  ${paint(check.endpoint, "gray", colors)}  ${paint(check.detail, "dim", colors)}`);
  }

  console.log();
  console.log(paint("FIX", "cyan", colors) + "  Upgrade Langflow to 1.3.0+, put it behind authentication, and take it off the public internet.");
  console.log(paint("NON-EXPLOIT PROBE", "gray", colors) + "  Sent an empty JSON object only. No code or exploit payload was sent.");
  console.log();
}

function parseArgs(argv) {
  const args = [...argv];
  const json = args.includes("--json");
  const help = args.includes("--help") || args.includes("-h");
  const demoInline = args.find((arg) => arg.startsWith("--demo="));
  const demoIndex = args.indexOf("--demo");
  const demo = demoInline ? demoInline.split("=")[1] : demoIndex >= 0 ? args[demoIndex + 1] : null;
  const unknownOptions = args.filter(
    (arg) => arg.startsWith("-") && !["--json", "--help", "-h", "--demo"].includes(arg) && !arg.startsWith("--demo="),
  );
  const targets = args.filter((arg, index) => {
    if (arg.startsWith("-")) return false;
    if (demoIndex >= 0 && index === demoIndex + 1) return false;
    return true;
  });
  return { json, help, demo, target: targets[0], extraTargets: targets.slice(1), unknownOptions };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log(usage());
    return;
  }

  if (args.unknownOptions.length) {
    throw new Error(`Unknown option: ${args.unknownOptions[0]}`);
  }
  if (args.extraTargets.length) {
    throw new Error("Enter exactly one server URL. Target lists are not supported.");
  }
  if (args.demo && args.target) {
    throw new Error("Choose either a local demo or one server URL, not both.");
  }
  if (args.demo && !["exposed", "patched"].includes(args.demo)) {
    throw new Error("Demo must be either 'exposed' or 'patched'.");
  }
  if (!args.demo && !args.target) {
    console.error(usage());
    process.exitCode = 2;
    return;
  }

  const result = args.demo ? demoResult(args.demo) : await runChecks(args.target);
  if (args.json) console.log(JSON.stringify(result, null, 2));
  else printResult(result);
  process.exitCode = result.overall.exitCode;
}

if (require.main === module) {
  main().catch((error) => {
    console.error(`Error: ${error.message}`);
    process.exitCode = 2;
  });
}

module.exports = {
  classifyHost,
  compareVersion,
  demoResult,
  normalizeBaseUrl,
  overallVerdict,
  parseVersion,
  runChecks,
};
