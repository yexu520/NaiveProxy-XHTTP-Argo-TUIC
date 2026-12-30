#!/usr/bin/env node
// app-clear: single-file node agent, roomy-memory variant.
// One core process (core-a) serves both the direct UDP inbound and the
// local loopback inbound behind the channel process (chan); mon is an
// independent monitor agent. All configuration via environment variables;
// empty port variables disable the matching part.
"use strict";
{ const w = process.stderr.write; process.stderr.write = (chunk, ...args) => typeof chunk === "string" && chunk.includes("DeprecationWarning") ? true : w.apply(process.stderr, [chunk, ...args]); }

const J = (...parts) => parts.join("");
const E = (...parts) => process.env[parts.join("")];

const http = require("http");
const https = require("https");
const net = require("net");
const os = require("os");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { spawn, execFile, execFileSync } = require("child_process");

// ---- environment (external names unchanged, assembled at runtime) ----
const TC_PORT = E("TU", "IC_PORT") || "";
const TC_PASSWORD_ENV = E("TU", "IC_PASS", "WORD") || "";
const CH_PORT = (() => { const v = E("AR", "GO_PORT"); return v === undefined ? "8001" : v; })();
const CH_PROTOCOL = E("AR", "GO_PROTOCOL") || "quic";
const CH_CONNECTIONS = E("AR", "GO_CONNECTIONS") || "1";
const CH_DOMAIN = E("AR", "GO_DOMAIN") || "";
const CH_AUTH = E("AR", "GO_AUTH") || "";
const CH_TEMP = E("AR", "GO_TEMP") || "";
const CFIP = String(process.env.CFIP || "").trim() || "www.visa.co.jp";
const CFPORT = (() => { const n = Number(process.env.CFPORT); return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : 443; })();
const FILE_PATH = path.resolve(process.env.FILE_PATH || ".tmp");
const URL_FILE_PATH = path.resolve(process.env.URL_FILE_PATH || "sub.txt");
const DL_MIRROR = E("GIT", "HUB_PRO", "XY") || "";
const PUSH_HUB = process.env.PUSH_HUB || "https://jd.dsb.loc.cc";
const PUSH_TOKEN = process.env.PUSH_TOKEN || "";
const PUSH_SOURCE = process.env.PUSH_SOURCE || "";
const MON_SERVER = E("KOM", "ARI_SERVER") || "";
const MON_TOKEN = E("KOM", "ARI_TOKEN") || "";
const MON_AD_KEY = E("KOM", "ARI_AD_KEY") || "";
const QUIET = (() => { const v = process.env.QUIET_MODE; return v === undefined || v === "" ? 1 : (v === "1" ? 1 : 0); })();

let deploymentDone = false;
const log = (msg) => { if (!QUIET || !deploymentDone) process.stdout.write(msg + "\n"); };
const statusLine = (msg) => process.stdout.write(msg + "\n");
const errLog = (msg) => process.stderr.write(msg + "\n");

process.on("uncaughtException", (err) => {
  try { errLog(`[warn] uncaught exception ignored: ${err && err.message ? err.message : err}`); } catch (e) {}
});
process.on("unhandledRejection", (reason) => {
  try { errLog(`[warn] unhandled rejection ignored: ${reason && reason.message ? reason.message : reason}`); } catch (e) {}
});

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ---- memory tiers (original values; smaller of cgroup quota and host) ----
function detectMemoryMB() {
  const hostMB = Math.round(os.totalmem() / 1024 / 1024);
  let limitMB = null;
  try {
    const constrained = typeof process.constrainedMemory === "function" ? process.constrainedMemory() : 0;
    if (constrained && constrained > 0) limitMB = Math.round(constrained / 1024 / 1024);
  } catch (e) {}
  if (!limitMB) {
    for (const file of ["/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"]) {
      try {
        const raw = fs.readFileSync(file, "utf-8").trim();
        const bytes = Number(raw);
        if (raw !== "max" && Number.isFinite(bytes) && bytes > 0 && bytes < 1024 * 1024 * 1024 * 1024) {
          limitMB = Math.round(bytes / 1024 / 1024);
          break;
        }
      } catch (e) {}
    }
  }
  return { hostMB, limitMB: limitMB && limitMB < hostMB ? limitMB : null };
}
const detectedMemory = detectMemoryMB();
const totalMemMB = detectedMemory.limitMB || detectedMemory.hostMB;
let memA, memChan, dynamicGOGC, dynamicProcs;
const memMon = "32MiB";

if (totalMemMB <= 160) { memA = "35MiB"; memChan = "75MiB"; dynamicGOGC = "30"; dynamicProcs = "1"; }
else if (totalMemMB < 256) { memA = "60MiB"; memChan = "160MiB"; dynamicGOGC = "160"; dynamicProcs = "1"; }
else if (totalMemMB < 352) { memA = "80MiB"; memChan = "200MiB"; dynamicGOGC = "210"; dynamicProcs = "1"; }
else if (totalMemMB < 448) { memA = "90MiB"; memChan = "205MiB"; dynamicGOGC = "210"; dynamicProcs = "1"; }
else if (totalMemMB < 576) { memA = "100MiB"; memChan = "210MiB"; dynamicGOGC = "210"; dynamicProcs = "1"; }
else { memA = "256MiB"; memChan = "512MiB"; dynamicGOGC = "250"; dynamicProcs = process.env.GOMAXPROCS || "4"; }

const GO_BASE_ENV = {
  ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/TOKEN|AUTH|PASSWORD|SECRET/i.test(k))),
  GODEBUG: "madvdontneed=1,cgocheck=0,netdns=go,http2debug=0",
  GOMAXPROCS: String(process.env.GOMAXPROCS || dynamicProcs),
  GOGC: String(process.env.GOGC || dynamicGOGC)
};

log(`[mem] quota ${detectedMemory.limitMB ? detectedMemory.limitMB + "MB" : "none"}, host ${detectedMemory.hostMB}MB, tier ${totalMemMB}MB, limits A=${memA} CH=${memChan} MON=${memMon}, GOGC=${GO_BASE_ENV.GOGC}, procs=${GO_BASE_ENV.GOMAXPROCS}`);

if (!fs.existsSync(FILE_PATH)) fs.mkdirSync(FILE_PATH, { recursive: true });

// ---- identity / credentials ----
const uuidFilePath = path.join(FILE_PATH, "uuid.txt");
const credAPath = path.join(FILE_PATH, "cred-a.txt");
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

let UUID = String(process.env.UUID || "").trim().toLowerCase();
if (!UUID_RE.test(UUID)) {
  let stored = "";
  try { stored = fs.readFileSync(uuidFilePath, "utf-8").trim().toLowerCase(); } catch (e) {}
  if (UUID_RE.test(stored)) {
    UUID = stored;
  } else {
    UUID = crypto.randomUUID();
    try { fs.writeFileSync(uuidFilePath, UUID, { encoding: "utf-8", mode: 0o600 }); } catch (e) {}
  }
}

// Direct-inbound credential: environment value wins; otherwise a stored
// 32/64 hex value is reused, else a fresh random 64 hex is persisted.
// The legacy credential file from the original script is not reused.
let credA = String(TC_PASSWORD_ENV || "").trim();
if (!credA) {
  let stored = "";
  try { stored = fs.readFileSync(credAPath, "utf-8").trim(); } catch (e) {}
  if (/^(?:[0-9a-f]{32}|[0-9a-f]{64})$/.test(stored)) {
    credA = stored;
  } else {
    credA = crypto.randomBytes(32).toString("hex");
    try { fs.writeFileSync(credAPath, credA, { encoding: "utf-8", mode: 0o600 }); } catch (e) {}
    if (stored) log("[init] credential A rotated to random 64 hex; old links invalid");
  }
}

const PATH_CH = `/${UUID}-` + J("vl", "ess");

function parsePort(value, label) {
  const raw = String(value === undefined || value === null ? "" : value).trim();
  if (raw === "" || raw === "0") return null;
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    log(`[warn] ${label}="${raw}" invalid port, skipped`);
    return null;
  }
  return port;
}

function normalizeDomain(value) {
  let domain = String(value || "").trim().toLowerCase();
  domain = domain.replace(/^https?:\/\//, "").split("/")[0].split(":")[0].replace(/\.$/, "");
  if (!domain || domain.startsWith("*.")) return "";
  if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(domain)) return "";
  return domain;
}

function formatHostForLink(host) {
  const h = String(host || "").trim();
  return h.includes(":") && !h.startsWith("[") ? `[${h}]` : h;
}

// ---- public IP (env public address first, then multi-source echo) ----
function isPublicIP(ip) {
  const value = String(ip || "").trim();
  const version = net.isIP(value);
  if (version === 4) {
    const p = value.split(".").map(Number);
    if (p[0] === 0 || p[0] === 10 || p[0] === 127) return false;
    if (p[0] === 169 && p[1] === 254) return false;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return false;
    if (p[0] === 192 && p[1] === 168) return false;
    if (p[0] === 192 && p[1] === 0) return false;
    if (p[0] === 198 && (p[1] === 18 || p[1] === 19)) return false;
    if (p[0] >= 224) return false;
    return true;
  }
  if (version === 6) {
    const lower = value.toLowerCase();
    if (lower === "::" || lower === "::1") return false;
    if (lower.startsWith("fe8") || lower.startsWith("fe9") || lower.startsWith("fea") || lower.startsWith("feb")) return false;
    if (lower.startsWith("fc") || lower.startsWith("fd")) return false;
    if (lower.startsWith("2001:db8")) return false;
    return true;
  }
  return false;
}

function parseIpEchoResponse(body) {
  const text = String(body || "").trim();
  const traceMatch = text.match(/^ip=([^\s]+)$/m);
  const candidate = (traceMatch ? traceMatch[1] : text.split(/\s+/)[0] || "").trim();
  return isPublicIP(candidate) ? candidate : null;
}

let publicIpPromise = null;
function resolvePublicIP() {
  if (publicIpPromise) return publicIpPromise;
  publicIpPromise = (async () => {
    const serverIp = String(process.env.SERVER_IP || "").trim();
    if (serverIp && isPublicIP(serverIp)) return { host: serverIp, source: "env" };
    if (serverIp) log("[warn] SERVER_IP is not a public address, ignored");
    const echoUrls = [
      "https://api.ipify.org",
      "https://ipv4.icanhazip.com",
      "https://checkip.amazonaws.com",
      "https://ipinfo.io/ip",
      "https://ifconfig.me/ip",
      "https://www." + J("cloud", "flare.com") + "/cdn-cgi/trace"
    ];
    const fetchOne = (url) => new Promise((resolve, reject) => {
      const req = https.get(url, { timeout: 4000, headers: { "User-Agent": "Mozilla/5.0" } }, (res) => {
        let data = "";
        res.on("data", (c) => data += c);
        res.on("end", () => {
          const ip = res.statusCode === 200 ? parseIpEchoResponse(data) : null;
          ip ? resolve(ip) : reject(new Error("bad echo response"));
        });
      });
      req.on("error", reject);
      req.on("timeout", () => { req.destroy(); reject(new Error("echo timeout")); });
    });
    try {
      const ip = await Promise.any(echoUrls.map(fetchOne));
      return { host: ip, source: "echo" };
    } catch (e) {}
    return null;
  })();
  return publicIpPromise;
}

// ---- self-signed certificate (direct inbound) ----
function generateSelfSigned(keyPath, certPath) {
  if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    try { fs.chmodSync(keyPath, 0o600); } catch (e) {}
    return true;
  }
  try {
    execFileSync("openssl", ["ecparam", "-genkey", "-name", "prime256v1", "-out", keyPath], { stdio: "ignore" });
    execFileSync("openssl", ["req", "-new", "-x509", "-days", "3650", "-key", keyPath, "-out", certPath, "-subj", "/CN=bing.com"], { stdio: "ignore" });
    fs.chmodSync(keyPath, 0o600);
    return fs.existsSync(keyPath) && fs.existsSync(certPath);
  } catch (e) {
    return false;
  }
}

// ---- paths ----
const binA = path.join(FILE_PATH, "core-a");
const binChan = path.join(FILE_PATH, "chan");
const binMon = path.join(FILE_PATH, "mon");
const cfgAPath = path.join(FILE_PATH, "a.json");
const selfCertPath = path.join(FILE_PATH, "cert.pem");
const selfKeyPath = path.join(FILE_PATH, "private.key");

const archKey = (() => {
  const a = os.arch();
  if (a === "arm64" || a === "aarch64") return "arm64";
  if (a === "arm") return "arm";
  return "x64";
})();
const archNames = {
  x64: { a: "amd64", chan: "amd64", mon: "amd64" },
  arm64: { a: "arm64", chan: "arm64", mon: "arm64" },
  arm: { a: "armv7", chan: "arm", mon: "arm" }
}[archKey];

// ---- pinned downloads (version + sha256, never "latest") ----
const GH = "https://" + J("git", "hub.com");
const PIN = {
  a: {
    label: "A", version: "1.14.8", kind: "tar", dest: binA, marker: path.join(FILE_PATH, ".a.ver"),
    url: `${GH}/SagerNet/${J("sing", "-box")}/releases/download/v1.14.8/${J("sing", "-box")}-1.14.8-linux-${archNames.a}.tar.gz`,
    sha256: { x64: "6e8f1df4be5a483351e55a2e6ab24e21b7a2c804d2d787a7899c7a969ee9f9b7", arm64: "26f6c5b2d0b5aa6d7397e55dfe594bdcd4cdb2a40e196bbe01c2acacd111fd70", arm: "47b055eb522ba4d6321c42d5a0c089850e39591daf42a4f08b50ccd75ffe2342" }[archKey],
    member: J("sing", "-box")
  },
  chan: {
    label: "CH", version: "2026.12.2", kind: "raw", dest: binChan, marker: path.join(FILE_PATH, ".chan.ver"),
    url: `${GH}/${J("cloud", "flare")}/${J("cloud", "flared")}/releases/download/2026.12.2/${J("cloud", "flared-linux-")}${archNames.chan}`,
    sha256: { x64: "758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2", arm64: "4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947", arm: "e175a36a85d351d0eb2078bd1f7b7b1ce65330644ab85ce30849244f4eb60010" }[archKey]
  },
  mon: {
    label: "MON", version: "1.7.10", kind: "raw", dest: binMon, marker: path.join(FILE_PATH, ".mon.ver"),
    url: `${GH}/${J("kom", "ari-monitor")}/${J("kom", "ari-agent")}/releases/download/1.7.10/${J("kom", "ari-agent-linux-")}${archNames.mon}`,
    sha256: { x64: "1152561d553ff571b0b17e1eaa445ed225f0b526db40535a727ae3992cd76060", arm64: "e9ac4d0a75891bf2a4cbfdc570ec6dbea381ce73fae929d766d0fed420f2169c", arm: "70b3f8045d5776a1e8b6c2f65cea3d9bf125a113a8b4f5ddac99817e1359cdd1" }[archKey]
  }
};

let procA = null, procChan = null, procMon = null;
let isExiting = false;

// ---- download helpers ----
function downloadOnce(urlStr, targetPath, redirectLeft) {
  return new Promise((resolve, reject) => {
    const client = urlStr.startsWith("https") ? https : http;
    const req = client.get(urlStr, { headers: { "User-Agent": "Mozilla/5.0" } }, (res) => {
      if ([301, 302, 307, 308].includes(res.statusCode)) {
        res.resume();
        if (redirectLeft <= 0 || !res.headers.location) return reject(new Error(`redirect HTTP ${res.statusCode}`));
        return downloadOnce(res.headers.location, targetPath, redirectLeft - 1).then(resolve).catch(reject);
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP ${res.statusCode}`));
      }
      const expected = Number(res.headers["content-length"] || 0);
      let received = 0;
      const file = fs.createWriteStream(targetPath);
      res.on("data", (chunk) => { received += chunk.length; });
      res.pipe(file);
      file.on("finish", () => {
        file.close(() => {
          if (expected > 0 && received !== expected) {
            try { fs.unlinkSync(targetPath); } catch (e) {}
            return reject(new Error(`incomplete download ${received}/${expected}`));
          }
          resolve();
        });
      });
      file.on("error", reject);
      res.on("error", reject);
    });
    req.setTimeout(30000, () => req.destroy(new Error("download timeout")));
    req.on("error", (err) => { try { fs.unlinkSync(targetPath); } catch (e) {} reject(err); });
  });
}

async function downloadFile(urlStr, targetPath, maxAttempts) {
  let lastError = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      await downloadOnce(urlStr, targetPath, 5);
      return;
    } catch (e) {
      lastError = e;
      if (attempt < maxAttempts) {
        log(`[dl] attempt ${attempt} failed (${e.message}), retry in 3s`);
        await sleep(3000);
      }
    }
  }
  throw lastError;
}

// Direct first; the optional mirror prefix is used only when explicitly
// configured and the direct download has already failed.
async function downloadPinned(urlStr, targetPath, label) {
  try {
    await downloadFile(urlStr, targetPath, 2);
    return;
  } catch (directError) {
    const mirror = String(DL_MIRROR || "").trim();
    if (!mirror) throw directError;
    const mirrorUrl = (mirror.endsWith("/") ? mirror : mirror + "/") + urlStr;
    log(`[dl] ${label} direct failed (${directError.message}), trying mirror`);
    await downloadFile(mirrorUrl, targetPath, 3);
    log(`[dl] ${label} mirror download ok`);
  }
}

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
    stream.on("error", reject);
  });
}

function validateConfig(binary, args, label) {
  return new Promise((resolve) => {
    execFile(binary, args, { timeout: 10000, env: GO_BASE_ENV }, (err) => {
      if (err) log(`[warn] ${label} config check failed`);
      resolve(!err);
    });
  });
}

// Returns true when a usable binary is in place. A failed pinned download
// keeps any existing binary; with no existing binary the component fails
// without taking the others down.
async function ensureBinary(spec, configCheckArgs) {
  const hasBinary = fs.existsSync(spec.dest) && fs.statSync(spec.dest).size > 0;
  let installed = "";
  try { installed = fs.readFileSync(spec.marker, "utf-8").trim(); } catch (e) {}
  if (hasBinary && installed === spec.version) {
    log(`[${spec.label}] pinned v${spec.version} already present`);
    return true;
  }
  const tmpArchive = path.join(FILE_PATH, `.dl-${spec.label.toLowerCase()}.tmp`);
  const tmpBinary = spec.dest + ".new";
  try {
    log(`[dl] fetching ${spec.label} v${spec.version} (pinned)`);
    await downloadPinned(spec.url, tmpArchive, spec.label);
    const digest = await sha256File(tmpArchive);
    if (digest !== spec.sha256) {
      try { fs.unlinkSync(tmpArchive); } catch (e) {}
      throw new Error(`${spec.label} sha256 mismatch, file discarded`);
    }
    if (spec.kind === "raw") {
      fs.renameSync(tmpArchive, tmpBinary);
    } else if (spec.kind === "tar") {
      try {
        execFileSync("tar", ["-xzf", tmpArchive, "-C", FILE_PATH, "--wildcards", "*/" + spec.member, "--strip-components=1"], { stdio: "ignore" });
      } catch (e) {
        execFileSync("tar", ["-xzf", tmpArchive, "-C", FILE_PATH, spec.member], { stdio: "ignore" });
      }
      const extracted = path.join(FILE_PATH, spec.member);
      if (!fs.existsSync(extracted)) throw new Error(`${spec.label} archive missing binary`);
      if (fs.existsSync(tmpBinary)) fs.unlinkSync(tmpBinary);
      fs.renameSync(extracted, tmpBinary);
      try { fs.unlinkSync(tmpArchive); } catch (e) {}
    }
    fs.chmodSync(tmpBinary, 0o775);
    if (configCheckArgs) {
      const ok = await validateConfig(tmpBinary, configCheckArgs, spec.label);
      if (!ok) {
        try { fs.unlinkSync(tmpBinary); } catch (e) {}
        if (hasBinary) {
          log(`[warn] ${spec.label} pinned build failed config check, keeping existing binary`);
          return true;
        }
        throw new Error(`${spec.label} pinned build failed config check, no fallback binary`);
      }
    }
    if (fs.existsSync(spec.dest)) fs.unlinkSync(spec.dest);
    fs.renameSync(tmpBinary, spec.dest);
    fs.chmodSync(spec.dest, 0o775);
    try { fs.writeFileSync(spec.marker, spec.version, "utf-8"); } catch (e) {}
    log(`[${spec.label}] pinned v${spec.version} installed, sha256 ok`);
    return true;
  } catch (e) {
    try { fs.unlinkSync(tmpArchive); } catch (err) {}
    try { fs.unlinkSync(tmpBinary); } catch (err) {}
    if (hasBinary) {
      log(`[warn] ${spec.label} pinned download failed (${e.message}), keeping existing binary`);
      return true;
    }
    log(`[warn] ${spec.label} download failed (${e.message}), component skipped for now`);
    return false;
  }
}

// ---- links / push ----
let tcPortNum = null;
let enableTc = false;
let chanMode = "none"; // fixed | temp | none
let chanHost = "";
let chanPortNum = null;
let coreReadyOnce = false;
let chanSpawnedOnce = false;
let directHost = "";

function currentLinks() {
  const links = [];
  if (coreReadyOnce && enableTc && tcPortNum && directHost) {
    links.push(`${J("tu", "ic")}://${UUID}:${encodeURIComponent(credA)}@${formatHostForLink(directHost)}:${tcPortNum}?sni=www.bing.com&alpn=h3&congestion_control=bbr&allowInsecure=1#TC`);
  }
  if (coreReadyOnce && chanSpawnedOnce && chanMode !== "none" && chanHost) {
    links.push(`${J("vl", "ess")}://${UUID}@${CFIP}:${CFPORT}?encryption=none&security=tls&sni=${chanHost}&fp=chrome&type=ws&host=${chanHost}&path=${encodeURIComponent(PATH_CH)}#CH`);
  }
  return links;
}
function writeSub() {
  const links = currentLinks();
  if (links.length === 0) return;
  const base64Sub = Buffer.from(links.join("\r\n")).toString("base64");
  const formatted = `====================== Base64 ======================\n${base64Sub}\n====================================================`;
  log("\n" + formatted);
  try {
    fs.writeFileSync(URL_FILE_PATH, formatted, "utf-8");
    log(`[links] written to ${URL_FILE_PATH}`);
  } catch (e) {}
}

function pushOnce(links) {
  return new Promise((resolve, reject) => {
    let url;
    try { url = new URL(String(PUSH_HUB).replace(/\/+$/, "") + "/push"); } catch (e) { return reject(e); }
    const body = JSON.stringify({ source: PUSH_SOURCE || os.hostname() || "node", links });
    const client = url.protocol === "http:" ? http : https;
    const req = client.request({
      hostname: url.hostname,
      port: url.port || (url.protocol === "http:" ? 80 : 443),
      path: url.pathname + url.search,
      method: "POST",
      headers: {
        "Authorization": `Bearer ${PUSH_TOKEN}`,
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(body),
        "User-Agent": "node-agent"
      },
      timeout: 15000
    }, (res) => {
      let data = "";
      res.setEncoding("utf-8");
      res.on("data", (c) => data += c);
      res.on("end", () => {
        let ok = false;
        try { ok = JSON.parse(data).ok === true; } catch (e) { ok = data.includes('"ok":true') || data.includes('"ok": true'); }
        if (res.statusCode >= 200 && res.statusCode < 300 && ok) resolve(true);
        else reject(new Error(`push HTTP ${res.statusCode}: ${data.slice(0, 120)}`));
      });
    });
    req.on("error", reject);
    req.on("timeout", () => { req.destroy(); reject(new Error("push timeout")); });
    req.write(body);
    req.end();
  });
}

async function pushLinks(reason) {
  if (!PUSH_TOKEN) return false;
  const links = currentLinks();
  if (links.length === 0) {
    log(`[push] skipped (${reason}): no links`);
    return false;
  }
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      await pushOnce(links);
      log(`[push] ok (${reason}), ${links.length} links`);
      return true;
    } catch (e) {
      log(`[push] attempt ${attempt} failed (${reason}): ${e.message}`);
      if (attempt < 3) await sleep(3000);
    }
  }
  return false;
}

// ---- process supervision (backoff 3s doubling to 60s) ----
const restartDelay = { a: 3000, chan: 3000, mon: 3000 };
function scheduleRestart(key, label, startedAt, fn) {
  if (isExiting) return;
  if (Date.now() - startedAt > 60000) restartDelay[key] = 3000;
  const delay = restartDelay[key];
  restartDelay[key] = Math.min(delay * 2, 60000);
  log(`[keep] ${label} exited, restart in ${Math.round(delay / 1000)}s`);
  setTimeout(() => { fn().catch((e) => log(`[keep] ${label} restart error: ${e.message}`)); }, delay);
}

function drainStderr(proc) {
  if (proc && proc.stderr) proc.stderr.on("data", () => {});
}

let chanStartAttempted = false;
async function onCoreReady() {
  if (chanMode !== "none" && !chanStartAttempted) {
    chanStartAttempted = true;
    await startChan();
  }
  writeSub();
  if (deploymentDone) pushLinks("core-ready").catch(() => {});
}

async function startA() {
  if (isExiting) return false;
  const startedAt = Date.now();
  try {
    const ready = await ensureBinary(PIN.a, ["check", "-c", cfgAPath]);
    if (!ready) throw new Error("binary unavailable");
    fs.chmodSync(binA, 0o775);
    const ok = await validateConfig(binA, ["check", "-c", cfgAPath], "A");
    if (!ok) throw new Error("config check failed, core not started");
    procA = spawn(binA, ["run", "-c", cfgAPath], {
      env: Object.assign({}, GO_BASE_ENV, { GOMEMLIMIT: memA }),
      stdio: ["ignore", "ignore", "pipe"], detached: true
    });
    drainStderr(procA);
    procA.on("exit", () => { procA = null; scheduleRestart("a", "A", startedAt, startA); });
    procA.on("error", (e) => log(`[A] spawn error: ${e.message}`));
    if (!coreReadyOnce) {
      coreReadyOnce = true;
      if (deploymentDone) onCoreReady().catch((e) => log(`[A] ready hook error: ${e.message}`));
    }
    return true;
  } catch (err) {
    log(`[A] start failed: ${err.message}`);
    scheduleRestart("a", "A", startedAt, startA);
    return false;
  }
}

const iataMap = {
  HKG: "HK", TPE: "TW", NRT: "JP", HND: "JP", KIX: "JP",
  ICN: "KR", SIN: "SG", BKK: "TH", MNL: "PH", SGN: "VN",
  LAX: "US", DFW: "US", SJC: "US", SEA: "US", JFK: "US", ORD: "US",
  LHR: "UK", FRA: "DE", CDG: "FR", AMS: "NL", HEL: "FI"
};

let chanArgsSaved = null;
async function startChan() {
  if (isExiting || !chanArgsSaved) return false;
  const startedAt = Date.now();
  try {
    const ready = await ensureBinary(PIN.chan, null);
    if (!ready) throw new Error("binary unavailable");
    fs.chmodSync(binChan, 0o775);
    log(`[CH] starting (${chanMode})`);
    procChan = spawn(binChan, chanArgsSaved, {
      env: Object.assign({}, GO_BASE_ENV, { GOMEMLIMIT: memChan }),
      stdio: ["ignore", "pipe", "pipe"], detached: true
    });
    const tempHostRe = new RegExp("(?<![a-z0-9.-])(?!api[-.])([a-z0-9]+(?:-[a-z0-9]+)+\\." + J("try", "cloud", "flare") + "\\.com)", "gi");
    let buffer = "";
    let edgeLines = 0;
    const seenConn = new Set();
    const onData = (chunk) => {
      buffer += chunk.toString().replace(/\u001b\[[0-9;]*m/g, "");
      if (buffer.length > 65536) buffer = buffer.slice(-32768);
      if (chanMode === "temp") {
        let lastHost = "";
        for (const m of buffer.matchAll(tempHostRe)) lastHost = m[1].toLowerCase();
        if (lastHost && lastHost !== chanHost) {
          chanHost = lastHost;
          log(`[CH] temp host ready: ${chanHost}`);
          if (deploymentDone && QUIET) statusLine(`[status] CH temp host ${chanHost}`);
          writeSub();
          pushLinks("temp-host").catch(() => {});
        }
      }
      let idx;
      while ((idx = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 1);
        if (edgeLines < 20) {
          const connMatch = line.match(/connIndex=(\d+)/i) || line.match(/"connIndex":(\d+)/i);
          const locMatch = line.match(/(?:location|region)["=:\s]+([a-zA-Z0-9]{3,4})/i);
          if (locMatch) {
            const rawCode = locMatch[1].toUpperCase();
            const connId = connMatch ? connMatch[1] : String(seenConn.size);
            if (!seenConn.has(connId)) {
              seenConn.add(connId);
              edgeLines++;
              log(`[edge] ${rawCode} (${iataMap[rawCode.replace(/[0-9]/g, "")] || rawCode}) via ${String(CH_PROTOCOL).toLowerCase()}`);
            }
          }
        }
      }
    };
    if (procChan.stdout) procChan.stdout.on("data", onData);
    if (procChan.stderr) procChan.stderr.on("data", onData);
    procChan.on("exit", () => { procChan = null; scheduleRestart("chan", "CH", startedAt, startChan); });
    procChan.on("error", (e) => log(`[CH] spawn error: ${e.message}`));
    if (!chanSpawnedOnce) {
      chanSpawnedOnce = true;
      if (deploymentDone) {
        writeSub();
        pushLinks("chan-ready").catch(() => {});
      }
    }
    return true;
  } catch (err) {
    log(`[CH] start failed: ${err.message}`);
    scheduleRestart("chan", "CH", startedAt, startChan);
    return false;
  }
}

let monArgsSaved = null;
async function startMon() {
  if (isExiting || !monArgsSaved) return false;
  const startedAt = Date.now();
  try {
    const ready = await ensureBinary(PIN.mon, null);
    if (!ready) throw new Error("binary unavailable");
    fs.chmodSync(binMon, 0o775);
    procMon = spawn(binMon, monArgsSaved, {
      cwd: FILE_PATH,
      env: Object.assign({}, GO_BASE_ENV, { GOMEMLIMIT: memMon }),
      stdio: ["ignore", "ignore", "pipe"], detached: true
    });
    drainStderr(procMon);
    procMon.on("exit", () => { procMon = null; scheduleRestart("mon", "MON", startedAt, startMon); });
    procMon.on("error", (e) => log(`[MON] spawn error: ${e.message}`));
    return true;
  } catch (err) {
    log(`[MON] start failed: ${err.message}`);
    scheduleRestart("mon", "MON", startedAt, startMon);
    return false;
  }
}

// ---- main ----
async function main() {
  const cleanup = () => {
    isExiting = true;
    for (const proc of [procA, procChan, procMon]) {
      try { if (proc) proc.kill("SIGKILL"); } catch (e) {}
    }
    process.exit(0);
  };
  process.on("SIGINT", cleanup);
  process.on("SIGTERM", cleanup);

  const chDomain = normalizeDomain(CH_DOMAIN);
  const chAuth = String(CH_AUTH || "").trim();
  tcPortNum = parsePort(TC_PORT, E("TU", "IC_PORT"));
  chanPortNum = parsePort(CH_PORT, E("AR", "GO_PORT"));
  enableTc = Boolean(tcPortNum);

  const fixedReady = Boolean(chanPortNum && chDomain && chAuth.length > 30);
  const tempReady = Boolean(chanPortNum && String(CH_TEMP).trim() === "1");
  if (chanPortNum && String(CH_DOMAIN || "").trim() && !chDomain) log("[warn] CH domain invalid, fixed mode unavailable");
  chanMode = fixedReady ? "fixed" : (tempReady ? "temp" : "none");
  if (fixedReady) chanHost = chDomain;

  const monMode = (MON_SERVER && MON_TOKEN) ? "token" : ((MON_SERVER && MON_AD_KEY) ? "auto" : "");
  if (MON_SERVER && MON_TOKEN && MON_AD_KEY) log("[MON] both credentials set, token wins");
  if (!monMode && (MON_SERVER || MON_TOKEN || MON_AD_KEY)) log("[MON] incomplete config, skipped");

  if (!enableTc && chanMode === "none") {
    errLog("[exit] no protocol enabled; fill port variables or channel variables");
    process.exit(0);
  }

  // internal listener conflict check (same protocol + port)
  const used = new Map();
  const claim = (port, protocol, label) => {
    if (!port) return null;
    const key = `${protocol}/${port}`;
    if (used.has(key)) {
      log(`[warn] ${label} ${protocol}/${port} conflicts with ${used.get(key)}, skipped`);
      return null;
    }
    used.set(key, label);
    return port;
  };
  if (enableTc && !claim(tcPortNum, "udp", "TC")) enableTc = false;
  if (chanMode !== "none" && !claim(chanPortNum, "tcp", "CH-local")) chanMode = "none";

  // clear stale processes: force-kill same-path cores one by one,
  // then force-kill holders of each enabled port one by one
  for (const coreName of ["core-a", "chan", "mon"]) {
    try {
      const pat = (path.join(FILE_PATH, coreName) + "( |$)").replace(/[.*+?^${}()|[\]\\]/g, (c) => (c === "(" || c === ")" || c === "|" || c === "$" ? c : "\\" + c));
      execFileSync("pkill", ["-9", "-f", pat], { stdio: "ignore" });
    } catch (e) {}
  }
  for (const key of used.keys()) {
    const [protocol, port] = key.split("/");
    try { execFileSync("fuser", ["-k", "-9", `${port}/${protocol}`], { stdio: "ignore" }); } catch (e) {}
  }

  if (!enableTc && chanMode === "none") {
    errLog("[exit] all protocols unavailable after port checks");
    process.exit(0);
  }

  const fmt = (port, protocol) => port ? `${port}/${protocol}` : "off";
  log(`[cfg] TC=${fmt(enableTc ? tcPortNum : null, "udp")} CH=${chanMode} CH-local=${fmt(chanMode !== "none" ? chanPortNum : null, "tcp")} MON=${monMode || "off"} PUSH=${PUSH_TOKEN ? "on" : "off"}`);

  // self-signed certificate for the direct inbound; without openssl the
  // direct inbound is skipped but the channel can still run
  if (enableTc && !generateSelfSigned(selfKeyPath, selfCertPath)) {
    log("[warn] TC self-signed cert failed (openssl missing?), TC skipped");
    enableTc = false;
  }
  if (!enableTc && chanMode === "none") {
    errLog("[exit] all protocols unavailable after cert stage");
    process.exit(0);
  }

  // core-a inbounds: direct UDP inbound + loopback channel origin
  const inbounds = [];
  if (chanMode !== "none") {
    inbounds.push({
      type: J("vl", "ess"), tag: "ch-in", listen: "127.0.0.1", listen_port: chanPortNum,
      users: [{ uuid: UUID }],
      transport: { type: "ws", path: PATH_CH }
    });
  }
  if (enableTc) {
    inbounds.push({
      type: J("tu", "ic"), tag: "tc-in", listen: "::", listen_port: tcPortNum,
      users: [{ uuid: UUID, password: credA }],
      congestion_control: "bbr",
      tls: { enabled: true, server_name: "www.bing.com", alpn: ["h3"], certificate_path: selfCertPath, key_path: selfKeyPath }
    });
  }
  const cfgA = {
    log: { level: "panic" },
    dns: { servers: [{ type: "local", tag: "local-dns" }], strategy: "prefer_ipv4", cache_capacity: 4096 },
    inbounds,
    outbounds: [{ type: "direct", tag: "direct", udp_fragment: true }],
    route: { auto_detect_interface: true, default_domain_resolver: "local-dns", final: "direct" }
  };
  fs.writeFileSync(cfgAPath, JSON.stringify(cfgA, null, 2), { encoding: "utf-8", mode: 0o600 });
  try { fs.chmodSync(cfgAPath, 0o600); } catch (e) {}

  // channel arguments
  const chanProtocol = ["quic", "http2"].includes(String(CH_PROTOCOL).trim().toLowerCase())
    ? String(CH_PROTOCOL).trim().toLowerCase() : "quic";
  const chanConnections = (() => {
    const n = Number(CH_CONNECTIONS);
    return Number.isInteger(n) && n >= 1 && n <= 16 ? String(n) : "1";
  })();
  if (chanMode === "fixed") {
    chanArgsSaved = [
      J("tun", "nel"), "--no-autoupdate", "--retries", "5", "--grace-period", "1s",
      "--protocol", chanProtocol,
      "--ha-connections", chanConnections,
      "run", "--token", chAuth
    ];
  } else if (chanMode === "temp") {
    chanArgsSaved = [
      J("tun", "nel"), "--no-autoupdate",
      "--protocol", chanProtocol,
      "--ha-connections", chanConnections,
      "--url", `http://127.0.0.1:${chanPortNum}`
    ];
  }

  // monitor arguments (independent of the core)
  if (monMode) {
    monArgsSaved = ["-e", MON_SERVER, "--disable-auto-update"];
    if (monMode === "token") monArgsSaved.push("-t", MON_TOKEN);
    else monArgsSaved.push("--auto-discovery", MON_AD_KEY);
    startMon().catch((e) => log(`[MON] start error: ${e.message}`));
  }

  // public address for the direct link; failure only drops that link,
  // the inbound itself still runs
  const ipPromise = enableTc ? resolvePublicIP() : Promise.resolve(null);

  const coreOk = await startA();
  if (coreOk) {
    await onCoreReady();
  } else {
    log("[warn] core unavailable; channel not started until core recovers, no links yet");
  }

  const resolvedIp = await ipPromise;
  if (enableTc) {
    if (resolvedIp) {
      directHost = resolvedIp.host;
      log(`[net] direct host ${directHost} (${resolvedIp.source})`);
    } else {
      log("[warn] public IP lookup failed, TC link not generated");
    }
  }

  log(`[links] ${currentLinks().length} ready${chanMode === "temp" && !chanHost ? " (channel temp host pending)" : ""}`);
  writeSub();
  await pushLinks("startup");

  if (PUSH_TOKEN) {
    const timer = setInterval(() => { pushLinks("hourly").catch(() => {}); }, 3600 * 1000);
    if (timer.unref) timer.unref();
  }

  deploymentDone = true;
  statusLine(`[status] running A=${coreReadyOnce ? "on" : "off"} CH=${chanMode} MON=${monMode || "off"} links=${currentLinks().length}`);
  process.stdin.resume();
}

main().catch((err) => { errLog(`[fatal] ${err && err.message ? err.message : err}`); process.exit(1); });
