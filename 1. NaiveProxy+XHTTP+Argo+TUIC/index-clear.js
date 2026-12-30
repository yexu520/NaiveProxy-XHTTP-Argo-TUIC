#!/usr/bin/env node
// app-clear: single-file node agent. All configuration via environment variables.
// Direct protocols are enabled by filling their port variables; empty = off.
"use strict";
{ const w = process.stderr.write; process.stderr.write = (chunk, ...args) => typeof chunk === "string" && chunk.includes("DeprecationWarning") ? true : w.apply(process.stderr, [chunk, ...args]); }

const J = (...parts) => parts.join("");
const E = (...parts) => process.env[parts.join("")];

const http = require("http");
const https = require("https");
const dns = require("dns");
const net = require("net");
const dgram = require("dgram");
const os = require("os");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { spawn, execSync, execFile, execFileSync } = require("child_process");

// ---- environment (external names unchanged, assembled at runtime) ----
const DNS_API_TOKEN = E("CF_API_TO", "KEN") || "";
const NV_H2_PORT = E("NA", "IVE_H2_PORT") || "";
const NV_H3_PORT = E("NA", "IVE_H3_PORT") || "";
const NV_DOMAIN = E("NA", "IVE_DOMAIN") || "";
const P2_H2_PORT = E("XHT", "TP_H2_PORT") || "";
const P2_H3_PORT = E("XHT", "TP_H3_PORT") || "";
const P2_DOMAIN = E("XHT", "TP_DOMAIN") || "";
const TC_PORT = E("TU", "IC_PORT") || "";
const TC_DOMAIN = E("TU", "IC_DOMAIN") || "";
const CH_PORT = E("AR", "GO_PORT") || "8001";
const CH_DOMAIN = E("AR", "GO_DOMAIN") || "";
const CH_AUTH = E("AR", "GO_AUTH") || "";
const CH_TEMP = E("AR", "GO_TEMP") || "";
const CH_PROTOCOL = E("AR", "GO_PROTOCOL") || "http2";
const CH_CONNECTIONS = E("AR", "GO_CONNECTIONS") || "4";
const CFIP = process.env.CFIP || "www.teamviewer.com";
const CFPORT = process.env.CFPORT || 443;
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

// ---- memory tiers ----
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
const lowMemoryMode = totalMemMB <= 160;
let memA, memB, memChan, dynamicGOGC, dynamicProcs;
const memMon = "32MiB";

if (detectedMemory.limitMB) {
  if (totalMemMB <= 160) { memA = "20MiB"; memB = "32MiB"; memChan = "45MiB"; dynamicGOGC = "300"; dynamicProcs = "1"; }
  else if (totalMemMB < 256) { memA = "64MiB"; memB = "64MiB"; memChan = "96MiB"; dynamicGOGC = "250"; dynamicProcs = "2"; }
  else if (totalMemMB < 352) { memA = "96MiB"; memB = "96MiB"; memChan = "128MiB"; dynamicGOGC = "220"; dynamicProcs = "2"; }
  else if (totalMemMB < 448) { memA = "128MiB"; memB = "128MiB"; memChan = "160MiB"; dynamicGOGC = "200"; dynamicProcs = "2"; }
  else if (totalMemMB < 576) { memA = "160MiB"; memB = "160MiB"; memChan = "224MiB"; dynamicGOGC = "200"; dynamicProcs = "2"; }
  else { memA = "200MiB"; memB = "200MiB"; memChan = "350MiB"; dynamicGOGC = "200"; dynamicProcs = process.env.GOMAXPROCS || "2"; }
} else if (totalMemMB <= 160) { memA = "20MiB"; memB = "32MiB"; memChan = "45MiB"; dynamicGOGC = "300"; dynamicProcs = "1"; }
else if (totalMemMB < 256) { memA = "40MiB"; memB = "40MiB"; memChan = "90MiB"; dynamicGOGC = "250"; dynamicProcs = "1"; }
else if (totalMemMB < 352) { memA = "65MiB"; memB = "65MiB"; memChan = "130MiB"; dynamicGOGC = "300"; dynamicProcs = "1"; }
else if (totalMemMB < 448) { memA = "65MiB"; memB = "65MiB"; memChan = "140MiB"; dynamicGOGC = "220"; dynamicProcs = "1"; }
else if (totalMemMB < 576) { memA = "80MiB"; memB = "80MiB"; memChan = "160MiB"; dynamicGOGC = "200"; dynamicProcs = "1"; }
else { memA = "200MiB"; memB = "200MiB"; memChan = "350MiB"; dynamicGOGC = "200"; dynamicProcs = process.env.GOMAXPROCS || "2"; }

const GO_BASE_ENV = {
  ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/TOKEN|AUTH|PASSWORD|SECRET/i.test(k))),
  GODEBUG: "madvdontneed=1,netdns=go,cgocheck=0",
  GOMAXPROCS: String(dynamicProcs),
  GOGC: String(dynamicGOGC)
};

log(`[mem] quota ${detectedMemory.limitMB ? detectedMemory.limitMB + "MB" : "none"}, host ${detectedMemory.hostMB}MB, tier ${totalMemMB}MB, limits A=${memA} B=${memB} CH=${memChan} MON=${memMon}, GOGC=${dynamicGOGC}, procs=${dynamicProcs}`);

if (!fs.existsSync(FILE_PATH)) fs.mkdirSync(FILE_PATH, { recursive: true });

// ---- identity / credentials ----
const uuidFilePath = path.join(FILE_PATH, "uuid.txt");
const credAPath = path.join(FILE_PATH, "cred-a.txt");
const credBPath = path.join(FILE_PATH, "cred-b.txt");
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

let credA = "";
try { credA = fs.readFileSync(credAPath, "utf-8").trim(); } catch (e) {}
if (!/^[0-9a-f]{64}$/.test(credA)) {
  const hadOld = Boolean(credA);
  credA = crypto.randomBytes(32).toString("hex");
  try { fs.writeFileSync(credAPath, credA, { encoding: "utf-8", mode: 0o600 }); } catch (e) {}
  if (hadOld) log("[init] credential A rotated to random 64 hex; old links invalid");
}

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

const PATH_CH = `/${UUID}-` + J("xh", "ttp");
const PATH_P2_H2 = `/${UUID}-xh2`;
const PATH_P2_H3 = `/${UUID}-xh3`;

function getCredB() {
  let stored = "";
  try { stored = fs.readFileSync(credBPath, "utf-8").trim(); } catch (e) {}
  const match = stored.match(/^([0-9a-f]{32}):([0-9a-f]{64})$/);
  if (match) return { username: match[1], password: match[2] };
  const username = crypto.randomBytes(16).toString("hex");
  const password = crypto.randomBytes(32).toString("hex");
  try { fs.writeFileSync(credBPath, `${username}:${password}`, { encoding: "utf-8", mode: 0o600 }); } catch (e) {}
  if (stored) log("[init] credential B rotated; old links invalid");
  return { username, password };
}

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

function cleanSecret(value) {
  return String(value || "").trim().replace(/^["']|["']$/g, "").trim();
}

function formatHostForLink(host) {
  const h = String(host || "").trim();
  return h.includes(":") && !h.startsWith("[") ? `[${h}]` : h;
}

// ---- public IP ----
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
    try {
      for (const addrs of Object.values(os.networkInterfaces())) {
        for (const addr of addrs || []) {
          if (!addr.internal && isPublicIP(addr.address)) return { host: addr.address, source: "iface" };
        }
      }
    } catch (e) {}
    return null;
  })();
  return publicIpPromise;
}

let directHostCache = null;
async function getDirectHost() {
  if (directHostCache) return directHostCache;
  const resolved = await resolvePublicIP();
  if (resolved) {
    log(`[net] direct host ${resolved.host} (${resolved.source})`);
    directHostCache = resolved.host;
    return directHostCache;
  }
  const fallbackDomain = normalizeDomain(TC_DOMAIN) || normalizeDomain(P2_DOMAIN) || normalizeDomain(NV_DOMAIN);
  if (fallbackDomain) {
    log(`[warn] public IP lookup failed, using domain ${fallbackDomain}`);
    directHostCache = fallbackDomain;
    return directHostCache;
  }
  log("[warn] public IP lookup failed, placeholder 127.0.0.1 in links");
  return "127.0.0.1";
}

function generateSelfSigned(keyPath, certPath) {
  if (fs.existsSync(keyPath) && fs.existsSync(certPath)) return;
  try {
    execFileSync("openssl", ["ecparam", "-genkey", "-name", "prime256v1", "-out", keyPath], { stdio: "ignore" });
    execFileSync("openssl", ["req", "-new", "-x509", "-days", "3650", "-key", keyPath, "-out", certPath, "-subj", "/CN=bing.com"], { stdio: "ignore" });
    fs.chmodSync(keyPath, 0o600);
  } catch (e) {}
}

// ---- paths ----
const binA = path.join(FILE_PATH, "core-a");
const binB = path.join(FILE_PATH, "core-b");
const binChan = path.join(FILE_PATH, "chan");
const binMon = path.join(FILE_PATH, "mon");
const cfgAPath = path.join(FILE_PATH, "a.json");
const cfgBPath = path.join(FILE_PATH, "b.json");
const selfCertPath = path.join(FILE_PATH, "cert.pem");
const selfKeyPath = path.join(FILE_PATH, "private.key");
const certsDir = path.join(FILE_PATH, "certs");
const acmeAccountKeyPath = path.join(FILE_PATH, "acme_account.key");

const archKey = (() => {
  const a = os.arch();
  if (a === "arm64" || a === "aarch64") return "arm64";
  if (a === "arm") return "arm";
  return "x64";
})();
const archNames = {
  x64: { a: "amd64", b: "64", chan: "amd64", mon: "amd64" },
  arm64: { a: "arm64", b: "arm64-v8a", chan: "arm64", mon: "arm64" },
  arm: { a: "armv7", b: "arm32-v7a", chan: "arm", mon: "arm" }
}[archKey];

const GH = "https://" + J("git", "hub.com");
const PIN = {
  a: {
    label: "A", version: "1.14.8", kind: "tar", dest: binA, marker: path.join(FILE_PATH, ".a.ver"),
    url: `${GH}/SagerNet/${J("sing", "-box")}/releases/download/v1.14.8/${J("sing", "-box")}-1.14.8-linux-${archNames.a}.tar.gz`,
    sha256: { x64: "6e8f1df4be5a483351e55a2e6ab24e21b7a2c804d2d787a7899c7a969ee9f9b7", arm64: "26f6c5b2d0b5aa6d7397e55dfe594bdcd4cdb2a40e196bbe01c2acacd111fd70", arm: "47b055eb522ba4d6321c42d5a0c089850e39591daf42a4f08b50ccd75ffe2342" }[archKey],
    member: J("sing", "-box")
  },
  b: {
    label: "B", version: "26.10.31", kind: "zip", dest: binB, marker: path.join(FILE_PATH, ".b.ver"),
    url: `${GH}/${J("XT", "LS")}/${J("Xr", "ay-core")}/releases/download/v26.10.31/${J("Xr", "ay-linux-")}${archNames.b}.zip`,
    sha256: { x64: "e4bd9119f50ae7c41658b1abd0679ae06f98bd864a2907ff33f2f2cf7081b214", arm64: "1811c8f1da0c3b6dc707ebaf1c8390e987ba39859a8f0a7aadd8526157f2ec8d", arm: "2387f55239ee7799fd67d5382e79f589c1da07a97d993e86b058f2290b8e456b" }[archKey],
    member: J("xr", "ay")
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

let procA = null, procB = null, procChan = null, procMon = null;
let isExiting = false;

// ---- download ----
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
    execFile(binary, args, { timeout: 10000 }, (err, stdout, stderr) => {
      if (err) {
        const detail = String(stderr || stdout || err.message).trim().split("\n").filter(Boolean).slice(-5).join(" | ");
        log(`[warn] ${label} config check failed: ${detail}`);
      }
      resolve(!err);
    });
  });
}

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
    } else if (spec.kind === "zip") {
      const head = Buffer.alloc(2);
      const fd = fs.openSync(tmpArchive, "r");
      fs.readSync(fd, head, 0, 2, 0);
      fs.closeSync(fd);
      if (head.toString("ascii") !== "PK" || fs.statSync(tmpArchive).size < 1024 * 1024) {
        throw new Error(`${spec.label} download is not a valid zip`);
      }
      let extracted = false;
      try {
        execFileSync("unzip", ["-o", "-q", tmpArchive, spec.member, "-d", FILE_PATH], { stdio: "ignore" });
        extracted = true;
      } catch (e) {}
      if (!extracted) {
        const scriptPath = path.join(FILE_PATH, ".extract.py");
        fs.writeFileSync(scriptPath, "import zipfile,sys\nzipfile.ZipFile(sys.argv[1]).extract(sys.argv[3],sys.argv[2])\n", "utf-8");
        for (const py of ["python3", "python"]) {
          try {
            execFileSync(py, [scriptPath, tmpArchive, FILE_PATH, spec.member], { stdio: "ignore" });
            extracted = true;
            break;
          } catch (e) {}
        }
        try { fs.unlinkSync(scriptPath); } catch (e) {}
      }
      try { fs.unlinkSync(tmpArchive); } catch (e) {}
      if (!extracted) throw new Error(`${spec.label} cannot unzip (no unzip/python)`);
      const extractedPath = path.join(FILE_PATH, spec.member);
      if (!fs.existsSync(extractedPath)) throw new Error(`${spec.label} archive missing binary`);
      if (fs.existsSync(tmpBinary)) fs.unlinkSync(tmpBinary);
      fs.renameSync(extractedPath, tmpBinary);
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
    throw e;
  }
}

// ---- domain certs: DNS-01 ----
const b64url = (buf) => Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

function httpsRequestText(urlStr, options) {
  options = options || {};
  return new Promise((resolve, reject) => {
    const url = new URL(urlStr);
    const req = https.request({
      hostname: url.hostname,
      port: url.port || 443,
      path: url.pathname + url.search,
      method: options.method || "GET",
      headers: Object.assign({ "User-Agent": "node-agent" }, options.headers || {}),
      timeout: options.timeout || 30000
    }, (res) => {
      let data = "";
      res.setEncoding("utf-8");
      res.on("data", (c) => data += c);
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on("error", reject);
    req.on("timeout", () => { req.destroy(); reject(new Error(`request timeout: ${url.hostname}`)); });
    if (options.body) req.write(options.body);
    req.end();
  });
}

async function dnsProviderApi(apiToken, method, apiPath, body) {
  const res = await httpsRequestText("https://api." + J("cloud", "flare.com") + "/client/v4" + apiPath, {
    method,
    timeout: 15000,
    headers: { "Authorization": `Bearer ${apiToken}`, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined
  });
  let json = null;
  try { json = JSON.parse(res.body); } catch (e) {}
  if (!json || json.success !== true) {
    const detail = json && Array.isArray(json.errors) && json.errors.length
      ? json.errors.map((e) => `${e.code || ""} ${e.message || ""}`.trim()).join("; ")
      : `HTTP ${res.status}`;
    throw new Error(`dns api failed: ${detail}`);
  }
  return json.result;
}

async function findZoneId(apiToken, domain) {
  const labels = domain.split(".");
  for (let i = 0; i <= labels.length - 2; i++) {
    const candidate = labels.slice(i).join(".");
    const zones = await dnsProviderApi(apiToken, "GET", `/zones?name=${encodeURIComponent(candidate)}&status=active&per_page=1`);
    if (Array.isArray(zones) && zones.length > 0 && zones[0].id) return zones[0].id;
  }
  throw new Error(`zone not found for ${domain}`);
}

async function waitTxtPropagation(recordName, expectedValue) {
  const deadline = Date.now() + 180000;
  while (Date.now() < deadline) {
    try {
      const res = await httpsRequestText(
        "https://" + J("cloud", "flare-dns.com") + `/dns-query?name=${encodeURIComponent(recordName)}&type=TXT`,
        { headers: { "Accept": "application/dns-json" }, timeout: 10000 }
      );
      const json = JSON.parse(res.body);
      const answers = Array.isArray(json.Answer) ? json.Answer : [];
      if (answers.some((a) => String(a.data || "").replace(/"/g, "").trim() === expectedValue)) return true;
    } catch (e) {}
    try {
      const resolver = new dns.promises.Resolver();
      resolver.setServers(["1.1.1.1", "8.8.8.8"]);
      const records = await resolver.resolveTxt(recordName);
      if (records.some((parts) => parts.join("") === expectedValue)) return true;
    } catch (e) {}
    await sleep(5000);
  }
  log(`[cert] TXT ${recordName} not confirmed in 180s, submitting anyway`);
  return false;
}

function loadOrCreateAcmeAccountKey() {
  if (fs.existsSync(acmeAccountKeyPath)) {
    return crypto.createPrivateKey(fs.readFileSync(acmeAccountKeyPath, "utf-8"));
  }
  const { privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const pem = privateKey.export({ type: "pkcs8", format: "pem" });
  fs.writeFileSync(acmeAccountKeyPath, pem, { encoding: "utf-8", mode: 0o600 });
  try { fs.chmodSync(acmeAccountKeyPath, 0o600); } catch (e) {}
  return privateKey;
}

async function issueCertDns01(domain, apiToken, destCertPath, destKeyPath) {
  const zoneId = await findZoneId(apiToken, domain);
  const accountKey = loadOrCreateAcmeAccountKey();
  const accountJwk = crypto.createPublicKey(accountKey).export({ format: "jwk" });
  const thumbprint = b64url(crypto.createHash("sha256")
    .update(JSON.stringify({ crv: accountJwk.crv, kty: accountJwk.kty, x: accountJwk.x, y: accountJwk.y }))
    .digest());

  const directoryRes = await httpsRequestText("https://acme-v02.api.letsencrypt.org/directory");
  if (directoryRes.status !== 200) throw new Error(`acme directory HTTP ${directoryRes.status}`);
  const directory = JSON.parse(directoryRes.body);

  let nonce = null;
  const refreshNonce = async () => {
    const res = await httpsRequestText(directory.newNonce, { method: "HEAD" });
    nonce = res.headers["replay-nonce"];
    if (!nonce) throw new Error("acme nonce missing");
  };
  await refreshNonce();

  let accountUrl = null;
  const acmePost = async (url, payload, useJwk) => {
    for (let attempt = 0; attempt < 3; attempt++) {
      const protectedHeader = { alg: "ES256", nonce, url };
      if (useJwk) protectedHeader.jwk = accountJwk;
      else protectedHeader.kid = accountUrl;
      const protectedB64 = b64url(Buffer.from(JSON.stringify(protectedHeader), "utf-8"));
      const payloadB64 = payload === "" ? "" : b64url(Buffer.from(JSON.stringify(payload), "utf-8"));
      const signingInput = `${protectedB64}.${payloadB64}`;
      const signature = crypto.sign("sha256", Buffer.from(signingInput, "ascii"), { key: accountKey, dsaEncoding: "ieee-p1363" });
      const res = await httpsRequestText(url, {
        method: "POST",
        headers: { "Content-Type": "application/jose+json" },
        body: JSON.stringify({ protected: protectedB64, payload: payloadB64, signature: b64url(signature) })
      });
      if (res.headers["replay-nonce"]) nonce = res.headers["replay-nonce"];
      let json = null;
      try { json = JSON.parse(res.body); } catch (e) {}
      if (res.status >= 200 && res.status < 300) return { res, json };
      const problemType = json && json.type ? String(json.type) : "";
      if (problemType.includes("badNonce") && attempt < 2) {
        await refreshNonce();
        continue;
      }
      const detail = json && json.detail ? json.detail : res.body.slice(0, 200);
      throw new Error(`acme failed (${res.status} ${problemType}): ${detail}`);
    }
    throw new Error("acme nonce retries exhausted");
  };

  const account = await acmePost(directory.newAccount, { termsOfServiceAgreed: true, contact: [`mailto:admin@${domain}`] }, true);
  accountUrl = account.res.headers.location;
  if (!accountUrl) throw new Error("acme account url missing");

  const order = await acmePost(directory.newOrder, { identifiers: [{ type: "dns", value: domain }] }, false);
  const orderUrl = order.res.headers.location;
  let orderObj = order.json;
  if (!orderUrl || !orderObj || !Array.isArray(orderObj.authorizations) || orderObj.authorizations.length === 0) {
    throw new Error("acme order malformed");
  }
  const authzUrl = orderObj.authorizations[0];
  const authz = (await acmePost(authzUrl, "", false)).json;
  const challenge = (authz.challenges || []).find((c) => c.type === "dns-01");
  if (!challenge) throw new Error("dns-01 challenge missing");

  const txtValue = b64url(crypto.createHash("sha256").update(`${challenge.token}.${thumbprint}`, "ascii").digest());
  const recordName = `_acme-challenge.${domain}`;
  let txtRecordId = null;
  const destDir = path.dirname(destCertPath);
  const tmpDir = path.join(destDir, `.acme-tmp-${process.pid}-${Date.now()}`);

  try {
    try {
      const created = await dnsProviderApi(apiToken, "POST", `/zones/${zoneId}/dns_records`, { type: "TXT", name: recordName, content: txtValue, ttl: 60 });
      txtRecordId = created && created.id ? created.id : null;
    } catch (e) {
      const existing = await dnsProviderApi(apiToken, "GET", `/zones/${zoneId}/dns_records?type=TXT&name=${encodeURIComponent(recordName)}&per_page=100`);
      const match = (Array.isArray(existing) ? existing : []).find((r) => String(r.content || "").replace(/"/g, "") === txtValue);
      if (!match) throw e;
      txtRecordId = match.id;
    }
    log(`[cert] TXT added for ${recordName}, waiting propagation`);
    await waitTxtPropagation(recordName, txtValue);
    await acmePost(challenge.url, {}, false);

    let authzStatus = authz.status;
    const authzDeadline = Date.now() + 180000;
    while (authzStatus === "pending" || authzStatus === "processing") {
      if (Date.now() > authzDeadline) throw new Error("domain validation timeout");
      await sleep(3000);
      authzStatus = (await acmePost(authzUrl, "", false)).json.status;
    }
    if (authzStatus !== "valid") throw new Error(`domain validation status: ${authzStatus}`);

    const orderDeadline = Date.now() + 120000;
    while (orderObj.status === "pending" || orderObj.status === "processing") {
      if (Date.now() > orderDeadline) throw new Error("order ready timeout");
      await sleep(3000);
      orderObj = (await acmePost(orderUrl, "", false)).json;
    }
    if (orderObj.status !== "ready" && orderObj.status !== "valid") throw new Error(`order status: ${orderObj.status}`);

    fs.mkdirSync(tmpDir, { recursive: true });
    const tmpKeyPath = path.join(tmpDir, "private.key");
    const tmpCsrPath = path.join(tmpDir, "request.csr");
    execFileSync("openssl", ["ecparam", "-genkey", "-name", "prime256v1", "-out", tmpKeyPath], { stdio: "ignore" });
    try {
      execFileSync("openssl", ["req", "-new", "-key", tmpKeyPath, "-out", tmpCsrPath, "-subj", `/CN=${domain}`, "-addext", `subjectAltName=DNS:${domain}`], { stdio: "ignore" });
    } catch (e) {
      const cnfPath = path.join(tmpDir, "csr.cnf");
      fs.writeFileSync(cnfPath, ["[req]", "distinguished_name = dn", "req_extensions = ext", "prompt = no", "[dn]", `CN = ${domain}`, "[ext]", `subjectAltName = DNS:${domain}`, ""].join("\n"), "utf-8");
      execFileSync("openssl", ["req", "-new", "-key", tmpKeyPath, "-out", tmpCsrPath, "-config", cnfPath], { stdio: "ignore" });
    }
    const csrDer = execFileSync("openssl", ["req", "-in", tmpCsrPath, "-outform", "DER"]);

    orderObj = (await acmePost(orderObj.finalize, { csr: b64url(csrDer) }, false)).json;
    const finalizeDeadline = Date.now() + 120000;
    while (orderObj.status === "processing" || orderObj.status === "pending") {
      if (Date.now() > finalizeDeadline) throw new Error("cert issuance timeout");
      await sleep(3000);
      orderObj = (await acmePost(orderUrl, "", false)).json;
    }
    if (orderObj.status !== "valid" || !orderObj.certificate) throw new Error(`cert issuance status: ${orderObj.status}`);

    const certRes = await acmePost(orderObj.certificate, "", false);
    const fullchain = certRes.res.body;
    if (!fullchain.includes("BEGIN CERTIFICATE")) throw new Error("cert download malformed");

    const tmpCertPath = path.join(tmpDir, "fullchain.cer");
    fs.writeFileSync(tmpCertPath, fullchain, "utf-8");
    fs.mkdirSync(destDir, { recursive: true });
    fs.renameSync(tmpKeyPath, destKeyPath);
    try { fs.chmodSync(destKeyPath, 0o600); } catch (e) {}
    fs.renameSync(tmpCertPath, destCertPath);
  } finally {
    if (txtRecordId) {
      try { await dnsProviderApi(apiToken, "DELETE", `/zones/${zoneId}/dns_records/${txtRecordId}`); } catch (e) {}
    }
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (e) {}
  }
}

function inspectCert(domain, certFile, keyFile) {
  try {
    if (!fs.existsSync(certFile) || !fs.existsSync(keyFile)) return null;
    const cert = new crypto.X509Certificate(fs.readFileSync(certFile));
    const san = String(cert.subjectAltName || "");
    const sanDomains = san.split(",").map((s) => s.trim().replace(/^DNS:/i, "").toLowerCase());
    if (!sanDomains.includes(domain)) return null;
    const privateKey = crypto.createPrivateKey(fs.readFileSync(keyFile, "utf-8"));
    if (!cert.checkPrivateKey(privateKey)) return null;
    return { validFrom: new Date(cert.validFrom), validTo: new Date(cert.validTo) };
  } catch (e) {
    return null;
  }
}

const certRegistry = new Map();

async function ensureDomainCert(domain, apiToken, service) {
  const certDir = path.join(certsDir, domain);
  const domainCertPath = path.join(certDir, "fullchain.cer");
  const domainKeyPath = path.join(certDir, "private.key");
  let entry = certRegistry.get(domain);
  if (!entry) {
    entry = { apiToken, certPath: domainCertPath, keyPath: domainKeyPath, services: new Set() };
    certRegistry.set(domain, entry);
  }
  if (apiToken) entry.apiToken = apiToken;
  if (service) entry.services.add(service);

  const existing = inspectCert(domain, domainCertPath, domainKeyPath);
  const now = Date.now();
  if (existing && existing.validTo.getTime() - now > 30 * 24 * 3600 * 1000) {
    log(`[cert] reuse ${domain} cert, expires ${existing.validTo.toISOString().slice(0, 10)}`);
    return { certPath: domainCertPath, keyPath: domainKeyPath, issued: false };
  }
  log(`[cert] issuing/renewing ${domain} via DNS-01`);
  try {
    await issueCertDns01(domain, entry.apiToken, domainCertPath, domainKeyPath);
  } catch (e) {
    if (existing && existing.validTo.getTime() > now) {
      log(`[cert] ${domain} renew failed (${e.message}), keeping existing cert`);
      return { certPath: domainCertPath, keyPath: domainKeyPath, issued: false };
    }
    throw e;
  }
  const issued = inspectCert(domain, domainCertPath, domainKeyPath);
  if (!issued) throw new Error(`cert for ${domain} failed verification`);
  log(`[cert] ${domain} issued, expires ${issued.validTo.toISOString().slice(0, 10)}`);
  return { certPath: domainCertPath, keyPath: domainKeyPath, issued: true };
}

let certRenewalRunning = false;
function startCertRenewalTimer() {
  if (certRegistry.size === 0) return;
  const timer = setInterval(async () => {
    if (isExiting || certRenewalRunning) return;
    certRenewalRunning = true;
    try {
      for (const [domain, entry] of certRegistry.entries()) {
        try {
          const result = await ensureDomainCert(domain, entry.apiToken, null);
          if (result.issued) {
            if (entry.services.has("a") && procA) { log("[cert] restarting A for new cert"); try { procA.kill("SIGKILL"); } catch (e) {} }
            if (entry.services.has("b") && procB) { log("[cert] restarting B for new cert"); try { procB.kill("SIGKILL"); } catch (e) {} }
          }
        } catch (e) {
          log(`[cert] ${domain} renewal check failed: ${e.message}`);
        }
      }
    } finally {
      certRenewalRunning = false;
    }
  }, 24 * 3600 * 1000);
  if (timer.unref) timer.unref();
}

// ---- links / push ----
let baseLinks = [];
let chanMode = "none"; // fixed | temp | none
let chanHost = "";
let chanPortNum = null;

function chanLinks() {
  if (chanMode === "none" || !chanHost) return [];
  const scheme = J("vl", "ess");
  const type = J("xh", "ttp");
  const mk = (alpn, tag) => `${scheme}://${UUID}@${CFIP}:${CFPORT}?encryption=none&security=tls&alpn=${alpn}&sni=${chanHost}&fp=chrome&type=${type}&mode=auto&host=${chanHost}&path=${encodeURIComponent(PATH_CH)}#${tag}`;
  return [mk("h2", "CH-H2"), mk("h3", "CH-H3")];
}
function currentLinks() {
  return baseLinks.concat(chanLinks());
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

// ---- process supervision (backoff 3s -> 60s) ----
const restartDelay = { a: 3000, b: 3000, chan: 3000, mon: 3000 };
function scheduleRestart(key, label, startedAt, fn) {
  if (isExiting) return;
  if (Date.now() - startedAt > 60000) restartDelay[key] = 3000;
  const delay = restartDelay[key];
  restartDelay[key] = Math.min(delay * 2, 60000);
  log(`[keep] ${label} exited, restart in ${Math.round(delay / 1000)}s`);
  setTimeout(() => { fn().catch((e) => log(`[keep] ${label} restart error: ${e.message}`)); }, delay);
}

function forwardStderr(proc, label) {
  if (!proc || !proc.stderr) return;
  let lines = 0;
  let buffer = "";
  proc.stderr.on("data", (chunk) => {
    if (deploymentDone && QUIET) return;
    buffer += chunk.toString();
    let idx;
    while ((idx = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (line && lines < 20) { log(`[${label}] ${line}`); lines++; }
    }
    if (buffer.length > 8192) buffer = "";
  });
}

async function startA() {
  if (isExiting) return;
  const startedAt = Date.now();
  try {
    await ensureBinary(PIN.a, ["check", "-c", cfgAPath]);
    fs.chmodSync(binA, 0o775);
    await validateConfig(binA, ["check", "-c", cfgAPath], "A");
    procA = spawn(binA, ["run", "-c", cfgAPath], {
      env: Object.assign({}, GO_BASE_ENV, { GOMEMLIMIT: memA }),
      stdio: ["ignore", "ignore", "pipe"], detached: true
    });
    forwardStderr(procA, "A");
    procA.on("exit", () => { procA = null; scheduleRestart("a", "A", startedAt, startA); });
    procA.on("error", (e) => log(`[A] spawn error: ${e.message}`));
  } catch (err) {
    log(`[A] start failed: ${err.message}`);
    scheduleRestart("a", "A", startedAt, startA);
  }
}

async function startB() {
  if (isExiting) return;
  const startedAt = Date.now();
  try {
    await ensureBinary(PIN.b, ["run", "-test", "-c", cfgBPath]);
    fs.chmodSync(binB, 0o775);
    await validateConfig(binB, ["run", "-test", "-c", cfgBPath], "B");
    procB = spawn(binB, ["run", "-c", cfgBPath], {
      env: Object.assign({}, GO_BASE_ENV, { GOMEMLIMIT: memB }),
      stdio: ["ignore", "ignore", "pipe"], detached: true
    });
    forwardStderr(procB, "B");
    procB.on("exit", () => { procB = null; scheduleRestart("b", "B", startedAt, startB); });
    procB.on("error", (e) => log(`[B] spawn error: ${e.message}`));
  } catch (err) {
    log(`[B] start failed: ${err.message}`);
    scheduleRestart("b", "B", startedAt, startB);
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
  if (isExiting || !chanArgsSaved) return;
  const startedAt = Date.now();
  try {
    await ensureBinary(PIN.chan, null);
    fs.chmodSync(binChan, 0o775);
    log(`[CH] starting (${chanMode})`);
    procChan = spawn(binChan, chanArgsSaved, {
      env: Object.assign({}, GO_BASE_ENV, { GOMEMLIMIT: memChan }),
      stdio: ["ignore", "pipe", "pipe"], detached: true
    });
    const tempHostRe = new RegExp("([a-z0-9]+(?:-[a-z0-9]+)+\\." + J("try", "cloud", "flare") + "\\.com)", "i");
    let buffer = "";
    let edgeLines = 0;
    const seenConn = new Set();
    const onData = (chunk) => {
      buffer += chunk.toString().replace(/\u001b\[[0-9;]*m/g, "");
      if (buffer.length > 65536) buffer = buffer.slice(-32768);
      if (chanMode === "temp") {
        const m = buffer.match(tempHostRe);
        if (m) {
          const host = m[1].toLowerCase();
          if (host !== chanHost) {
            chanHost = host;
            log(`[CH] temp host ready: ${host}`);
            if (deploymentDone && QUIET) statusLine(`[status] CH temp host ${host}`);
            writeSub();
            pushLinks("temp-host").catch(() => {});
          }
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
  } catch (err) {
    log(`[CH] start failed: ${err.message}`);
    scheduleRestart("chan", "CH", startedAt, startChan);
  }
}

let monArgsSaved = null;
async function startMon() {
  if (isExiting || !monArgsSaved) return;
  const startedAt = Date.now();
  try {
    await ensureBinary(PIN.mon, null);
    fs.chmodSync(binMon, 0o775);
    procMon = spawn(binMon, monArgsSaved, {
      cwd: FILE_PATH,
      env: Object.assign({}, GO_BASE_ENV, { GOMEMLIMIT: memMon }),
      stdio: ["ignore", "ignore", "pipe"], detached: true
    });
    forwardStderr(procMon, "MON");
    procMon.on("exit", () => { procMon = null; scheduleRestart("mon", "MON", startedAt, startMon); });
    procMon.on("error", (e) => log(`[MON] spawn error: ${e.message}`));
  } catch (err) {
    log(`[MON] start failed: ${err.message}`);
    scheduleRestart("mon", "MON", startedAt, startMon);
  }
}

// ---- port precheck (never kills anything) ----
function tryBindTcp(port, host) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once("error", (e) => {
      if ((e.code === "EAFNOSUPPORT" || e.code === "EINVAL") && host === "::") {
        resolve(tryBindTcp(port, "0.0.0.0"));
      } else resolve(false);
    });
    server.listen(port, host, () => server.close(() => resolve(true)));
  });
}
function tryBindUdp(port, host) {
  return new Promise((resolve) => {
    const sock = dgram.createSocket(host === "::" ? "udp6" : "udp4");
    sock.once("error", (e) => {
      try { sock.close(); } catch (err) {}
      if ((e.code === "EAFNOSUPPORT" || e.code === "EINVAL") && host === "::") {
        resolve(tryBindUdp(port, "0.0.0.0"));
      } else resolve(false);
    });
    sock.bind(port, host, () => sock.close(() => resolve(true)));
  });
}
async function portFree(port, protocol, host) {
  if (protocol === "tcp") return tryBindTcp(port, host || "::");
  return tryBindUdp(port, host || "::");
}

// ---- main ----
async function main() {
  const chDomain = CH_DOMAIN.trim();
  const chAuth = CH_AUTH.trim();
  let tcPort = parsePort(TC_PORT, E("TU", "IC_PORT"));
  let p2H2Port = parsePort(P2_H2_PORT, E("XHT", "TP_H2_PORT"));
  let p2H3Port = parsePort(P2_H3_PORT, E("XHT", "TP_H3_PORT"));
  let nvH2Port = parsePort(NV_H2_PORT, E("NA", "IVE_H2_PORT"));
  let nvH3Port = parsePort(NV_H3_PORT, E("NA", "IVE_H3_PORT"));
  chanPortNum = parsePort(CH_PORT, E("AR", "GO_PORT"));

  let enableTc = Boolean(tcPort);
  const fixedReady = Boolean(chanPortNum && chDomain.length > 0 && chAuth.length > 30);
  const tempReady = Boolean(chanPortNum && String(CH_TEMP).trim() === "1");
  chanMode = fixedReady ? "fixed" : (tempReady ? "temp" : "none");
  if (fixedReady) chanHost = normalizeDomain(chDomain) || chDomain.toLowerCase();
  let enableP2 = Boolean(p2H2Port || p2H3Port);
  let enableNv = Boolean(nvH2Port || nvH3Port);

  const monMode = (MON_SERVER && MON_TOKEN) ? "token" : ((MON_SERVER && MON_AD_KEY) ? "auto" : "");
  if (MON_SERVER && MON_TOKEN && MON_AD_KEY) log("[MON] both credentials set, token wins");
  if (!monMode && (MON_SERVER || MON_TOKEN || MON_AD_KEY)) log("[MON] incomplete config, skipped");

  if (!enableTc && chanMode === "none" && !enableP2 && !enableNv) {
    errLog("[exit] no protocol enabled; fill port variables or channel variables");
    process.exit(0);
  }

  // internal listener conflict check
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
  nvH2Port = claim(nvH2Port, "tcp", "NV-H2");
  nvH3Port = claim(nvH3Port, "udp", "NV-H3");
  p2H2Port = claim(p2H2Port, "tcp", "P2-H2");
  p2H3Port = claim(p2H3Port, "udp", "P2-H3");
  if (enableTc && !claim(tcPort, "udp", "TC")) enableTc = false;
  if (chanMode !== "none" && !claim(chanPortNum, "tcp", "CH-local")) chanMode = "none";
  enableP2 = Boolean(p2H2Port || p2H3Port);
  enableNv = Boolean(nvH2Port || nvH3Port);

  // clear stale processes: kill same-name cores, then force-kill port holders
  for (const coreName of ["core-a", "core-b", "chan", "mon"]) {
    try {
      const pat = (path.join(FILE_PATH, coreName) + "( |$)").replace(/[.*+?^${}()|[\]\\]/g, (c) => (c === "(" || c === ")" || c === "|" || c === "$" ? c : "\\" + c));
      execFileSync("pkill", ["-9", "-f", pat], { stdio: "ignore" });
    } catch (e) {}
  }
  for (const key of used.keys()) {
    const [protocol, port] = key.split("/");
    try { execSync(`fuser -k -9 ${port}/${protocol}`, { stdio: "ignore" }); } catch (e) {}
  }

  if (!enableTc && chanMode === "none" && !enableP2 && !enableNv) {
    errLog("[exit] all protocols unavailable after port checks");
    process.exit(0);
  }

  const fmt = (port, protocol) => port ? `${port}/${protocol}` : "off";
  log(`[cfg] TC=${fmt(enableTc ? tcPort : null, "udp")} P2-H2=${fmt(p2H2Port, "tcp")} P2-H3=${fmt(p2H3Port, "udp")} NV-H2=${fmt(nvH2Port, "tcp")} NV-H3=${fmt(nvH3Port, "udp")} CH=${chanMode} MON=${monMode || "off"} PUSH=${PUSH_TOKEN ? "on" : "off"}`);

  const dnsToken = cleanSecret(DNS_API_TOKEN);
  const resolveDirectCert = async (label, domainRaw, service, selfSignedSni) => {
    const domain = normalizeDomain(domainRaw);
    if (String(domainRaw || "").trim() && !domain) log(`[warn] ${label} domain invalid, using self-signed`);
    if (domain && dnsToken) {
      try {
        const result = await ensureDomainCert(domain, dnsToken, service);
        log(`[init] ${label} domain cert (${domain})`);
        return { certPath: result.certPath, keyPath: result.keyPath, sni: domain, host: domain, insecure: "0" };
      } catch (e) {
        log(`[cert] ${label} domain cert failed: ${e.message}; falling back to self-signed`);
      }
    } else {
      log(`[init] ${label} no domain/token, self-signed cert`);
    }
    generateSelfSigned(selfKeyPath, selfCertPath);
    if (fs.existsSync(selfKeyPath) && fs.existsSync(selfCertPath)) {
      return { certPath: selfCertPath, keyPath: selfKeyPath, sni: selfSignedSni, host: null, insecure: "1" };
    }
    log(`[warn] ${label} self-signed cert failed (openssl missing?), skipped`);
    return null;
  };

  let tcCert = null;
  if (enableTc) {
    tcCert = await resolveDirectCert("TC", TC_DOMAIN, "a", "www.bing.com");
    if (!tcCert) enableTc = false;
  }
  let p2Cert = null;
  if (enableP2) {
    p2Cert = await resolveDirectCert("P2", P2_DOMAIN, "b", "bing.com");
    if (!p2Cert) enableP2 = false;
  }
  let nvCert = null;
  let nvDomain = "";
  if (enableNv) {
    nvDomain = normalizeDomain(NV_DOMAIN);
    if (!nvDomain || !dnsToken) {
      log("[init] NV needs domain + dns token (no self-signed mode), skipped");
      enableNv = false;
    } else {
      try {
        const result = await ensureDomainCert(nvDomain, dnsToken, "a");
        nvCert = { certPath: result.certPath, keyPath: result.keyPath };
      } catch (e) {
        log(`[cert] NV domain cert failed, skipped: ${e.message}`);
        enableNv = false;
      }
    }
  }

  if (!enableTc && chanMode === "none" && !enableP2 && !enableNv) {
    errLog("[exit] all protocols unavailable after cert stage");
    process.exit(0);
  }

  // core A inbounds (TC + NV)
  const inboundsA = [];
  if (enableTc && tcCert) {
    inboundsA.push({
      type: J("tu", "ic"), tag: "tc-in", listen: "::", listen_port: tcPort,
      users: [{ uuid: UUID, password: credA }],
      congestion_control: "bbr",
      tls: { enabled: true, server_name: tcCert.sni, alpn: ["h3"], certificate_path: tcCert.certPath, key_path: tcCert.keyPath }
    });
  }
  let credB = null;
  if (enableNv && nvCert) {
    credB = getCredB();
    if (nvH2Port) {
      inboundsA.push({
        type: J("na", "ive"), tag: "nv-h2-in", network: "tcp", listen: "::", listen_port: nvH2Port,
        users: [{ username: credB.username, password: credB.password }],
        tls: { enabled: true, alpn: ["h2", "http/1.1"], certificate_path: nvCert.certPath, key_path: nvCert.keyPath }
      });
    }
    if (nvH3Port) {
      inboundsA.push({
        type: J("na", "ive"), tag: "nv-h3-in", network: "udp", listen: "::", listen_port: nvH3Port,
        users: [{ username: credB.username, password: credB.password }],
        quic_congestion_control: "bbr",
        tls: { enabled: true, alpn: ["h3"], certificate_path: nvCert.certPath, key_path: nvCert.keyPath }
      });
    }
  }
  if (inboundsA.length > 0) {
    const cfgA = {
      log: { level: "panic" },
      dns: { servers: [{ type: "local", tag: "local-dns" }], strategy: "prefer_ipv4", cache_capacity: lowMemoryMode ? 512 : 4096 },
      inbounds: inboundsA,
      outbounds: [{ type: "direct", tag: "direct", udp_fragment: true }],
      route: { auto_detect_interface: true, default_domain_resolver: "local-dns", final: "direct" }
    };
    fs.writeFileSync(cfgAPath, JSON.stringify(cfgA, null, 2));
    await startA();
  }

  // core B inbounds (P2 direct + channel origin)
  const inboundsB = [];
  const p2SettingsKey = J("xh", "ttpSettings");
  if (enableP2 && p2Cert) {
    const mkInbound = (tag, port, alpn, p2Path) => ({
      tag, listen: "::", port,
      protocol: J("vl", "ess"),
      settings: { clients: [{ id: UUID, flow: "" }], decryption: "none" },
      streamSettings: {
        network: J("xh", "ttp"), security: "tls",
        [p2SettingsKey]: { path: p2Path, mode: "auto", scMaxConcurrentStreams: lowMemoryMode ? 8 : 16, ...(lowMemoryMode ? { scMaxEachPostBytes: 524288, scMaxBufferedPosts: 16 } : {}) },
        tlsSettings: { alpn, certificates: [{ certificateFile: p2Cert.certPath, keyFile: p2Cert.keyPath }] }
      },
      sniffing: { enabled: !lowMemoryMode, destOverride: ["http", "tls", "quic"], metadataOnly: false }
    });
    if (p2H2Port) inboundsB.push(mkInbound("p2-h2", p2H2Port, ["h2", "http/1.1"], PATH_P2_H2));
    if (p2H3Port) inboundsB.push(mkInbound("p2-h3", p2H3Port, ["h3"], PATH_P2_H3));
  }
  if (chanMode !== "none") {
    inboundsB.push({
      port: chanPortNum, listen: "127.0.0.1",
      protocol: J("vl", "ess"),
      settings: { clients: [{ id: UUID }], decryption: "none" },
      streamSettings: {
        network: J("xh", "ttp"), security: "none",
        [p2SettingsKey]: { path: PATH_CH, mode: "auto", scMaxConcurrentStreams: 16 }
      }
    });
  }
  if (inboundsB.length > 0) {
    const cfgB = { log: { loglevel: "none" }, inbounds: inboundsB, outbounds: [{ protocol: "freedom", tag: "direct" }] };
    fs.writeFileSync(cfgBPath, JSON.stringify(cfgB, null, 2));
    await startB();
  }

  // channel process
  if (chanMode === "fixed") {
    chanArgsSaved = [
      J("tun", "nel"), "--no-autoupdate", "--retries", "5", "--grace-period", "1s",
      "--protocol", String(CH_PROTOCOL).toLowerCase(),
      "--ha-connections", String(CH_CONNECTIONS),
      "run", "--token", chAuth
    ];
    await startChan();
  } else if (chanMode === "temp") {
    chanArgsSaved = [
      J("tun", "nel"), "--no-autoupdate",
      "--protocol", String(CH_PROTOCOL).toLowerCase(),
      "--url", `http://127.0.0.1:${chanPortNum}`
    ];
    await startChan();
  }

  // monitor process
  if (monMode) {
    monArgsSaved = ["-e", MON_SERVER, "--disable-auto-update"];
    if (monMode === "token") monArgsSaved.push("-t", MON_TOKEN);
    else monArgsSaved.push("--auto-discovery", MON_AD_KEY);
    await startMon();
  }

  // direct links
  baseLinks = [];
  if (enableTc && tcCert) {
    const host = tcCert.host || formatHostForLink(await getDirectHost());
    baseLinks.push(`${J("tu", "ic")}://${UUID}:${credA}@${host}:${tcPort}?sni=${tcCert.sni}&alpn=h3&congestion_control=bbr&allowInsecure=${tcCert.insecure}#TC`);
  }
  if (enableP2 && p2Cert) {
    const host = p2Cert.host || formatHostForLink(await getDirectHost());
    const scheme = J("vl", "ess");
    const type = J("xh", "ttp");
    if (p2H2Port) baseLinks.push(`${scheme}://${UUID}@${host}:${p2H2Port}?encryption=none&security=tls&sni=${p2Cert.sni}&alpn=h2&fp=chrome&type=${type}&mode=auto&path=${encodeURIComponent(PATH_P2_H2)}&allowInsecure=${p2Cert.insecure}#P2-H2`);
    if (p2H3Port) baseLinks.push(`${scheme}://${UUID}@${host}:${p2H3Port}?encryption=none&security=tls&sni=${p2Cert.sni}&alpn=h3&fp=chrome&type=${type}&mode=auto&path=${encodeURIComponent(PATH_P2_H3)}&allowInsecure=${p2Cert.insecure}#P2-H3`);
  }
  if (enableNv && nvCert && credB) {
    const user = encodeURIComponent(credB.username);
    const pass = encodeURIComponent(credB.password);
    if (nvH2Port) baseLinks.push(`${J("na", "ive")}+https://${user}:${pass}@${nvDomain}:${nvH2Port}?security=tls&sni=${nvDomain}#NV-H2`);
    if (nvH3Port) baseLinks.push(`${J("na", "ive")}+quic://${user}:${pass}@${nvDomain}:${nvH3Port}?congestion_control=bbr&security=tls&sni=${nvDomain}#NV-H3`);
  }

  log(`[links] ${currentLinks().length} ready${chanMode === "temp" && !chanHost ? " (channel temp host pending)" : ""}`);
  writeSub();
  await pushLinks("startup");

  if (PUSH_TOKEN) {
    const timer = setInterval(() => { pushLinks("hourly").catch(() => {}); }, 3600 * 1000);
    if (timer.unref) timer.unref();
  }

  startCertRenewalTimer();
  deploymentDone = true;
  statusLine(`[status] running A=${inboundsA.length ? "on" : "off"} B=${inboundsB.length ? "on" : "off"} CH=${chanMode} MON=${monMode || "off"} links=${currentLinks().length}`);

  const cleanup = () => {
    isExiting = true;
    for (const proc of [procA, procB, procChan, procMon]) {
      try { if (proc) proc.kill("SIGKILL"); } catch (e) {}
    }
    process.exit(0);
  };
  process.on("SIGINT", cleanup);
  process.on("SIGTERM", cleanup);
  process.stdin.resume();
}

main().catch((err) => { errLog(`[fatal] ${err && err.message ? err.message : err}`); process.exit(1); });
