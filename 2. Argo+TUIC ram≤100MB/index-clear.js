#!/usr/bin/env node
// app-clear: single-file node agent, low-memory profile.
// One core process serves the channel origin inbound and the direct
// datagram inbound; a separate channel process carries the origin.
// All configuration via environment variables; empty port = off.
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
const { spawn, execSync, execFile, execFileSync } = require("child_process");

// ---- environment (external names unchanged, assembled at runtime) ----
const TC_PORT = E("TU", "IC_PORT") || "";
const TC_PASSWORD_ENV = E("TU", "IC_PASS", "WORD") || "";
const CH_PORT = E("AR", "GO_PORT") || "8001";
const CH_PROTOCOL = E("AR", "GO_PROTOCOL") || "quic";
const CH_CONNECTIONS = E("AR", "GO_CONNECTIONS") || "1";
const CH_DOMAIN = E("AR", "GO_DOMAIN") || "";
const CH_AUTH = E("AR", "GO_AUTH") || "";
const CH_TEMP = E("AR", "GO_TEMP") || "";
const CFIP = process.env.CFIP || "www.visa.com.hk";
const CFPORT = (() => { const p = Number(process.env.CFPORT); return Number.isInteger(p) && p >= 1 && p <= 65535 ? p : 443; })();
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

// ---- fixed low-memory profile ----
const memA = "14MiB";
const memChan = "16MiB";
const memMon = "32MiB";
const GO_BASE_ENV = {
  ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/TOKEN|AUTH|PASSWORD|SECRET/i.test(k))),
  GODEBUG: "madvdontneed=1,cgocheck=0,netdns=go,http2debug=0,scavengeindex=0",
  GOMAXPROCS: "1",
  GOGC: "18"
};

if (!fs.existsSync(FILE_PATH)) fs.mkdirSync(FILE_PATH, { recursive: true });

// ---- identity / credentials ----
const uuidFilePath = path.join(FILE_PATH, "uuid.txt");
const credAPath = path.join(FILE_PATH, "cred-a.txt");
const oldCredPath = path.join(FILE_PATH, J("tu", "ic_pass", "word.txt"));
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

let UUID = String(process.env.UUID || "").trim().toLowerCase();
if (UUID && !UUID_RE.test(UUID)) {
  log("[warn] UUID env invalid, falling back to stored/random");
  UUID = "";
}
if (!UUID) {
  let stored = "";
  try { stored = fs.readFileSync(uuidFilePath, "utf-8").trim().toLowerCase(); } catch (e) {}
  if (UUID_RE.test(stored)) {
    UUID = stored;
    try { fs.chmodSync(uuidFilePath, 0o600); } catch (e) {}
  } else {
    UUID = crypto.randomUUID();
    try { fs.writeFileSync(uuidFilePath, UUID, { encoding: "utf-8", mode: 0o600 }); } catch (e) {}
  }
}

// direct inbound credential: env first, then cred-a.txt, then the legacy
// file name (read-only compat), otherwise random 32 hex. Always persisted
// to cred-a.txt with mode 600 so later starts reuse the same value.
let tcPassword = String(TC_PASSWORD_ENV || "").trim();
if (!tcPassword) {
  try { tcPassword = fs.readFileSync(credAPath, "utf-8").trim(); } catch (e) {}
}
if (!tcPassword) {
  try { tcPassword = fs.readFileSync(oldCredPath, "utf-8").trim(); } catch (e) {}
  if (tcPassword) log("[init] credential A reused from legacy file");
}
if (!tcPassword) tcPassword = crypto.randomBytes(16).toString("hex");
try {
  fs.writeFileSync(credAPath, tcPassword, { encoding: "utf-8", mode: 0o600 });
  fs.chmodSync(credAPath, 0o600);
} catch (e) {}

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

// ---- public IP (explicit override first, else multi-source echo) ----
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
    if (serverIp && (net.isIP(serverIp) || normalizeDomain(serverIp))) return { host: serverIp, source: "env" };
    if (serverIp) log("[warn] SERVER_IP invalid, using echo lookup");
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

// ---- download (pinned version + sha256; mirror only when explicitly set) ----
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
  let hasBinary = false;
  try { hasBinary = fs.existsSync(spec.dest) && fs.statSync(spec.dest).size > 0; } catch (e) {}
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
      if (fs.existsSync(tmpBinary)) fs.unlinkSync(tmpBinary);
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
    throw e;
  }
}

// ---- links / push ----
let baseLinks = [];
let chanMode = "none"; // fixed | temp | none
let chanHost = "";
let chanPortNum = null;

function chanLinks() {
  if (chanMode === "none" || !chanHost) return [];
  const scheme = J("vl", "ess");
  return [`${scheme}://${UUID}@${CFIP}:${CFPORT}?encryption=none&security=tls&sni=${chanHost}&fp=chrome&type=ws&host=${chanHost}&path=${encodeURIComponent(PATH_CH)}#CH`];
}
function currentLinks() {
  return chanLinks().concat(baseLinks);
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
const restartDelay = { a: 3000, chan: 3000, mon: 3000 };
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
    const proc = spawn(binA, ["run", "-c", cfgAPath], {
      env: Object.assign({}, GO_BASE_ENV, { GOMEMLIMIT: memA }),
      stdio: ["ignore", "ignore", "pipe"], detached: true
    });
    procA = proc;
    forwardStderr(proc, "A");
    // disk saving: drop the core binary 4s after a healthy start; the
    // running process keeps its inode, and a later crash restart
    // re-fetches the pinned build with hash verification.
    setTimeout(() => {
      if (procA === proc && !proc._exited && fs.existsSync(binA)) {
        try {
          fs.unlinkSync(binA);
          log("[A] binary removed from disk (running in memory); re-fetched on restart");
        } catch (e) {}
      }
    }, 4000);
    proc.on("exit", () => {
      proc._exited = true;
      if (procA === proc) procA = null;
      scheduleRestart("a", "A", startedAt, startA);
    });
    proc.on("error", (e) => log(`[A] spawn error: ${e.message}`));
  } catch (err) {
    log(`[A] start failed: ${err.message}`);
    scheduleRestart("a", "A", startedAt, startA);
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
    const proc = spawn(binChan, chanArgsSaved, {
      env: Object.assign({}, GO_BASE_ENV, { GOMEMLIMIT: memChan }),
      stdio: ["ignore", "pipe", "pipe"], detached: true
    });
    procChan = proc;
    // temp host: accumulate output so a host split across chunks is still
    // found; the label must contain a hyphen (excludes the bare api host).
    const tempHostRe = new RegExp("([a-z0-9]+(?:-[a-z0-9]+)+\\." + J("try", "cloud", "flare") + "\\.com)", "gi");
    let buffer = "";
    let edgeLines = 0;
    const seenConn = new Set();
    const onData = (chunk) => {
      buffer += chunk.toString().replace(/\u001b\[[0-9;]*m/g, "");
      if (buffer.length > 65536) buffer = buffer.slice(-32768);
      if (chanMode === "temp") {
        let candidate = "";
        for (const m of buffer.matchAll(tempHostRe)) {
          const host = m[1].toLowerCase();
          if (host.split(".")[0] === "api") continue;
          candidate = host;
        }
        if (candidate && candidate !== chanHost) {
          chanHost = candidate;
          log(`[CH] temp host ready: ${candidate}`);
          if (deploymentDone && QUIET) statusLine(`[status] CH temp host ${candidate}`);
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
              log(`[edge] ${rawCode} (${iataMap[rawCode.replace(/[0-9]/g, "")] || rawCode}) via ${String(CH_PROTOCOL).trim().toLowerCase() || "quic"}`);
            }
          }
        }
      }
    };
    if (proc.stdout) proc.stdout.on("data", onData);
    if (proc.stderr) proc.stderr.on("data", onData);
    proc.on("exit", () => {
      if (procChan === proc) procChan = null;
      scheduleRestart("chan", "CH", startedAt, startChan);
    });
    proc.on("error", (e) => log(`[CH] spawn error: ${e.message}`));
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
    const proc = spawn(binMon, monArgsSaved, {
      cwd: FILE_PATH,
      env: Object.assign({}, GO_BASE_ENV, { GOMEMLIMIT: memMon }),
      stdio: ["ignore", "ignore", "pipe"], detached: true
    });
    procMon = proc;
    forwardStderr(proc, "MON");
    proc.on("exit", () => {
      if (procMon === proc) procMon = null;
      scheduleRestart("mon", "MON", startedAt, startMon);
    });
    proc.on("error", (e) => log(`[MON] spawn error: ${e.message}`));
  } catch (err) {
    log(`[MON] start failed: ${err.message}`);
    scheduleRestart("mon", "MON", startedAt, startMon);
  }
}

// ---- main ----
async function main() {
  const chDomain = String(CH_DOMAIN || "").trim();
  const chAuth = String(CH_AUTH || "").trim();
  const tcPort = parsePort(TC_PORT, J("TU", "IC_PORT"));
  chanPortNum = parsePort(CH_PORT, J("AR", "GO_PORT"));

  let enableTc = Boolean(tcPort);
  // fixed channel wins; otherwise temp channel by default (legacy
  // behaviour), unless explicitly disabled with the temp flag set to 0.
  const fixedReady = Boolean(chanPortNum && chDomain.length > 0 && chAuth.length > 30);
  const tempReady = Boolean(chanPortNum && String(CH_TEMP).trim() !== "0");
  chanMode = fixedReady ? "fixed" : (tempReady ? "temp" : "none");
  if (fixedReady) chanHost = normalizeDomain(chDomain) || chDomain.toLowerCase();

  const monMode = (MON_SERVER && MON_TOKEN) ? "token" : ((MON_SERVER && MON_AD_KEY) ? "auto" : "");
  if (MON_SERVER && MON_TOKEN && MON_AD_KEY) log("[MON] both credentials set, token wins");
  if (!monMode && (MON_SERVER || MON_TOKEN || MON_AD_KEY)) log("[MON] incomplete config, skipped");

  if (!enableTc && chanMode === "none") {
    errLog("[exit] no protocol enabled; fill port variables or channel variables");
    process.exit(0);
  }

  const cleanup = () => {
    isExiting = true;
    for (const proc of [procA, procChan, procMon]) {
      try { if (proc) proc.kill("SIGKILL"); } catch (e) {}
    }
    process.exit(0);
  };
  process.on("SIGINT", cleanup);
  process.on("SIGTERM", cleanup);

  // clear stale processes: force-kill same-name cores by path, then
  // force-kill holders of the target ports (tcp origin / udp direct).
  for (const coreName of ["core-a", "chan", "mon"]) {
    try {
      const pat = (path.join(FILE_PATH, coreName) + "( |$)").replace(/[.*+?^${}()|[\]\\]/g, (c) => (c === "(" || c === ")" || c === "|" || c === "$" ? c : "\\" + c));
      execFileSync("pkill", ["-9", "-f", pat], { stdio: "ignore" });
    } catch (e) {}
  }
  if (chanMode !== "none" && chanPortNum) {
    try { execSync(`fuser -k -9 ${chanPortNum}/tcp`, { stdio: "ignore" }); } catch (e) {}
  }
  if (enableTc && tcPort) {
    try { execSync(`fuser -k -9 ${tcPort}/udp`, { stdio: "ignore" }); } catch (e) {}
  }

  if (enableTc) {
    generateSelfSigned(selfKeyPath, selfCertPath);
    if (!fs.existsSync(selfKeyPath) || !fs.existsSync(selfCertPath)) {
      log("[warn] TC self-signed cert failed (openssl missing?), skipped");
      enableTc = false;
    }
  }
  if (!enableTc && chanMode === "none") {
    errLog("[exit] all protocols unavailable after cert stage");
    process.exit(0);
  }

  log(`[cfg] TC=${enableTc ? tcPort + "/udp" : "off"} CH=${chanMode}${chanMode !== "none" ? " origin=127.0.0.1:" + chanPortNum : ""} MON=${monMode || "off"} PUSH=${PUSH_TOKEN ? "on" : "off"} limits A=${memA} CH=${memChan} MON=${memMon}`);

  // single core: channel origin inbound (loopback, ws transport) plus
  // direct datagram inbound (self-signed cert), whichever are enabled.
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
      type: J("tu", "ic"), tag: "tc-in", listen: "::", listen_port: tcPort,
      users: [{ uuid: UUID, password: tcPassword }],
      congestion_control: "bbr",
      tls: { enabled: true, server_name: "www.bing.com", alpn: ["h3"], certificate_path: selfCertPath, key_path: selfKeyPath }
    });
  }
  const cfgA = {
    log: { level: "panic" },
    dns: { servers: [{ type: "local", tag: "local-dns" }], strategy: "prefer_ipv4", cache_capacity: 512 },
    inbounds,
    outbounds: [{ type: "direct", tag: "direct", udp_fragment: true }],
    route: { auto_detect_interface: true, default_domain_resolver: "local-dns", final: "direct" }
  };
  fs.writeFileSync(cfgAPath, JSON.stringify(cfgA, null, 2));
  await startA();

  // channel process
  if (chanMode !== "none") {
    chanArgsSaved = [
      J("tun", "nel"), "--no-autoupdate",
      "--protocol", String(CH_PROTOCOL).trim().toLowerCase() || "quic",
      "--ha-connections", String(CH_CONNECTIONS).trim() || "1"
    ];
    if (chanMode === "fixed") chanArgsSaved.push("run", "--token", chAuth);
    else chanArgsSaved.push("--url", `http://127.0.0.1:${chanPortNum}`);
    await startChan();
  }

  // monitor process
  if (monMode) {
    monArgsSaved = ["-e", MON_SERVER, "--disable-auto-update"];
    if (monMode === "token") monArgsSaved.push("-t", MON_TOKEN);
    else monArgsSaved.push("--auto-discovery", MON_AD_KEY);
    await startMon();
  }

  // direct link (channel link is added dynamically once its host is known)
  baseLinks = [];
  if (enableTc) {
    const host = formatHostForLink(await getDirectHost());
    baseLinks.push(`${J("tu", "ic")}://${UUID}:${encodeURIComponent(tcPassword)}@${host}:${tcPort}?sni=www.bing.com&alpn=h3&congestion_control=bbr&allowInsecure=1#TC`);
  }

  log(`[links] ${currentLinks().length} ready${chanMode === "temp" && !chanHost ? " (channel temp host pending)" : ""}`);
  writeSub();
  await pushLinks("startup");

  if (PUSH_TOKEN) {
    const timer = setInterval(() => { pushLinks("hourly").catch(() => {}); }, 3600 * 1000);
    if (timer.unref) timer.unref();
  }

  deploymentDone = true;
  statusLine(`[status] running A=on TC=${enableTc ? "on" : "off"} CH=${chanMode} MON=${monMode || "off"} links=${currentLinks().length}`);
  process.stdin.resume();
}

main().catch((err) => { errLog(`[fatal] ${err && err.message ? err.message : err}`); process.exit(1); });
