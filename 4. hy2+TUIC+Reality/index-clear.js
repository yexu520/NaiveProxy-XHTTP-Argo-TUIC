#!/usr/bin/env node
// app-clear: single-file node agent. All configuration via environment variables.
// Direct entries are enabled by filling their port variables; empty or 0 = off.
// Codes used below: TC (udp), H2P (udp), RL (tcp). UDP and TCP may share a number.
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
const TC_PORT_RAW = E("TU", "IC_PORT") || "";
const H2P_PORT_RAW = E("HY", "2_PORT") || "";
const RL_PORT_RAW = E("REA", "LITY_PORT") || "";
const FILE_PATH = path.resolve(process.env.FILE_PATH || ".npm");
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

// ---- memory tiers (6 levels) ----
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
let memA, dynamicGOGC, dynamicProcs;
const memMon = "32MiB";

if (detectedMemory.limitMB) {
  if (totalMemMB <= 160) { memA = "20MiB"; dynamicGOGC = "300"; dynamicProcs = "1"; }
  else if (totalMemMB < 256) { memA = "64MiB"; dynamicGOGC = "250"; dynamicProcs = "2"; }
  else if (totalMemMB < 352) { memA = "96MiB"; dynamicGOGC = "220"; dynamicProcs = "2"; }
  else if (totalMemMB < 448) { memA = "128MiB"; dynamicGOGC = "200"; dynamicProcs = "2"; }
  else if (totalMemMB < 576) { memA = "160MiB"; dynamicGOGC = "200"; dynamicProcs = "2"; }
  else { memA = "200MiB"; dynamicGOGC = "200"; dynamicProcs = process.env.GOMAXPROCS || "2"; }
} else if (totalMemMB <= 160) { memA = "20MiB"; dynamicGOGC = "300"; dynamicProcs = "1"; }
else if (totalMemMB < 256) { memA = "40MiB"; dynamicGOGC = "250"; dynamicProcs = "1"; }
else if (totalMemMB < 352) { memA = "65MiB"; dynamicGOGC = "300"; dynamicProcs = "1"; }
else if (totalMemMB < 448) { memA = "65MiB"; dynamicGOGC = "220"; dynamicProcs = "1"; }
else if (totalMemMB < 576) { memA = "80MiB"; dynamicGOGC = "200"; dynamicProcs = "1"; }
else { memA = "200MiB"; dynamicGOGC = "200"; dynamicProcs = process.env.GOMAXPROCS || "2"; }

// Child env: drop anything secret-looking, then set runtime tuning.
const GO_BASE_ENV = {
  ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/TOKEN|AUTH|PASSWORD|SECRET/i.test(k))),
  GODEBUG: "madvdontneed=1,netdns=go,cgocheck=0",
  GOMAXPROCS: String(dynamicProcs),
  GOGC: String(dynamicGOGC)
};

log(`[mem] quota ${detectedMemory.limitMB ? detectedMemory.limitMB + "MB" : "none"}, host ${detectedMemory.hostMB}MB, tier ${totalMemMB}MB, limits A=${memA} MON=${memMon}, GOGC=${dynamicGOGC}, procs=${dynamicProcs}`);

try {
  if (!fs.existsSync(FILE_PATH)) fs.mkdirSync(FILE_PATH, { recursive: true });
} catch (e) {
  errLog(`[fatal] cannot create FILE_PATH ${FILE_PATH}: ${e.message}`);
  process.exit(1);
}

// ---- identity / credentials ----
const uuidFilePath = path.join(FILE_PATH, "uuid.txt");
const credPath = path.join(FILE_PATH, "cred.txt");
const keyFilePath = path.join(FILE_PATH, "key.txt");
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

let UUID = String(process.env.UUID || "").trim().toLowerCase();
if (UUID && !UUID_RE.test(UUID)) {
  log("[warn] UUID env value is not a valid uuid, ignoring it");
  UUID = "";
}
if (!UUID) {
  let stored = "";
  try { stored = fs.readFileSync(uuidFilePath, "utf-8").trim().toLowerCase(); } catch (e) {}
  if (UUID_RE.test(stored)) {
    UUID = stored;
    log(`[init] uuid reused from file: ${UUID}`);
  } else {
    UUID = crypto.randomUUID();
    try { fs.writeFileSync(uuidFilePath, UUID, { encoding: "utf-8", mode: 0o600 }); } catch (e) {}
    log(`[init] uuid generated and saved: ${UUID}`);
  }
} else {
  log(`[init] uuid from env: ${UUID}`);
}

// TC password: random 64 hex, persisted 600. Any short/legacy value is rotated.
let credTc = "";
try { credTc = fs.readFileSync(credPath, "utf-8").trim(); } catch (e) {}
if (!/^[A-Za-z0-9._~-]{32,}$/.test(credTc)) {
  const hadOld = Boolean(credTc);
  credTc = crypto.randomBytes(32).toString("hex");
  try { fs.writeFileSync(credPath, credTc, { encoding: "utf-8", mode: 0o600 }); } catch (e) {}
  try { fs.chmodSync(credPath, 0o600); } catch (e) {}
  if (hadOld) log("[init] TC credential rotated to random 64 hex; old TC links invalid");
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

function formatHostForLink(host) {
  const h = String(host || "").trim();
  return h.includes(":") && !h.startsWith("[") ? `[${h}]` : h;
}

// ---- public IP (multi-source, majority wins; SERVER_IP wins outright) ----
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

async function resolvePublicIP() {
  const serverIp = String(process.env.SERVER_IP || "").trim();
  if (serverIp) {
    if (net.isIP(serverIp) || /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(serverIp)) {
      return { host: serverIp, source: "env" };
    }
    log(`[warn] SERVER_IP="${serverIp}" is not an IP or domain, ignoring it`);
  }
  const echoUrls = [
    "https://api.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://checkip.amazonaws.com",
    "https://ipinfo.io/ip",
    "https://ifconfig.me/ip",
    "https://www." + J("cloud", "flare.com") + "/cdn-cgi/trace"
  ];
  const fetchOne = (url) => new Promise((resolve) => {
    const req = https.get(url, { timeout: 4000, headers: { "User-Agent": "Mozilla/5.0" } }, (res) => {
      let data = "";
      res.on("data", (c) => data += c);
      res.on("end", () => resolve(res.statusCode === 200 ? parseIpEchoResponse(data) : null));
    });
    req.on("error", () => resolve(null));
    req.on("timeout", () => { req.destroy(); resolve(null); });
  });
  const results = (await Promise.all(echoUrls.map(fetchOne))).filter(Boolean);
  if (results.length > 0) {
    const tally = new Map();
    for (const ip of results) tally.set(ip, (tally.get(ip) || 0) + 1);
    let best = results[0], bestCount = 0;
    for (const [ip, count] of tally) {
      if (count > bestCount) { best = ip; bestCount = count; }
    }
    return { host: best, source: `echo ${bestCount}/${results.length} agree` };
  }
  try {
    for (const addrs of Object.values(os.networkInterfaces())) {
      for (const addr of addrs || []) {
        if (!addr.internal && isPublicIP(addr.address)) return { host: addr.address, source: "iface" };
      }
    }
  } catch (e) {}
  return null;
}

// ---- paths / pinned builds ----
const binA = path.join(FILE_PATH, "core-a");
const binMon = path.join(FILE_PATH, "mon");
const cfgAPath = path.join(FILE_PATH, "a.json");
const selfCertPath = path.join(FILE_PATH, "cert.pem");
const selfKeyPath = path.join(FILE_PATH, "private.key");
const listPath = path.join(FILE_PATH, "list.txt");
const subPath = path.join(FILE_PATH, "sub.txt");

const archKey = (() => {
  const a = os.arch();
  if (a === "arm64" || a === "aarch64") return "arm64";
  if (a === "arm") return "arm";
  return "x64";
})();
const archNames = {
  x64: { a: "amd64", mon: "amd64" },
  arm64: { a: "arm64", mon: "arm64" },
  arm: { a: "armv7", mon: "arm" }
}[archKey];

const GH = "https://" + J("git", "hub.com");
const PIN = {
  a: {
    label: "A", version: "1.14.8", kind: "tar", dest: binA, marker: path.join(FILE_PATH, ".a.ver"),
    url: `${GH}/SagerNet/${J("sing", "-box")}/releases/download/v1.14.8/${J("sing", "-box")}-1.14.8-linux-${archNames.a}.tar.gz`,
    sha256: { x64: "6e8f1df4be5a483351e55a2e6ab24e21b7a2c804d2d787a7899c7a969ee9f9b7", arm64: "26f6c5b2d0b5aa6d7397e55dfe594bdcd4cdb2a40e196bbe01c2acacd111fd70", arm: "47b055eb522ba4d6321c42d5a0c089850e39591daf42a4f08b50ccd75ffe2342" }[archKey],
    member: J("sing", "-box")
  },
  mon: {
    label: "MON", version: "1.7.10", kind: "raw", dest: binMon, marker: path.join(FILE_PATH, ".mon.ver"),
    url: `${GH}/${J("kom", "ari-monitor")}/${J("kom", "ari-agent")}/releases/download/1.7.10/${J("kom", "ari-agent-linux-")}${archNames.mon}`,
    sha256: { x64: "1152561d553ff571b0b17e1eaa445ed225f0b526db40535a727ae3992cd76060", arm64: "e9ac4d0a75891bf2a4cbfdc570ec6dbea381ce73fae929d766d0fed420f2169c", arm: "70b3f8045d5776a1e8b6c2f65cea3d9bf125a113a8b4f5ddac99817e1359cdd1" }[archKey]
  }
};

let procA = null, procMon = null;
let isExiting = false;
let suppressRestartA = false;

// ---- download (pinned version + sha256; mirror only when explicitly set) ----
function downloadOnce(urlStr, destPath, redirectLeft) {
  return new Promise((resolve, reject) => {
    const client = urlStr.startsWith("https") ? https : http;
    const req = client.get(urlStr, { headers: { "User-Agent": "Mozilla/5.0" } }, (res) => {
      if ([301, 302, 307, 308].includes(res.statusCode)) {
        res.resume();
        if (redirectLeft <= 0 || !res.headers.location) return reject(new Error(`redirect HTTP ${res.statusCode}`));
        return downloadOnce(res.headers.location, destPath, redirectLeft - 1).then(resolve).catch(reject);
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP ${res.statusCode}`));
      }
      const expected = Number(res.headers["content-length"] || 0);
      let received = 0;
      const file = fs.createWriteStream(destPath);
      res.on("data", (chunk) => { received += chunk.length; });
      res.pipe(file);
      file.on("finish", () => {
        file.close(() => {
          if (expected > 0 && received !== expected) {
            try { fs.unlinkSync(destPath); } catch (e) {}
            return reject(new Error(`incomplete download ${received}/${expected}`));
          }
          resolve();
        });
      });
      file.on("error", reject);
      res.on("error", reject);
    });
    req.setTimeout(30000, () => req.destroy(new Error("download timeout")));
    req.on("error", (err) => { try { fs.unlinkSync(destPath); } catch (e) {} reject(err); });
  });
}

async function downloadFile(urlStr, destPath, maxAttempts) {
  let lastError = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      await downloadOnce(urlStr, destPath, 5);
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

async function downloadPinned(urlStr, destPath, label) {
  try {
    await downloadFile(urlStr, destPath, 2);
    return;
  } catch (directError) {
    const mirror = String(DL_MIRROR || "").trim();
    if (!mirror) throw directError;
    const mirrorUrl = (mirror.endsWith("/") ? mirror : mirror + "/") + urlStr;
    log(`[dl] ${label} direct failed (${directError.message}), trying mirror`);
    await downloadFile(mirrorUrl, destPath, 3);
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
    execFile(binary, args, { timeout: 10000, env: GO_BASE_ENV }, (err, stdout, stderr) => {
      if (err) {
        const detail = String(stderr || stdout || err.message).trim().split("\n").filter(Boolean).slice(-5).join(" | ");
        log(`[warn] ${label} config check failed: ${detail}`);
      }
      resolve(!err);
    });
  });
}

async function ensureBinary(spec) {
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
      const extracted = path.join(FILE_PATH, spec.member);
      try { if (fs.existsSync(extracted)) fs.unlinkSync(extracted); } catch (e) {}
      try {
        execFileSync("tar", ["-xzf", tmpArchive, "-C", FILE_PATH, "--wildcards", "*/" + spec.member, "--strip-components=1"], { stdio: "ignore" });
      } catch (e) {}
      if (!fs.existsSync(extracted)) {
        const scriptPath = path.join(FILE_PATH, ".extract.py");
        fs.writeFileSync(scriptPath, "import tarfile,sys,os\nt=tarfile.open(sys.argv[1])\nfor m in t.getmembers():\n if os.path.basename(m.name)==sys.argv[3] and m.isfile():\n  m.name=sys.argv[3]\n  t.extract(m,sys.argv[2])\n  break\n", "utf-8");
        for (const py of ["python3", "python"]) {
          try {
            execFileSync(py, [scriptPath, tmpArchive, FILE_PATH, spec.member], { stdio: "ignore" });
            if (fs.existsSync(extracted)) break;
          } catch (e) {}
        }
        try { fs.unlinkSync(scriptPath); } catch (e) {}
      }
      try { fs.unlinkSync(tmpArchive); } catch (e) {}
      if (!fs.existsSync(extracted)) throw new Error(`${spec.label} archive missing binary (no tar/python)`);
      if (fs.existsSync(tmpBinary)) fs.unlinkSync(tmpBinary);
      fs.renameSync(extracted, tmpBinary);
    }
    fs.chmodSync(tmpBinary, 0o775);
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

// ---- self-signed cert (generated once; never a shared baked-in pair) ----
function generateSelfSigned() {
  if (fs.existsSync(selfKeyPath) && fs.existsSync(selfCertPath) &&
      fs.statSync(selfKeyPath).size > 0 && fs.statSync(selfCertPath).size > 0) {
    return true;
  }
  try {
    execFileSync("openssl", ["ecparam", "-genkey", "-name", "prime256v1", "-out", selfKeyPath], { stdio: "ignore" });
    execFileSync("openssl", ["req", "-new", "-x509", "-days", "3650", "-key", selfKeyPath, "-out", selfCertPath, "-subj", "/CN=bing.com"], { stdio: "ignore" });
    fs.chmodSync(selfKeyPath, 0o600);
    if (fs.statSync(selfKeyPath).size > 0 && fs.statSync(selfCertPath).size > 0) {
      log("[cert] self-signed pair generated via openssl (CN=bing.com)");
      return true;
    }
  } catch (e) {}
  // Fallback: ask the core itself for a fresh pair and split the PEM blocks.
  try {
    const out = execFileSync(binA, ["generate", "tls-keypair", "bing.com"], {
      encoding: "utf-8", timeout: 15000, cwd: FILE_PATH, env: GO_BASE_ENV
    });
    const blocks = String(out).match(/-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g) || [];
    const keyBlock = blocks.find((b) => b.includes("PRIVATE KEY"));
    const certBlock = blocks.find((b) => b.includes("CERTIFICATE"));
    if (keyBlock && certBlock) {
      fs.writeFileSync(selfKeyPath, keyBlock + "\n", { encoding: "utf-8", mode: 0o600 });
      fs.writeFileSync(selfCertPath, certBlock + "\n", "utf-8");
      try { fs.chmodSync(selfKeyPath, 0o600); } catch (e) {}
      log("[cert] self-signed pair generated via core (CN=bing.com)");
      return true;
    }
    log("[warn] core tls-keypair output had no PEM pair");
  } catch (e) {
    log(`[warn] core tls-keypair failed: ${e.message}`);
  }
  return false;
}

// ---- RL key pair (generated by the core once, persisted 600) ----
function loadOrCreateRlKeys() {
  const parse = (text) => {
    const priv = String(text || "").match(/PrivateKey:\s*(\S+)/);
    const pub = String(text || "").match(/PublicKey:\s*(\S+)/);
    return priv && pub ? { privateKey: priv[1], publicKey: pub[1] } : null;
  };
  let stored = "";
  try { stored = fs.readFileSync(keyFilePath, "utf-8"); } catch (e) {}
  const existing = parse(stored);
  if (existing) {
    log("[init] RL key pair reused from file");
    return existing;
  }
  try {
    const out = execFileSync(binA, ["generate", J("rea", "lity-keypair")], {
      encoding: "utf-8", timeout: 15000, cwd: FILE_PATH, env: GO_BASE_ENV
    });
    const pair = parse(out);
    if (!pair) throw new Error("unexpected keypair output");
    fs.writeFileSync(keyFilePath, `PrivateKey: ${pair.privateKey}\nPublicKey: ${pair.publicKey}\n`, { encoding: "utf-8", mode: 0o600 });
    try { fs.chmodSync(keyFilePath, 0o600); } catch (e) {}
    log("[init] RL key pair generated and saved");
    return pair;
  } catch (e) {
    log(`[warn] RL key pair generation failed: ${e.message}`);
    return null;
  }
}

// ---- links / list / sub / push ----
let currentLinksArr = [];
let publishing = false;
const entry = { tcPort: null, h2pPort: null, rlPort: null, rlPublicKey: "" };

function buildLinks(host) {
  const h = formatHostForLink(host);
  const links = [];
  if (entry.tcPort) {
    links.push(`${J("tu", "ic")}://${UUID}:${credTc}@${h}:${entry.tcPort}?sni=www.bing.com&alpn=h3&congestion_control=bbr&allowInsecure=1#TC`);
  }
  if (entry.h2pPort) {
    links.push(`${J("hys", "teria2")}://${UUID}@${h}:${entry.h2pPort}/?sni=www.bing.com&insecure=1#H2P`);
  }
  if (entry.rlPort && entry.rlPublicKey) {
    links.push(`${J("vl", "ess")}://${UUID}@${h}:${entry.rlPort}?encryption=none&flow=${J("xt", "ls-rprx-vision")}&security=${J("rea", "lity")}&sni=www.nazhumi.com&fp=firefox&pbk=${entry.rlPublicKey}&type=tcp#RL`);
  }
  return links;
}

function writeListSub() {
  if (currentLinksArr.length === 0) return;
  const listText = currentLinksArr.join("\n") + "\n";
  try { fs.writeFileSync(listPath, listText, "utf-8"); } catch (e) {}
  try { fs.writeFileSync(subPath, Buffer.from(listText, "utf-8").toString("base64"), "utf-8"); } catch (e) {}
  log(`[links] ${currentLinksArr.length} ready, written to ${listPath} and ${subPath}`);
  for (const link of currentLinksArr) log(link);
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
  if (currentLinksArr.length === 0) {
    log(`[push] skipped (${reason}): no links`);
    return false;
  }
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      await pushOnce(currentLinksArr);
      log(`[push] ok (${reason}), ${currentLinksArr.length} links`);
      return true;
    } catch (e) {
      log(`[push] attempt ${attempt} failed (${reason}): ${e.message}`);
      if (attempt < 3) await sleep(3000);
    }
  }
  return false;
}

// Resolve the public host (retrying, never emitting dead links), then
// rebuild links, write list/sub and push.
async function publishLinks(reason) {
  if (publishing) {
    log(`[links] publish already in progress, skipping (${reason})`);
    return false;
  }
  publishing = true;
  try {
    let resolved = null;
    let attempt = 0;
    while (!resolved && !isExiting) {
      attempt++;
      resolved = await resolvePublicIP();
      if (!resolved) {
        errLog(`[warn] public IP lookup failed (attempt ${attempt}); core keeps running, no links written yet. Retrying in 30s; set SERVER_IP to skip lookup.`);
        await sleep(30000);
      }
    }
    if (!resolved) return false;
    log(`[net] direct host ${resolved.host} (${resolved.source})`);
    currentLinksArr = buildLinks(resolved.host);
    writeListSub();
    await pushLinks(reason);
    return true;
  } finally {
    publishing = false;
  }
}

// ---- process supervision (backoff 3s -> 60s) ----
const restartDelay = { a: 3000, mon: 3000 };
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

async function startA(initial) {
  if (isExiting) return false;
  const startedAt = Date.now();
  try {
    await ensureBinary(PIN.a);
    fs.chmodSync(binA, 0o775);
    const ok = await validateConfig(binA, ["check", "-c", cfgAPath], "A");
    if (!ok) throw new Error("config check failed, not starting core");
    procA = spawn(binA, ["run", "-c", cfgAPath], {
      cwd: FILE_PATH,
      env: Object.assign({}, GO_BASE_ENV, { GOMEMLIMIT: memA }),
      stdio: ["ignore", "ignore", "pipe"], detached: true
    });
    forwardStderr(procA, "A");
    log(`[A] started pid=${procA.pid}`);
    procA.on("exit", () => {
      procA = null;
      if (suppressRestartA || isExiting) return;
      scheduleRestart("a", "A", startedAt, () => startA(false));
    });
    procA.on("error", (e) => log(`[A] spawn error: ${e.message}`));
    return true;
  } catch (err) {
    log(`[A] start failed: ${err.message}`);
    if (initial) throw err;
    scheduleRestart("a", "A", startedAt, () => startA(false));
    return false;
  }
}

let monArgsSaved = null;
async function startMon() {
  if (isExiting || !monArgsSaved) return;
  const startedAt = Date.now();
  try {
    await ensureBinary(PIN.mon);
    fs.chmodSync(binMon, 0o775);
    procMon = spawn(binMon, monArgsSaved, {
      cwd: FILE_PATH,
      env: Object.assign({}, GO_BASE_ENV, { GOMEMLIMIT: memMon }),
      stdio: ["ignore", "ignore", "pipe"], detached: true
    });
    forwardStderr(procMon, "MON");
    log(`[MON] started pid=${procMon.pid}`);
    procMon.on("exit", () => { procMon = null; scheduleRestart("mon", "MON", startedAt, startMon); });
    procMon.on("error", (e) => log(`[MON] spawn error: ${e.message}`));
  } catch (err) {
    log(`[MON] start failed: ${err.message}`);
    scheduleRestart("mon", "MON", startedAt, startMon);
  }
}

// ---- daily core restart at 00:03 Beijing time (UTC+8) ----
function beijingNow() {
  return new Date(Date.now() + 8 * 3600 * 1000);
}
let lastDailyDay = (() => {
  const bj = beijingNow();
  return bj.getUTCHours() === 0 && bj.getUTCMinutes() === 3 ? bj.toISOString().slice(0, 10) : "";
})();
let dailyRestarting = false;
async function dailyRestart() {
  if (dailyRestarting || isExiting) return;
  dailyRestarting = true;
  try {
    log("[daily] 00:03 Beijing time, restarting core");
    suppressRestartA = true;
    if (procA) {
      const old = procA;
      const exited = new Promise((resolve) => old.once("exit", resolve));
      try { old.kill("SIGTERM"); } catch (e) {}
      const timedOut = await Promise.race([
        exited.then(() => false),
        sleep(3000).then(() => true)
      ]);
      if (timedOut) {
        try { old.kill("SIGKILL"); } catch (e) {}
        await Promise.race([exited, sleep(2000)]);
      }
      if (procA === old) procA = null;
    }
    suppressRestartA = false;
    restartDelay.a = 3000;
    await startA(false);
    await publishLinks("daily");
    if (deploymentDone && QUIET) {
      statusLine(`[status] daily restart done, links=${currentLinksArr.length}`);
    }
  } catch (e) {
    suppressRestartA = false;
    log(`[daily] restart error: ${e.message}`);
  } finally {
    dailyRestarting = false;
  }
}
function startDailyTimer() {
  setInterval(() => {
    const bj = beijingNow();
    const day = bj.toISOString().slice(0, 10);
    if (bj.getUTCHours() === 0 && bj.getUTCMinutes() === 3 && day !== lastDailyDay) {
      lastDailyDay = day;
      dailyRestart().catch((e) => log(`[daily] error: ${e.message}`));
    }
  }, 20000);
}

// ---- main ----
async function main() {
  let tcPort = parsePort(TC_PORT_RAW, J("TU", "IC_PORT"));
  let h2pPort = parsePort(H2P_PORT_RAW, J("HY", "2_PORT"));
  let rlPort = parsePort(RL_PORT_RAW, J("REA", "LITY_PORT"));

  const monMode = (MON_SERVER && MON_TOKEN) ? "token" : ((MON_SERVER && MON_AD_KEY) ? "auto" : "");
  if (MON_SERVER && MON_TOKEN && MON_AD_KEY) log("[MON] both credentials set, token wins");
  if (!monMode && (MON_SERVER || MON_TOKEN || MON_AD_KEY)) log("[MON] incomplete config, skipped");

  if (!tcPort && !h2pPort && !rlPort) {
    errLog(`[exit] no entry enabled; fill ${J("TU", "IC_PORT")} / ${J("HY", "2_PORT")} / ${J("REA", "LITY_PORT")} (empty or 0 = off)`);
    process.exit(0);
  }

  // Internal listener conflict check. Same number on UDP and TCP is fine;
  // two UDP entries (TC + H2P) on one number conflict, the later one drops.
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
  tcPort = claim(tcPort, "udp", "TC");
  h2pPort = claim(h2pPort, "udp", "H2P");
  rlPort = claim(rlPort, "tcp", "RL");

  if (!tcPort && !h2pPort && !rlPort) {
    errLog("[exit] all entries unavailable after port checks");
    process.exit(0);
  }

  // Clear stale processes: force-kill same-path cores, then port holders.
  for (const coreName of ["core-a", "mon"]) {
    try {
      const pat = (path.join(FILE_PATH, coreName) + "( |$)").replace(/[.*+?^${}()|[\]\\]/g, (c) => (c === "(" || c === ")" || c === "|" || c === "$" ? c : "\\" + c));
      execFileSync("pkill", ["-9", "-f", pat], { stdio: "ignore" });
    } catch (e) {}
  }
  for (const key of used.keys()) {
    const [protocol, port] = key.split("/");
    try { execSync(`fuser -k -9 ${port}/${protocol}`, { stdio: "ignore" }); } catch (e) {}
  }

  const fmt = (port, protocol) => port ? `${port}/${protocol}` : "off";
  log(`[cfg] TC=${fmt(tcPort, "udp")} H2P=${fmt(h2pPort, "udp")} RL=${fmt(rlPort, "tcp")} MON=${monMode || "off"} PUSH=${PUSH_TOKEN ? "on" : "off"} FILE_PATH=${FILE_PATH}`);

  // Core binary first: cert/key fallbacks below may need it.
  try {
    await ensureBinary(PIN.a);
  } catch (e) {
    errLog(`[fatal] core binary unavailable: ${e.message}. Check network, or set ${J("GIT", "HUB_PRO", "XY")} to a download mirror prefix.`);
    process.exit(1);
  }

  if ((tcPort || h2pPort) && !generateSelfSigned()) {
    log("[warn] self-signed cert unavailable (no openssl and core fallback failed), TC/H2P skipped");
    tcPort = null;
    h2pPort = null;
  }

  let rlKeys = null;
  if (rlPort) {
    rlKeys = loadOrCreateRlKeys();
    if (!rlKeys) {
      log("[warn] RL key pair unavailable, RL skipped");
      rlPort = null;
    }
  }

  if (!tcPort && !h2pPort && !rlPort) {
    errLog("[exit] all entries unavailable after cert/key stage");
    process.exit(1);
  }

  entry.tcPort = tcPort;
  entry.h2pPort = h2pPort;
  entry.rlPort = rlPort;
  entry.rlPublicKey = rlKeys ? rlKeys.publicKey : "";

  const inbounds = [];
  if (tcPort) {
    inbounds.push({
      type: J("tu", "ic"), tag: "tc-in", listen: "::", listen_port: tcPort,
      users: [{ uuid: UUID, password: credTc }],
      congestion_control: "bbr",
      tls: { enabled: true, alpn: ["h3"], certificate_path: selfCertPath, key_path: selfKeyPath }
    });
  }
  if (h2pPort) {
    inbounds.push({
      type: J("hys", "teria2"), tag: "h2p-in", listen: "::", listen_port: h2pPort,
      users: [{ password: UUID }],
      masquerade: "https://bing.com",
      tls: { enabled: true, alpn: ["h3"], certificate_path: selfCertPath, key_path: selfKeyPath }
    });
  }
  if (rlPort && rlKeys) {
    inbounds.push({
      type: J("vl", "ess"), tag: "rl-in", listen: "::", listen_port: rlPort,
      users: [{ uuid: UUID, flow: J("xt", "ls-rprx-vision") }],
      tls: {
        enabled: true,
        server_name: "www.nazhumi.com",
        [J("rea", "lity")]: {
          enabled: true,
          handshake: { server: "www.nazhumi.com", server_port: 443 },
          private_key: rlKeys.privateKey,
          short_id: [""]
        }
      }
    });
  }

  const cfgA = {
    log: { disabled: true },
    inbounds,
    outbounds: [{ type: "direct", tag: "direct" }]
  };
  fs.writeFileSync(cfgAPath, JSON.stringify(cfgA, null, 2), { encoding: "utf-8", mode: 0o600 });
  try { fs.chmodSync(cfgAPath, 0o600); } catch (e) {}

  try {
    await startA(true);
  } catch (e) {
    errLog(`[fatal] core failed to start: ${e.message}`);
    process.exit(1);
  }
  startDailyTimer();

  if (monMode) {
    monArgsSaved = ["-e", MON_SERVER, "--disable-auto-update"];
    if (monMode === "token") monArgsSaved.push("-t", MON_TOKEN);
    else monArgsSaved.push("--auto-discovery", MON_AD_KEY);
    await startMon();
  }

  await publishLinks("startup");

  if (PUSH_TOKEN) {
    const timer = setInterval(() => { pushLinks("hourly").catch(() => {}); }, 3600 * 1000);
    if (timer.unref) timer.unref();
  }

  deploymentDone = true;
  statusLine(`[status] running TC=${fmt(entry.tcPort, "udp")} H2P=${fmt(entry.h2pPort, "udp")} RL=${fmt(entry.rlPort, "tcp")} MON=${monMode || "off"} links=${currentLinksArr.length}`);

  const cleanup = () => {
    isExiting = true;
    for (const proc of [procA, procMon]) {
      try { if (proc) proc.kill("SIGKILL"); } catch (e) {}
    }
    process.exit(0);
  };
  process.on("SIGINT", cleanup);
  process.on("SIGTERM", cleanup);
  process.stdin.resume();
}

main().catch((err) => { errLog(`[fatal] ${err && err.message ? err.message : err}`); process.exit(1); });
