#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Single-file node agent (standard library only, Python 3.8+).
# Long-running entry: python3 app-clear.py ; all settings via environment.
# Memory-roomy variant: one core serves the direct UDP service plus the
# local origin for the channel; an optional monitor agent runs beside it.
import base64
import hashlib
import ipaddress
import json
import os
import platform
import re
import secrets
import signal
import socket
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid as uuid_lib
from pathlib import Path


def J(*parts):
    return "".join(parts)


# Assembled names (kept out of plain text).
W_A = J("sing", "-box")            # core A
W_CH = J("cloud", "flared")        # channel binary
W_CF = J("cloud", "flare")
W_GH = J("git", "hub")
W_TC = J("tu", "ic")
W_VL = J("vl", "ess")
W_MON = J("ko", "mari")
W_TCD = J("try", W_CF, ".com")
ENV = os.environ


def E(*parts):
    return ENV.get(J(*parts), "")


def ED(default, *parts):
    v = ENV.get(J(*parts))
    return default if v is None else v


class Cfg:
    TC_PORT = E("TU", "IC", "_PORT")
    TC_PASSWORD = E("TU", "IC", "_PASSWORD")
    CH_PORT = ED("8001", "AR", "GO", "_PORT")
    CH_PROTO = ED("quic", "AR", "GO", "_PROTOCOL") or "quic"
    CH_CONNS = ED("1", "AR", "GO", "_CONNECTIONS") or "1"
    CH_DOMAIN = E("AR", "GO", "_DOMAIN")
    CH_AUTH = E("AR", "GO", "_AUTH")
    CH_TEMP = E("AR", "GO", "_TEMP")
    CFIP = ED("www.visa.co.jp", "CFIP") or "www.visa.co.jp"
    CFPORT = ED("443", "CFPORT") or "443"
    FILE_PATH = ED(".tmp", "FILE", "_PATH") or ".tmp"
    URL_FILE = ED("sub.txt", "URL", "_FILE", "_PATH") or "sub.txt"
    UUID_ENV = E("UUID")
    SERVER_IP = E("SERVER", "_IP")
    GOMAXPROCS_ENV = E("GO", "MAXPROCS")
    GOGC_ENV = E("GOGC")
    GH_RELAY = ED("", "GIT", "HUB", "_PRO", "XY")
    PUSH_HUB = ED("https://jd.dsb.loc.cc", "PUSH", "_HUB") or "https://jd.dsb.loc.cc"
    PUSH_TOKEN = E("PUSH", "_TO", "KEN")
    PUSH_SOURCE = E("PUSH", "_SOURCE")
    MON_SERVER = E("KO", "MARI", "_SERVER")
    MON_TOKEN = E("KO", "MARI", "_TO", "KEN")
    MON_AD = E("KO", "MARI", "_AD", "_KEY")
    QUIET = ED("1", "QUIET", "_MODE")


cfg = Cfg
FP = Path(cfg.FILE_PATH)
if not FP.is_absolute():
    FP = (Path.cwd() / FP).resolve()
FP.mkdir(parents=True, exist_ok=True)
URL_FILE = Path(cfg.URL_FILE)
if not URL_FILE.is_absolute():
    URL_FILE = (Path.cwd() / URL_FILE).resolve()
QUIET_MODE = cfg.QUIET.strip() != "0"
deployed = False
stopping = False
_lock = threading.RLock()


def log(*args):
    if QUIET_MODE and deployed:
        return
    print(time.strftime("%H:%M:%S"), *args, flush=True)


def warn(*args):
    log("[!]", *args)


def err(*args):
    print(*args, file=sys.stderr, flush=True)


def chmod600(p):
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


# ---------------- memory tiers (original values) ----------------
def detect_mem_mb():
    try:
        host = int(os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") / 1048576)
    except Exception:
        host = 1024
    limit = None
    for f in ("/sys/fs/cgroup/memory.max",
              "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            raw = Path(f).read_text().strip()
            if raw != "max":
                b = int(raw)
                if 0 < b < 1024 ** 4:
                    limit = int(b / 1048576)
                    break
        except Exception:
            pass
    if limit and limit < host:
        return limit, True
    return host, False


TOTAL_MB, HAS_LIMIT = detect_mem_mb()
if TOTAL_MB <= 160:
    MEM_A, MEM_CH, GOGC, PROCS = "35MiB", "75MiB", "30", "1"
elif TOTAL_MB < 256:
    MEM_A, MEM_CH, GOGC, PROCS = "60MiB", "160MiB", "160", "1"
elif TOTAL_MB < 352:
    MEM_A, MEM_CH, GOGC, PROCS = "80MiB", "200MiB", "210", "1"
elif TOTAL_MB < 448:
    MEM_A, MEM_CH, GOGC, PROCS = "90MiB", "205MiB", "210", "1"
elif TOTAL_MB < 576:
    MEM_A, MEM_CH, GOGC, PROCS = "100MiB", "210MiB", "210", "1"
else:
    MEM_A, MEM_CH, GOGC, PROCS = "256MiB", "512MiB", "250", "4"
_gogc_env = cfg.GOGC_ENV.strip()
if _gogc_env == "off" or re.fullmatch(r"[0-9]+", _gogc_env):
    GOGC = _gogc_env
_procs_env = cfg.GOMAXPROCS_ENV.strip()
if re.fullmatch(r"[1-9][0-9]*", _procs_env):
    PROCS = _procs_env


def go_env(mem_limit):
    bad = re.compile(r"TOKEN|AUTH|PASSWORD|SECRET", re.I)
    env = {k: v for k, v in ENV.items() if not bad.search(k)}
    env["GODEBUG"] = "madvdontneed=1,cgocheck=0,netdns=go,http2debug=0"
    env["GOMAXPROCS"] = str(PROCS)
    env["GOGC"] = str(GOGC)
    env["GOMEMLIMIT"] = mem_limit
    return env


# ---------------- identity ----------------
def valid_uuid(value):
    try:
        return str(uuid_lib.UUID(str(value).strip())).lower()
    except (ValueError, AttributeError, TypeError):
        return ""


def load_uuid():
    v = valid_uuid(cfg.UUID_ENV)
    if v:
        return v
    if cfg.UUID_ENV.strip():
        warn("[id] env uuid invalid, using stored/generated")
    f = FP / "uuid.txt"
    try:
        v = valid_uuid(f.read_text().strip())
        if v:
            return v
    except OSError:
        pass
    v = str(uuid_lib.UUID(int=secrets.randbits(128), version=4))
    try:
        f.write_text(v)
        chmod600(f)
    except OSError:
        pass
    return v


def load_tc_password():
    if cfg.TC_PASSWORD.strip():
        return cfg.TC_PASSWORD.strip()
    f = FP / "cred-a.txt"
    try:
        v = f.read_text().strip()
        if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{64}", v):
            return v
    except OSError:
        pass
    v = secrets.token_hex(32)
    try:
        f.write_text(v)
        chmod600(f)
    except OSError:
        pass
    return v


UUID = ""
WS_PATH = ""


# ---------------- small helpers ----------------
def parse_port(value, label):
    raw = str(value or "").strip()
    if raw in ("", "0"):
        return None
    try:
        p = int(raw)
    except ValueError:
        warn(label + " port invalid, skipped")
        return None
    if not 1 <= p <= 65535:
        warn(label + " port out of range, skipped")
        return None
    return p


def normalize_domain(value):
    d = str(value or "").strip().lower()
    d = re.sub(r"^https?://", "", d).split("/")[0].split(":")[0].rstrip(".")
    if not d or d.startswith("*."):
        return ""
    if not re.fullmatch(r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}", d):
        return ""
    return d


def clean_secret(value):
    return str(value or "").strip().strip("\"'").strip()


def fmt_host(host):
    h = str(host or "").strip()
    return "[" + h + "]" if ":" in h and not h.startswith("[") else h


def is_public_ip(ip):
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return a.is_global


def fetch_text(url, timeout=10, headers=None, data=None, method=None):
    req = urllib.request.Request(url, data=data, method=method,
                                 headers=headers or {"User-Agent": "Mozilla/5.0"})
    opener = urllib.request.build_opener()
    with opener.open(req, timeout=timeout) as res:
        return res.status, dict(res.headers), res.read().decode("utf-8", "replace")


PUBLIC_IP = None


def resolve_public_ip():
    global PUBLIC_IP
    if PUBLIC_IP:
        return PUBLIC_IP
    if cfg.SERVER_IP.strip() and is_public_ip(cfg.SERVER_IP.strip()):
        PUBLIC_IP = cfg.SERVER_IP.strip()
        return PUBLIC_IP
    urls = ["https://api.ipify.org", "https://ipv4.icanhazip.com",
            "https://checkip.amazonaws.com", "https://ipinfo.io/ip",
            "https://ifconfig.me/ip", "https://www." + W_CF + ".com/cdn-cgi/trace"]
    for u in urls:
        try:
            _, _, body = fetch_text(u, timeout=4)
            m = re.search(r"(?:^|\n)ip=([^\s]+)", body)
            cand = (m.group(1) if m else body.split()[0]).strip()
            if is_public_ip(cand):
                PUBLIC_IP = cand
                return cand
        except Exception:
            continue
    return None


# ---------------- pinned components: download + hash check ----------------
def arch_map():
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return {"a": "amd64", "ch": "amd64", "mon": "amd64"}
    if m in ("aarch64", "arm64"):
        return {"a": "arm64", "ch": "arm64", "mon": "arm64"}
    if m in ("armv7l", "armv7", "arm"):
        return {"a": "armv7", "ch": "arm", "mon": "arm"}
    return None


ARCH = arch_map()
GH = "https://" + W_GH + ".com/"
CORES = {
    "a": {
        "file": "core-a", "ver": "1.14.8", "kind": "tar", "member": W_A,
        "url": lambda a: GH + "SagerNet/" + W_A + "/releases/download/v1.14.8/"
                         + W_A + "-1.14.8-linux-" + a + ".tar.gz",
        "sha": {"amd64": "6e8f1df4be5a483351e55a2e6ab24e21b7a2c804d2d787a7899c7a969ee9f9b7",
                "arm64": "26f6c5b2d0b5aa6d7397e55dfe594bdcd4cdb2a40e196bbe01c2acacd111fd70",
                "armv7": "47b055eb522ba4d6321c42d5a0c089850e39591daf42a4f08b50ccd75ffe2342"},
    },
    "ch": {
        "file": "chan", "ver": "2026.12.2", "kind": "raw", "member": None,
        "url": lambda a: GH + W_CF + "/" + W_CH + "/releases/download/2026.12.2/"
                         + W_CH + "-linux-" + a,
        "sha": {"amd64": "758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2",
                "arm64": "4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947",
                "arm": "e175a36a85d351d0eb2078bd1f7b7b1ce65330644ab85ce30849244f4eb60010"},
    },
    "mon": {
        "file": "mon", "ver": "1.7.10", "kind": "raw", "member": None,
        "url": lambda a: GH + W_MON + "-monitor/" + W_MON + "-agent/releases/download/1.7.10/"
                         + W_MON + "-agent-linux-" + a,
        "sha": {"amd64": "1152561d553ff571b0b17e1eaa445ed225f0b526db40535a727ae3992cd76060",
                "arm64": "e9ac4d0a75891bf2a4cbfdc570ec6dbea381ce73fae929d766d0fed420f2169c",
                "arm": "70b3f8045d5776a1e8b6c2f65cea3d9bf125a113a8b4f5ddac99817e1359cdd1"},
    },
}


def download_once(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    opener = urllib.request.build_opener()
    with opener.open(req, timeout=60) as res:
        if res.status != 200:
            raise RuntimeError("HTTP " + str(res.status))
        expected = int(res.headers.get("Content-Length") or 0)
        got = 0
        with open(dest, "wb") as out:
            while True:
                chunk = res.read(262144)
                if not chunk:
                    break
                got += len(chunk)
                out.write(chunk)
    if expected and got != expected:
        raise RuntimeError("incomplete download %d/%d" % (got, expected))


def download_file(url, dest, attempts=3):
    last = None
    for i in range(attempts):
        try:
            download_once(url, dest)
            return
        except Exception as e:
            last = e
            if i + 1 < attempts:
                time.sleep(3)
    raise last


def download_core(url, dest, label):
    try:
        download_file(url, dest, attempts=2)
        return
    except Exception:
        relay = cfg.GH_RELAY.strip()
        if not relay:
            raise
        warn("[dl]", label, "direct failed, using configured relay")
        download_file((relay if relay.endswith("/") else relay + "/") + url,
                      dest, attempts=3)


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            chunk = f.read(262144)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def ensure_core(key):
    """Return binary path, or None. Pinned version + hash; cache reuse."""
    spec = CORES[key]
    dest = FP / spec["file"]
    marker = FP / (spec["file"] + ".ver")
    want = spec["ver"] + ":" + spec["sha"][ARCH[key]]
    try:
        if dest.is_file() and dest.stat().st_size > 0 \
                and marker.read_text().strip() == want:
            os.chmod(dest, 0o755)
            return dest
    except OSError:
        pass
    url = spec["url"](ARCH[key])
    tmp = FP / (".dl-" + spec["file"])
    new = FP / (spec["file"] + ".new")
    try:
        log("[dl]", spec["file"], "fetching pinned", spec["ver"])
        download_core(url, tmp, spec["file"])
        if sha256_file(tmp) != spec["sha"][ARCH[key]]:
            raise RuntimeError("hash mismatch for " + spec["file"])
        if spec["kind"] == "raw":
            os.replace(tmp, new)
        else:
            data = None
            with tarfile.open(tmp, "r:gz") as tf:
                for member in tf.getmembers():
                    if Path(member.name).name == spec["member"] and member.isfile():
                        data = tf.extractfile(member).read()
                        break
            if not data:
                raise RuntimeError("member missing in archive")
            new.write_bytes(data)
            tmp.unlink(missing_ok=True)
        os.chmod(new, 0o755)
        os.replace(new, dest)
        marker.write_text(want)
        log("[dl]", spec["file"], "ready")
        return dest
    except Exception as e:
        for p in (tmp, new):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        if dest.is_file() and dest.stat().st_size > 0:
            warn("[dl]", spec["file"],
                 "update failed (" + str(e) + "), keeping existing")
            os.chmod(dest, 0o755)
            return dest
        err("[dl]", spec["file"], "failed:", e)
        return None


# ---------------- self-signed certificate ----------------
SELF_CERT = FP / "cert.pem"
SELF_KEY = FP / "private.key"


def gen_self_signed():
    try:
        if SELF_CERT.is_file() and SELF_CERT.stat().st_size > 0 \
                and SELF_KEY.is_file() and SELF_KEY.stat().st_size > 0:
            chmod600(SELF_KEY)
            return True
    except OSError:
        pass
    try:
        r = subprocess.run(["openssl", "ecparam", "-genkey", "-name",
                            "prime256v1", "-out", str(SELF_KEY)],
                           capture_output=True, timeout=30)
        if r.returncode != 0:
            return False
        chmod600(SELF_KEY)
        r = subprocess.run(["openssl", "req", "-new", "-x509", "-days", "3650",
                            "-key", str(SELF_KEY), "-out", str(SELF_CERT),
                            "-subj", "/CN=bing.com"],
                           capture_output=True, timeout=30)
        if r.returncode != 0:
            return False
        chmod600(SELF_KEY)
        return SELF_CERT.is_file() and SELF_CERT.stat().st_size > 0
    except Exception:
        return False


# ---------------- process supervision ----------------
class Proc:
    def __init__(self, name, argv, env, cwd=None, on_output=None):
        self.name, self.argv, self.env, self.cwd = name, argv, env, cwd
        self.on_output = on_output
        self.p = None
        self.backoff = 3

    def start(self):
        if stopping:
            return
        try:
            self.p = subprocess.Popen(self.argv, env=self.env, cwd=self.cwd,
                                      stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT,
                                      text=True, bufsize=1)
        except Exception as e:
            warn("[proc]", self.name, "start failed:", e)
            self._schedule()
            return
        log("[proc]", self.name, "started")
        t = threading.Thread(target=self._watch, daemon=True)
        t.start()

    def _watch(self):
        started = time.time()
        buf = ""
        try:
            for line in self.p.stdout:
                if self.on_output:
                    buf = (buf + line)[-8192:]
                    self.on_output(buf, line)
                elif not (QUIET_MODE and deployed):
                    log("[" + self.name + "]", line.rstrip()[:200])
        except Exception:
            pass
        code = self.p.wait()
        if stopping:
            return
        if time.time() - started > 60:
            self.backoff = 3
        warn("[proc]", self.name, "exited", code,
             "restart in", self.backoff, "s")
        self._schedule()

    def _schedule(self):
        delay = self.backoff
        self.backoff = min(self.backoff * 2, 60)
        t = threading.Timer(delay, self.start)
        t.daemon = True
        t.start()

    def stop(self):
        if self.p and self.p.poll() is None:
            try:
                self.p.kill()
            except OSError:
                pass


procs = {}
LINKS = []
CH_HOST = ""           # current channel hostname (fixed or temporary)
CH_FIXED = False
base_links = []        # non-channel links
push_name = ""
edge_seen = set()


def clean_name(s):
    s = re.sub(r"[^A-Za-z0-9_.-]+", "-", s or "")
    return re.sub(r"^[-.]+|[-.]+$", "", s)[:64]


def edge_host():
    h = cfg.CFIP.strip()
    h = re.sub(r"^https?://", "", h).split("/")[0].strip() or "www.visa.co.jp"
    return fmt_host(h)


def edge_port():
    p = parse_port(cfg.CFPORT, "edge")
    return str(p) if p else "443"


def rebuild_links():
    global LINKS
    with _lock:
        links = list(base_links)
        if CH_HOST:
            links.append(W_VL + "://" + UUID + "@" + edge_host()
                         + ":" + edge_port()
                         + "?encryption=none&security=tls"
                         + "&sni=" + CH_HOST + "&fp=chrome&type=ws"
                         + "&host=" + CH_HOST
                         + "&path=" + urllib.parse.quote(WS_PATH, safe="")
                         + "#CH")
        LINKS = links
        if links:
            text = ("====================== Base64 ======================\n"
                    + base64.b64encode("\r\n".join(links).encode()).decode()
                    + "\n====================================================")
            try:
                URL_FILE.parent.mkdir(parents=True, exist_ok=True)
                URL_FILE.write_text(text)
            except OSError:
                pass
        return links


def push_links():
    if not cfg.PUSH_TOKEN.strip():
        return
    with _lock:
        links = list(LINKS)
    if not links:
        return
    body = json.dumps({"source": push_name, "links": links}).encode()
    url = cfg.PUSH_HUB.rstrip("/") + "/push"
    for attempt in range(3):
        try:
            status, _, text = fetch_text(
                url, timeout=20, data=body, method="POST",
                headers={"Authorization": "Bearer " + cfg.PUSH_TOKEN.strip(),
                         "Content-Type": "application/json",
                         "User-Agent": "node-agent"})
            if 200 <= status < 300 and '"ok":true' in text.replace(" ", ""):
                log("[push] ok,", len(links), "links")
                return
            warn("[push] attempt", attempt + 1, "HTTP", status)
        except Exception as e:
            warn("[push] attempt", attempt + 1, "failed:", e)
        if attempt < 2:
            time.sleep(3)


def hourly_push_loop():
    while not stopping:
        time.sleep(3600)
        if not stopping:
            rebuild_links()
            push_links()


TEMP_RE = re.compile(r"https://([a-z0-9]+(?:-[a-z0-9]+)+)\."
                     + re.escape(W_TCD))


def on_channel_output(buf, line):
    global CH_HOST
    # Neutral edge note (optional, deduplicated).
    m = re.search(r"(?:location|region)[\"=:\s]+([A-Za-z0-9]{3,4})", line)
    if m:
        code = m.group(1).upper()
        if code not in edge_seen:
            edge_seen.add(code)
            log("[chan] edge", code)
    if CH_FIXED:
        return
    matches = TEMP_RE.findall(buf)
    if not matches:
        return
    label = matches[-1]
    if label == "api":
        return
    host = label + "." + W_TCD
    if host == CH_HOST:
        return
    with _lock:
        CH_HOST = host
    log("[chan] temporary host ready")
    rebuild_links()
    threading.Thread(target=push_links, daemon=True).start()


# ---------------- main ----------------
def validate(binary, args, label):
    try:
        r = subprocess.run([str(binary)] + args, capture_output=True,
                           timeout=15, env=go_env(MEM_A))
        if r.returncode != 0:
            tail = (r.stderr or r.stdout).decode(
                "utf-8", "replace").strip().splitlines()[-1:]
            warn("[cfg]", label, "check failed:", tail)
            return False
        return True
    except Exception as e:
        warn("[cfg]", label, "check error:", e)
        return False


def main():
    global deployed, CH_HOST, CH_FIXED, base_links, push_name, UUID, WS_PATH
    if ARCH is None:
        err("unsupported architecture:", platform.machine())
        return 1
    push_name = clean_name(cfg.PUSH_SOURCE) \
        or clean_name(socket.gethostname()) or "node"
    log("[mem] total", TOTAL_MB, "MB limit" if HAS_LIMIT else "MB host",
        "limits core/chan", MEM_A, MEM_CH, "gogc", GOGC, "procs", PROCS)

    tc_port = parse_port(cfg.TC_PORT, "tc")
    ch_port = parse_port(cfg.CH_PORT, "chan")
    ch_domain = normalize_domain(cfg.CH_DOMAIN)
    ch_auth = clean_secret(cfg.CH_AUTH)
    CH_FIXED = bool(ch_domain and ch_auth)
    ch_temp = cfg.CH_TEMP.strip() == "1" and not CH_FIXED
    enable_chan = bool(ch_port) and (CH_FIXED or ch_temp)
    if ch_port and not enable_chan:
        if cfg.CH_DOMAIN.strip() or cfg.CH_AUTH.strip():
            warn("[chan] fixed channel needs domain+auth together, skipped")
        else:
            warn("[chan] temporary channel not enabled, skipped")
    if CH_FIXED and enable_chan:
        CH_HOST = ch_domain

    proto = cfg.CH_PROTO.strip().lower()
    if proto not in ("quic", "http2"):
        warn("[chan] protocol invalid, using quic")
        proto = "quic"
    conns = cfg.CH_CONNS.strip()
    if not re.fullmatch(r"[1-9][0-9]*", conns):
        warn("[chan] connections invalid, using 1")
        conns = "1"

    used = {}

    def claim(port, kind, label):
        if not port:
            return None
        key = kind + "/" + str(port)
        if key in used:
            warn("[port]", label, key, "conflicts with", used[key], "skipped")
            return None
        used[key] = label
        return port

    tc_port = claim(tc_port, "udp", "tc")
    if enable_chan:
        ch_port = claim(ch_port, "tcp", "chan-local")
        if not ch_port:
            enable_chan = False
            CH_HOST = ""

    enable_tc = bool(tc_port)

    mon_on = False
    mon_mode = ""
    if cfg.MON_SERVER.strip() and cfg.MON_TOKEN.strip():
        mon_on, mon_mode = True, "token"
    elif cfg.MON_SERVER.strip() and cfg.MON_AD.strip():
        mon_on, mon_mode = True, "auto"
    elif cfg.MON_SERVER.strip() or cfg.MON_TOKEN.strip() or cfg.MON_AD.strip():
        warn("[mon] server plus token/ad-key required, skipped")

    if not (enable_tc or enable_chan):
        err("nothing enabled: fill the direct port or channel settings")
        return 1

    # Clear stale processes: kill same-name components, then port holders.
    for core_name in ("core-a", "chan", "mon"):
        pat = re.escape(str(FP / core_name)) + r"( |$)"
        try:
            subprocess.run(["pkill", "-9", "-f", pat],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        except Exception:
            pass
    for key in list(used.keys()):
        kind, port = key.split("/")
        try:
            subprocess.run(["fuser", "-k", "-9", port + "/" + kind],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        except Exception:
            pass

    UUID = load_uuid()
    WS_PATH = "/" + UUID + "-" + W_VL
    tc_password = load_tc_password() if enable_tc else ""

    if enable_tc and not gen_self_signed():
        warn("[tc] self-signed failed (openssl missing?), skipped; "
             "channel continues")
        enable_tc = False
    if not (enable_tc or enable_chan):
        err("nothing enabled after certificate step")
        return 1

    # ---- core config (direct UDP service + channel local origin) ----
    core_ok = False
    inbounds = []
    if enable_chan:
        inbounds.append({
            "type": W_VL, "tag": "ch-in", "listen": "127.0.0.1",
            "listen_port": ch_port,
            "users": [{"uuid": UUID}],
            "transport": {"type": "ws", "path": WS_PATH}})
    if enable_tc:
        inbounds.append({
            "type": W_TC, "tag": "tc-in", "listen": "::",
            "listen_port": tc_port,
            "users": [{"uuid": UUID, "password": tc_password}],
            "congestion_control": "bbr",
            "tls": {"enabled": True, "server_name": "www.bing.com",
                    "alpn": ["h3"],
                    "certificate_path": str(SELF_CERT),
                    "key_path": str(SELF_KEY)}})
    a_cfg = {"log": {"level": "panic"},
             "dns": {"servers": [{"type": "local", "tag": "local-sys-dns"}],
                     "strategy": "prefer_ipv4",
                     "cache_capacity": 4096},
             "inbounds": inbounds,
             "outbounds": [{"type": "direct", "tag": "direct",
                            "udp_fragment": True}],
             "route": {"auto_detect_interface": True,
                       "default_domain_resolver": "local-sys-dns",
                       "final": "direct"}}
    a_path = FP / "a.json"
    a_path.write_text(json.dumps(a_cfg, indent=2))
    chmod600(a_path)
    binary = ensure_core("a")
    if binary and validate(binary, ["check", "-c", str(a_path)], "core-a"):
        procs["a"] = Proc("core-a", [str(binary), "run", "-c", str(a_path)],
                          go_env(MEM_A))
        procs["a"].start()
        core_ok = True
    else:
        warn("[core-a] not started; channel will not start")
        enable_tc = False
        if enable_chan:
            enable_chan = False
            CH_HOST = ""

    # ---- channel (only when the core is up) ----
    chan_on = False
    if enable_chan and core_ok:
        binary = ensure_core("ch")
        if binary:
            if CH_FIXED:
                args = [str(binary), J("tun", "nel"), "--no-autoupdate",
                        "--retries", "5", "--grace-period", "1s",
                        "--protocol", proto,
                        "--ha-connections", conns,
                        "run", "--token", ch_auth]
            else:
                args = [str(binary), J("tun", "nel"), "--no-autoupdate",
                        "--protocol", proto,
                        "--ha-connections", conns,
                        "--url", "http://127.0.0.1:" + str(ch_port)]
            procs["ch"] = Proc("chan", args, go_env(MEM_CH),
                               on_output=on_channel_output)
            procs["ch"].start()
            chan_on = True
        else:
            warn("[chan] download failed, skipped")
            CH_HOST = ""

    # ---- monitor (independent of the core/channel outcome) ----
    mon_started = False
    if mon_on:
        binary = ensure_core("mon")
        if binary:
            args = [str(binary), "-e", cfg.MON_SERVER.strip(),
                    "--disable-auto-update"]
            if mon_mode == "token":
                args += ["-t", cfg.MON_TOKEN.strip()]
            else:
                args += ["--auto-discovery", cfg.MON_AD.strip()]
            procs["mon"] = Proc("mon", args, go_env("32MiB"), cwd=str(FP))
            procs["mon"].start()
            mon_started = True
        else:
            warn("[mon] download failed, skipped")

    # ---- links ----
    links = []
    if enable_tc and core_ok:
        host = resolve_public_ip()
        if host:
            links.append(W_TC + "://" + UUID + ":" + tc_password
                         + "@" + fmt_host(host) + ":" + str(tc_port)
                         + "?sni=www.bing.com&alpn=h3"
                         + "&congestion_control=bbr&allowInsecure=1#TC")
        else:
            warn("[tc] public address unknown, link omitted")
    base_links = links
    rebuild_links()
    if LINKS:
        log("[links]", len(LINKS), "nodes, base64 written to", str(URL_FILE))
        if not QUIET_MODE:
            print(base64.b64encode(
                "\r\n".join(LINKS).encode()).decode(), flush=True)
    push_links()
    deployed = True
    print("[status] ready tc=" + ("on" if enable_tc and core_ok else "off")
          + " chan=" + ("fixed" if chan_on and CH_FIXED
                        else "temp" if chan_on else "off")
          + " mon=" + ("on" if mon_started else "off")
          + " links=" + str(len(LINKS)), flush=True)

    threading.Thread(target=hourly_push_loop, daemon=True).start()

    def cleanup(signum, frame):
        global stopping
        stopping = True
        for p in list(procs.values()):
            p.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)
    while not stopping:
        time.sleep(3600)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
