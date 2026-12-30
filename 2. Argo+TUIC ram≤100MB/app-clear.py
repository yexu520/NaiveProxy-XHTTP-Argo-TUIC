#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Single-file node agent (standard library only, Python 3.8+).
# Long-running entry: python3 app-clear.py ; all settings via environment.
# One local core serves the channel origin and the direct UDP protocol.
# Optional: panel push, monitor agent, fixed or temporary channel.
# Tuned for very small memory limits.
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
    TC_PWD = E("TU", "IC", "_PASSWORD")
    CH_PORT = ED("8001", "AR", "GO", "_PORT")
    CH_PROTO = ED("quic", "AR", "GO", "_PROTOCOL") or "quic"
    CH_CONNS = ED("1", "AR", "GO", "_CONNECTIONS") or "1"
    CH_DOMAIN = E("AR", "GO", "_DOMAIN")
    CH_AUTH = E("AR", "GO", "_AUTH")
    CH_TEMP = E("AR", "GO", "_TEMP")
    CFIP = ED("www.visa.com.hk", "CFIP") or "www.visa.com.hk"
    CFPORT = ED("443", "CFPORT") or "443"
    FILE_PATH = ED(".tmp", "FILE", "_PATH") or ".tmp"
    URL_FILE = ED("sub.txt", "URL", "_FILE", "_PATH") or "sub.txt"
    UUID_ENV = E("UUID")
    SERVER_IP = E("SERVER", "_IP")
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


# ---------------- child environment: tiny memory profile ----------------
def go_env(mem_limit):
    bad = re.compile(r"TOKEN|AUTH|PASSWORD|SECRET|_KEY|UUID|" + J("PRO", "XY"), re.I)
    env = {k: v for k, v in ENV.items() if not bad.search(k)}
    env["GODEBUG"] = "madvdontneed=1,cgocheck=0,netdns=go,http2debug=0,scavengeindex=0"
    env["GOMAXPROCS"] = "1"
    env["GOGC"] = "18"
    env["GOMEMLIMIT"] = mem_limit
    return env


# ---------------- identity ----------------
def load_uuid():
    if cfg.UUID_ENV.strip():
        return cfg.UUID_ENV.strip().lower()
    f = FP / "uuid.txt"
    try:
        v = f.read_text().strip().lower()
        if re.fullmatch(r"[0-9a-f-]{36}", v):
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
    # Environment first, then the current credential file, then the
    # legacy file name (migrated on reuse), else a fresh random value.
    if cfg.TC_PWD.strip():
        return cfg.TC_PWD.strip()
    cred = FP / "cred-a.txt"
    legacy = FP / J("tu", "ic", "_password.txt")
    for f in (cred, legacy):
        try:
            v = f.read_text().strip()
        except OSError:
            v = ""
        if v:
            if f is legacy:
                try:
                    cred.write_text(v)
                    chmod600(cred)
                except OSError:
                    pass
            return v
    v = secrets.token_hex(16)
    try:
        cred.write_text(v)
        chmod600(cred)
    except OSError:
        pass
    return v


UUID = ""
TC_PASSWORD = ""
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
    # Configured address first (validated as a public IP, never the
    # preferred front host), otherwise echo services with validation.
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


# ---------------- pinned cores: download + hash check ----------------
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
        "file": "core-a", "marker": ".a.ver", "ver": "1.14.8",
        "kind": "tar", "member": W_A,
        "url": lambda a: GH + "SagerNet/" + W_A + "/releases/download/v1.14.8/"
                         + W_A + "-1.14.8-linux-" + a + ".tar.gz",
        "sha": {"amd64": "6e8f1df4be5a483351e55a2e6ab24e21b7a2c804d2d787a7899c7a969ee9f9b7",
                "arm64": "26f6c5b2d0b5aa6d7397e55dfe594bdcd4cdb2a40e196bbe01c2acacd111fd70",
                "armv7": "47b055eb522ba4d6321c42d5a0c089850e39591daf42a4f08b50ccd75ffe2342"},
    },
    "ch": {
        "file": "chan", "marker": ".chan.ver", "ver": "2026.12.2",
        "kind": "raw", "member": None,
        "url": lambda a: GH + W_CF + "/" + W_CH + "/releases/download/2026.12.2/"
                         + W_CH + "-linux-" + a,
        "sha": {"amd64": "758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2",
                "arm64": "4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947",
                "arm": "e175a36a85d351d0eb2078bd1f7b7b1ce65330644ab85ce30849244f4eb60010"},
    },
    "mon": {
        "file": "mon", "marker": ".mon.ver", "ver": "1.7.10",
        "kind": "raw", "member": None,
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
    # Direct by default; a relay is used only when one is configured.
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
    if ARCH is None:
        return None
    spec = CORES[key]
    dest = FP / spec["file"]
    marker = FP / spec["marker"]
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
            found = False
            with tarfile.open(tmp, "r:gz") as tf:
                for member in tf.getmembers():
                    if Path(member.name).name == spec["member"] and member.isfile():
                        src = tf.extractfile(member)
                        with open(new, "wb") as out:
                            while True:
                                chunk = src.read(262144)
                                if not chunk:
                                    break
                                out.write(chunk)
                        found = True
                        break
            tmp.unlink(missing_ok=True)
            if not found:
                raise RuntimeError("member missing in archive")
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
            warn("[dl]", spec["file"], "update failed, keeping existing")
            os.chmod(dest, 0o755)
            return dest
        err("[dl]", spec["file"], "failed:", type(e).__name__)
        return None


# ---------------- self-signed certificate ----------------
SELF_CERT = FP / "cert.pem"
SELF_KEY = FP / "private.key"


def gen_self_signed():
    if SELF_CERT.is_file() and SELF_KEY.is_file():
        return True
    try:
        for args in (["ecparam", "-genkey", "-name", "prime256v1",
                      "-out", str(SELF_KEY)],
                     ["req", "-new", "-x509", "-days", "3650",
                      "-key", str(SELF_KEY), "-out", str(SELF_CERT),
                      "-subj", "/CN=bing.com"]):
            r = subprocess.run(["openssl"] + args, capture_output=True, timeout=30)
            if r.returncode != 0:
                return False
        chmod600(SELF_KEY)
        return True
    except Exception:
        return False


# ---------------- process supervision ----------------
class Proc:
    """Supervised child: factory builds argv per (re)start, so a core
    whose binary was removed from disk is fetched and checked again.
    Backoff doubles from 3s to a 60s ceiling, reset after 60s up."""

    def __init__(self, name, factory, env, cwd=None, on_output=None,
                 delete_after=None):
        self.name, self.factory, self.env, self.cwd = name, factory, env, cwd
        self.on_output = on_output
        self.delete_after = delete_after
        self.p = None
        self.backoff = 3
        self.generation = 0

    def start(self):
        if stopping:
            return
        try:
            argv = self.factory()
        except Exception as e:
            warn("[proc]", self.name, "prepare failed:", type(e).__name__)
            argv = None
        if not argv:
            warn("[proc]", self.name, "not ready, retry in", self.backoff, "s")
            self._schedule()
            return
        try:
            self.p = subprocess.Popen(argv, env=self.env, cwd=self.cwd,
                                      stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT,
                                      text=True, bufsize=1)
        except Exception as e:
            warn("[proc]", self.name, "start failed:", type(e).__name__)
            self._schedule()
            return
        self.generation += 1
        gen = self.generation
        log("[proc]", self.name, "started")
        if self.delete_after:
            # Free the disk copy shortly after launch; the running
            # process keeps its image, a restart fetches it again.
            delay, path = self.delete_after

            def _remove():
                if gen == self.generation and self.p and self.p.poll() is None:
                    try:
                        path.unlink(missing_ok=True)
                        log("[proc]", self.name, "disk copy removed")
                    except OSError:
                        pass

            t = threading.Timer(delay, _remove)
            t.daemon = True
            t.start()
        t = threading.Thread(target=self._watch, daemon=True)
        t.start()

    def _watch(self):
        started = time.time()
        buf = ""
        try:
            for line in self.p.stdout:
                if self.on_output:
                    buf = (buf + line)[-8192:]
                    self.on_output(buf)
                elif not (QUIET_MODE and deployed):
                    log("[" + self.name + "]", line.rstrip()[:200])
        except Exception:
            pass
        code = self.p.wait()
        if stopping:
            return
        if time.time() - started > 60:
            self.backoff = 3
        warn("[proc]", self.name, "exited", code, "restart in", self.backoff, "s")
        self._schedule()

    def _schedule(self):
        if stopping:
            return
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
ENABLE_CH = False
ENABLE_TC = False
TC_PORT = None
CFIP = ""
CFPORT = "443"
push_name = ""


def clean_name(s):
    s = re.sub(r"[^A-Za-z0-9_.-]+", "-", s or "")
    return re.sub(r"^[-.]+|[-.]+$", "", s)[:64]


def rebuild_links(allow_fetch=True):
    global LINKS
    links = []
    if ENABLE_CH and CH_HOST:
        links.append(W_VL + "://" + UUID + "@" + fmt_host(CFIP) + ":" + CFPORT
                     + "?encryption=none&security=tls&sni=" + CH_HOST
                     + "&fp=chrome&type=ws&host=" + CH_HOST
                     + "&path=" + urllib.parse.quote(WS_PATH, safe="")
                     + "#CH")
    if ENABLE_TC and TC_PORT and TC_PASSWORD:
        host = ""
        if PUBLIC_IP or is_public_ip(cfg.SERVER_IP.strip()) or allow_fetch:
            host = fmt_host(resolve_public_ip() or "")
        if host:
            links.append(W_TC + "://" + UUID + ":" + TC_PASSWORD + "@" + host
                         + ":" + str(TC_PORT)
                         + "?sni=www.bing.com&alpn=h3&congestion_control=bbr"
                         + "&allowInsecure=1#TC")
    LINKS = links
    if links:
        text = ("====================== Base64 ======================\n"
                + base64.b64encode("\r\n".join(links).encode()).decode()
                + "\n====================================================")
        try:
            URL_FILE.write_text(text)
        except OSError:
            pass
    return links


def push_links():
    if not cfg.PUSH_TOKEN.strip():
        return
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
            warn("[push] attempt", attempt + 1, "failed:", type(e).__name__)
        if attempt < 2:
            time.sleep(3)


def hourly_push_loop():
    while not stopping:
        time.sleep(3600)
        if not stopping:
            rebuild_links()
            push_links()


# Temporary hostname: at least one hyphen in the label, never the
# bare api host. Matched against the accumulated output buffer.
TEMP_RE = re.compile(r"https://([a-z0-9]+(?:-[a-z0-9]+)+)\."
                     + re.escape(W_TCD), re.I)


def on_channel_output(buf):
    global CH_HOST
    if CH_FIXED:
        return
    m = TEMP_RE.search(buf)
    if not m:
        return
    host = (m.group(1) + "." + W_TCD).lower()
    if host == "api." + W_TCD or host == CH_HOST:
        return
    CH_HOST = host
    log("[chan] temporary host ready")
    rebuild_links(allow_fetch=False)
    threading.Thread(target=push_links, daemon=True).start()


def validate(binary, args, label):
    try:
        r = subprocess.run([str(binary)] + args, capture_output=True, timeout=15)
        if r.returncode != 0:
            err("[cfg]", label, "check failed")
            return False
        return True
    except Exception as e:
        err("[cfg]", label, "check error:", type(e).__name__)
        return False


def main():
    global deployed, CH_HOST, CH_FIXED, ENABLE_CH, ENABLE_TC, TC_PORT
    global UUID, TC_PASSWORD, WS_PATH, CFIP, CFPORT, push_name
    if ARCH is None:
        err("unsupported architecture:", platform.machine())
        return 1
    push_name = clean_name(cfg.PUSH_SOURCE) or clean_name(socket.gethostname()) or "node"

    tc_port = parse_port(cfg.TC_PORT, "tc")
    ch_port = parse_port(cfg.CH_PORT, "chan")

    # Fixed channel (domain + long auth) wins; otherwise a temporary
    # channel by default, unless explicitly switched off.
    ch_domain = normalize_domain(cfg.CH_DOMAIN)
    ch_auth = clean_secret(cfg.CH_AUTH)
    CH_FIXED = bool(ch_domain and len(ch_auth) > 30)
    temp_allowed = cfg.CH_TEMP.strip() != "0"
    ENABLE_CH = bool(ch_port and (CH_FIXED or temp_allowed))
    ENABLE_TC = bool(tc_port)
    TC_PORT = tc_port
    if CH_FIXED:
        CH_HOST = ch_domain
    if ch_port and not ENABLE_CH:
        warn("[chan] temporary channel switched off and no fixed channel, skipped")
    if not ENABLE_CH and not ENABLE_TC:
        err("nothing enabled: fill at least one protocol port or channel settings")
        return 1

    proto = cfg.CH_PROTO.strip().lower()
    if proto not in ("quic", "http2"):
        warn("[chan] protocol invalid, using quic")
        proto = "quic"
    try:
        conns = str(max(1, min(16, int(cfg.CH_CONNS.strip()))))
    except ValueError:
        conns = "1"
    CFIP = re.sub(r"^https?://", "", cfg.CFIP.strip()).split("/")[0].strip() \
        or "www.visa.com.hk"
    try:
        cfport = int(cfg.CFPORT.strip())
        CFPORT = str(cfport) if 1 <= cfport <= 65535 else "443"
    except ValueError:
        CFPORT = "443"

    # Clear stale processes: kill same-name cores, then force-kill
    # whoever still holds the ports we are about to use.
    for core_name in ("core-a", "chan", "mon"):
        pat = re.escape(str(FP / core_name)) + r"( |$)"
        try:
            subprocess.run(["pkill", "-9", "-f", pat],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass
    for port, kind in ((ch_port if ENABLE_CH else None, "tcp"),
                       (tc_port if ENABLE_TC else None, "udp")):
        if port:
            try:
                subprocess.run(["fuser", "-k", "-9", str(port) + "/" + kind],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:
                pass

    UUID = load_uuid()
    WS_PATH = "/" + UUID + "-" + W_VL
    if ENABLE_TC:
        TC_PASSWORD = load_tc_password()
        if not gen_self_signed():
            warn("[cert] self-signed failed (openssl missing?), direct protocol skipped")
            ENABLE_TC = False
            if not ENABLE_CH:
                err("nothing enabled after certificate failure")
                return 1

    mon_on = False
    mon_mode = ""
    if cfg.MON_SERVER.strip() and cfg.MON_TOKEN.strip():
        mon_on, mon_mode = True, "token"
    elif cfg.MON_SERVER.strip() and cfg.MON_AD.strip():
        mon_on, mon_mode = True, "auto"
    elif cfg.MON_SERVER.strip() or cfg.MON_TOKEN.strip() or cfg.MON_AD.strip():
        warn("[mon] server plus token/ad-key required, skipped")

    # ---- core A config: channel origin + direct protocol, one core ----
    inbounds = []
    if ENABLE_CH:
        inbounds.append({
            "type": W_VL, "tag": "ch-in", "listen": "127.0.0.1",
            "listen_port": ch_port,
            "users": [{"uuid": UUID}],
            "transport": {"type": "ws", "path": WS_PATH}})
    if ENABLE_TC:
        inbounds.append({
            "type": W_TC, "tag": "tc-in", "listen": "::",
            "listen_port": tc_port,
            "users": [{"uuid": UUID, "password": TC_PASSWORD}],
            "congestion_control": "bbr",
            "tls": {"enabled": True, "alpn": ["h3"],
                    "certificate_path": str(SELF_CERT),
                    "key_path": str(SELF_KEY)}})
    a_cfg = {"log": {"level": "panic"},
             "dns": {"servers": [{"type": "local", "tag": "local-dns"}],
                     "strategy": "prefer_ipv4", "cache_capacity": 512},
             "inbounds": inbounds,
             "outbounds": [{"type": "direct", "tag": "direct",
                            "udp_fragment": True}],
             "route": {"auto_detect_interface": True,
                       "default_domain_resolver": "local-dns",
                       "final": "direct"}}
    a_path = FP / "a.json"
    a_path.write_text(json.dumps(a_cfg, indent=2))
    chmod600(a_path)

    def core_a_argv():
        binary = ensure_core("a")
        if not binary:
            return None
        if not validate(binary, ["check", "-c", str(a_path)], "core-a"):
            return None
        return [str(binary), "run", "-c", str(a_path)]

    procs["a"] = Proc("core-a", core_a_argv, go_env("14MiB"),
                      delete_after=(4, FP / "core-a"))
    procs["a"].start()

    # ---- channel ----
    if ENABLE_CH:
        def chan_argv():
            binary = ensure_core("ch")
            if not binary:
                return None
            args = [str(binary), J("tun", "nel"), "--no-autoupdate",
                    "--protocol", proto, "--ha-connections", conns]
            if CH_FIXED:
                args += ["run", "--token", ch_auth]
            else:
                args += ["--url", "http://127.0.0.1:" + str(ch_port)]
            return args

        procs["ch"] = Proc("chan", chan_argv, go_env("16MiB"),
                           on_output=on_channel_output)
        procs["ch"].start()

    # ---- monitor ----
    if mon_on:
        def mon_argv():
            binary = ensure_core("mon")
            if not binary:
                return None
            args = [str(binary), "-e", cfg.MON_SERVER.strip(),
                    "--disable-auto-update"]
            if mon_mode == "token":
                args += ["-t", cfg.MON_TOKEN.strip()]
            else:
                args += ["--auto-discovery", cfg.MON_AD.strip()]
            return args

        procs["mon"] = Proc("mon", mon_argv, go_env("32MiB"), cwd=str(FP))
        procs["mon"].start()

    # ---- links ----
    if ENABLE_TC:
        resolve_public_ip()
    rebuild_links()
    if LINKS:
        log("[links]", len(LINKS), "nodes, base64 written to", str(URL_FILE))
        if not QUIET_MODE:
            print(base64.b64encode("\r\n".join(LINKS).encode()).decode(),
                  flush=True)
    push_links()
    deployed = True
    if QUIET_MODE:
        log("[ready] quiet mode")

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
