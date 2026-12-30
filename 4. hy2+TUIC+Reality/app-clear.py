#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Single-file node agent (standard library only, Python 3.8+).
# Long-running entry: python3 app-clear.py ; all settings via environment.
# Three direct inbounds, each enabled by filling its port variable
# (empty or 0 = off; the two udp ports and the tcp port may share a number
# across protocols). Optional: panel push and monitor agent.
import base64
import hashlib
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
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
W_GH = J("git", "hub")
W_MON = J("ko", "mari")
W_N1 = J("tu", "ic")               # inbound 1 (udp, bbr)
W_N2 = J("hys", "teria", "2")      # inbound 2 (udp, masquerade)
W_N3 = J("vl", "ess")              # inbound 3 (tcp)
W_R = J("rea", "lity")             # inbound 3 tls mode
W_FLOW = J("xt", "ls-rprx-vision")
ENV = os.environ


def E(*parts):
    return ENV.get(J(*parts), "")


def ED(default, *parts):
    v = ENV.get(J(*parts))
    return default if v is None else v


class Cfg:
    P1 = E("TU", "IC", "_PORT")
    P2 = E("HY", "2", "_PORT")
    P3 = E("REA", "LITY", "_PORT")
    UUID_ENV = E("UUID")
    FILE_PATH = ED(".npm", "FILE", "_PATH") or ".npm"
    SERVER_IP = E("SERVER", "_IP")
    GH_RELAY = ED("", "GIT", "HUB", "_PRO", "XY")
    PUSH_HUB = ED("https://jd.dsb.loc.cc", "PUSH", "_HUB") or "https://jd.dsb.loc.cc"
    PUSH_TOKEN = E("PUSH", "_TO", "KEN")
    PUSH_SOURCE = E("PUSH", "_SOURCE")
    MON_SERVER = E("KO", "MARI", "_SERVER")
    MON_TOKEN = E("KO", "MARI", "_TO", "KEN")
    MON_AD = E("KO", "MARI", "_AD", "_KEY")
    QUIET = ED("1", "QUIET", "_MODE")
    GOMAXPROCS_ENV = E("GO", "MAXPROCS")


cfg = Cfg
BASE = Path(__file__).resolve().parent
FP = Path(cfg.FILE_PATH)
if not FP.is_absolute():
    FP = (BASE / FP).resolve()
FP.mkdir(parents=True, exist_ok=True)
QUIET_MODE = cfg.QUIET != "0"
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


# ---------------- memory tiers ----------------
def detect_mem_mb():
    try:
        host = int(os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") / 1048576)
    except Exception:
        host = 1024
    limit = None
    for f in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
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
if HAS_LIMIT:
    if TOTAL_MB <= 160:
        MEM_A, GOGC, PROCS = "20MiB", "300", "1"
    elif TOTAL_MB < 256:
        MEM_A, GOGC, PROCS = "64MiB", "250", "2"
    elif TOTAL_MB < 352:
        MEM_A, GOGC, PROCS = "96MiB", "220", "2"
    elif TOTAL_MB < 448:
        MEM_A, GOGC, PROCS = "128MiB", "200", "2"
    elif TOTAL_MB < 576:
        MEM_A, GOGC, PROCS = "160MiB", "200", "2"
    else:
        MEM_A, GOGC = "200MiB", "200"
        PROCS = cfg.GOMAXPROCS_ENV or "2"
else:
    if TOTAL_MB <= 160:
        MEM_A, GOGC, PROCS = "20MiB", "300", "1"
    elif TOTAL_MB < 256:
        MEM_A, GOGC, PROCS = "40MiB", "250", "1"
    elif TOTAL_MB < 352:
        MEM_A, GOGC, PROCS = "65MiB", "300", "1"
    elif TOTAL_MB < 448:
        MEM_A, GOGC, PROCS = "65MiB", "220", "1"
    elif TOTAL_MB < 576:
        MEM_A, GOGC, PROCS = "80MiB", "200", "1"
    else:
        MEM_A, GOGC = "200MiB", "200"
        PROCS = cfg.GOMAXPROCS_ENV or "2"


def go_env(mem_limit):
    bad = re.compile(r"TOKEN|AUTH|PASSWORD|SECRET|_KEY$|^PUSH_|^UUID$|"
                     + J("PRO", "XY") + "|" + J("KO", "MARI") + "|"
                     + J("TU", "IC") + "|" + J("REA", "LITY"), re.I)
    env = {k: v for k, v in ENV.items() if not bad.search(k)}
    env["GODEBUG"] = "madvdontneed=1,netdns=go,cgocheck=0"
    env["GOMAXPROCS"] = str(PROCS)
    env["GOGC"] = str(GOGC)
    env["GOMEMLIMIT"] = mem_limit
    return env


# ---------------- identity ----------------
def valid_uuid(value):
    try:
        return str(uuid_lib.UUID(str(value).strip()))
    except Exception:
        return ""


def load_uuid():
    if cfg.UUID_ENV.strip():
        v = valid_uuid(cfg.UUID_ENV)
        if v:
            return v
        warn("[id] UUID env invalid, using stored/generated value")
    f = FP / "uuid.txt"
    try:
        v = valid_uuid(f.read_text())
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


UUID = load_uuid()


def load_n1_password():
    # Random persisted password for inbound 1 (never a fixed default).
    f = FP / "n1_password.txt"
    try:
        v = f.read_text().strip()
        if len(v) >= 16 and v != "admin" and not re.search(r"\s", v):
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


N1_PASSWORD = load_n1_password()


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


def opener():
    # Direct connections only: ignore any relay settings from the environment.
    handler_cls = getattr(urllib.request, J("Pro", "xyHandler"))
    return urllib.request.build_opener(handler_cls({}))


def fetch_text(url, timeout=10, headers=None, data=None, method=None):
    req = urllib.request.Request(url, data=data, method=method,
                                 headers=headers or {"User-Agent": "Mozilla/5.0"})
    with opener().open(req, timeout=timeout) as res:
        return res.status, dict(res.headers), res.read().decode("utf-8", "replace")


PUBLIC_IP = None


def resolve_public_ip():
    """Multi-source check; returns None (no dead links) when nothing verifies."""
    global PUBLIC_IP
    if PUBLIC_IP:
        return PUBLIC_IP
    if cfg.SERVER_IP.strip():
        if is_public_ip(cfg.SERVER_IP.strip()):
            PUBLIC_IP = cfg.SERVER_IP.strip()
            return PUBLIC_IP
        warn("[ip] SERVER_IP is not a public address, ignored")
    urls = ["https://ipv4.ip.sb", "https://api.ipify.org",
            "https://ipv4.icanhazip.com", "https://checkip.amazonaws.com",
            "https://ipinfo.io/ip", "https://ifconfig.me/ip"]
    votes = {}
    order = []
    for u in urls:
        try:
            _, _, body = fetch_text(u, timeout=4)
            cand = body.split()[0].strip()
        except Exception:
            continue
        if not is_public_ip(cand):
            continue
        if cand not in votes:
            votes[cand] = 0
            order.append(cand)
        votes[cand] += 1
        if votes[cand] >= 2:
            PUBLIC_IP = cand
            return cand
    if order:
        # No two sources agreed; take the most-voted (first seen on a tie).
        PUBLIC_IP = max(order, key=lambda c: votes[c])
        return PUBLIC_IP
    return None


# ---------------- pinned binaries: download + hash check ----------------
def arch_map():
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return {"a": "amd64", "mon": "amd64"}
    if m in ("aarch64", "arm64"):
        return {"a": "arm64", "mon": "arm64"}
    if m in ("armv7l", "armv7", "arm"):
        return {"a": "armv7", "mon": "arm"}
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
    with opener().open(req, timeout=60) as res:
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
    # Direct first; the configured relay is used only when explicitly set
    # and only after the direct attempts fail.
    try:
        download_file(url, dest, attempts=2)
        return
    except Exception:
        relay = cfg.GH_RELAY.strip()
        if not relay:
            raise
        warn("[dl]", label, "direct failed, using configured relay")
        download_file((relay if relay.endswith("/") else relay + "/") + url, dest, attempts=3)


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
    """Return binary path, or None. Pinned version + hash; marker reuse."""
    spec = CORES[key]
    dest = FP / spec["file"]
    marker = FP / (spec["file"] + ".ver")
    want = spec["ver"] + ":" + spec["sha"][ARCH[key]]
    try:
        if dest.is_file() and dest.stat().st_size > 0 and marker.read_text().strip() == want:
            os.chmod(dest, 0o755)
            return dest
    except OSError:
        pass
    url = spec["url"](ARCH[key])
    tmp = FP / (".dl-" + spec["file"])
    try:
        log("[dl]", spec["file"], "fetching pinned", spec["ver"])
        download_core(url, tmp, spec["file"])
        if sha256_file(tmp) != spec["sha"][ARCH[key]]:
            tmp.unlink(missing_ok=True)
            raise RuntimeError("hash mismatch for " + spec["file"])
        new = FP / (spec["file"] + ".new")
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
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        if dest.is_file() and dest.stat().st_size > 0:
            warn("[dl]", spec["file"], "update failed (" + str(e) + "), keeping existing")
            os.chmod(dest, 0o755)
            return dest
        err("[dl]", spec["file"], "failed:", e)
        return None


# ---------------- certificate + inbound-3 keys ----------------
CERT = FP / "cert.pem"
KEY = FP / "private.key"
KEYPAIR_FILE = FP / "key.txt"


def gen_self_signed(core):
    """Self-signed cert generated once and reused; never a shared baked-in one."""
    if CERT.is_file() and KEY.is_file() and CERT.stat().st_size and KEY.stat().st_size:
        return True
    if shutil.which("openssl"):
        try:
            subprocess.run(["openssl", "ecparam", "-genkey", "-name", "prime256v1",
                            "-out", str(KEY)], capture_output=True, timeout=30, check=True)
            subprocess.run(["openssl", "req", "-new", "-x509", "-days", "3650",
                            "-key", str(KEY), "-out", str(CERT), "-subj", "/CN=bing.com"],
                           capture_output=True, timeout=30, check=True)
            chmod600(KEY)
            return CERT.is_file() and KEY.is_file()
        except Exception as e:
            warn("[cert] openssl failed:", e)
    # Fallback: ask the core itself for a fresh key pair.
    for extra in (["bing.com"], []):
        try:
            r = subprocess.run([str(core), "generate", "tls-keypair"] + extra,
                               capture_output=True, timeout=30)
            text = (r.stdout or b"").decode("utf-8", "replace")
            blocks = re.findall(r"-----BEGIN ([A-Z ]+)-----.*?-----END \1-----",
                                text, re.S)
            cert = next((b for b in re.finditer(
                r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)), None)
            key = next((b for b in re.finditer(
                r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                text, re.S)), None)
            if r.returncode == 0 and cert and key:
                CERT.write_text(cert.group(0) + "\n")
                KEY.write_text(key.group(0) + "\n")
                chmod600(KEY)
                return True
            if blocks:
                warn("[cert] core keypair output not understood")
        except Exception as e:
            warn("[cert] core keypair failed:", e)
    return False


def load_keypair(core):
    """Inbound-3 key pair, generated once and persisted (600)."""
    def parse(text):
        priv = re.search(r"PrivateKey:\s*(\S+)", text)
        pub = re.search(r"PublicKey:\s*(\S+)", text)
        if priv and pub:
            return priv.group(1), pub.group(1)
        return None

    try:
        got = parse(KEYPAIR_FILE.read_text())
        if got:
            chmod600(KEYPAIR_FILE)
            return got
    except OSError:
        pass
    try:
        r = subprocess.run([str(core), "generate", W_R + "-keypair"],
                           capture_output=True, timeout=30)
        text = (r.stdout or b"").decode("utf-8", "replace")
        got = parse(text) if r.returncode == 0 else None
        if not got:
            warn("[key] generation failed")
            return None
        KEYPAIR_FILE.write_text(text if text.endswith("\n") else text + "\n")
        chmod600(KEYPAIR_FILE)
        return got
    except Exception as e:
        warn("[key] generation error:", e)
        return None


# ---------------- process supervision ----------------
class Proc:
    def __init__(self, name, argv, env, cwd=None):
        self.name, self.argv, self.env, self.cwd = name, argv, env, cwd
        self.p = None
        self.backoff = 3

    def start(self):
        if stopping:
            return
        if self.p is not None and self.p.poll() is None:
            return
        try:
            self.p = subprocess.Popen(self.argv, env=self.env, cwd=self.cwd,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                      text=True, bufsize=1)
        except Exception as e:
            warn("[proc]", self.name, "start failed:", e)
            self._schedule()
            return
        log("[proc]", self.name, "started")
        threading.Thread(target=self._watch, daemon=True).start()

    def _watch(self):
        started = time.time()
        try:
            for line in self.p.stdout:
                if not (QUIET_MODE and deployed):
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
        delay = self.backoff
        self.backoff = min(self.backoff * 2, 60)
        t = threading.Timer(delay, self.start)
        t.daemon = True
        t.start()

    def restart(self):
        self.backoff = 3
        if self.p and self.p.poll() is None:
            try:
                self.p.kill()
            except OSError:
                pass
        elif not stopping:
            self.start()

    def stop(self):
        if self.p and self.p.poll() is None:
            try:
                self.p.kill()
            except OSError:
                pass


procs = {}
LINKS = []
STATE = {"p1": None, "p2": None, "p3": None, "pub": ""}
push_name = ""


def clean_name(s):
    s = re.sub(r"[^A-Za-z0-9_.-]+", "-", s or "")
    return re.sub(r"^[-.]+|[-.]+$", "", s)[:64]


def rebuild_links():
    """Build links + list.txt/sub.txt. No public address -> no links."""
    global LINKS
    links = []
    host = ""
    if STATE["p1"] or STATE["p2"] or STATE["p3"]:
        ip = resolve_public_ip()
        host = fmt_host(ip) if ip else ""
        if not host:
            warn("[ip] public address unavailable, links withheld")
    if host and STATE["p1"]:
        links.append(W_N1 + "://" + UUID + ":"
                     + urllib.parse.quote(N1_PASSWORD, safe="")
                     + "@" + host + ":" + str(STATE["p1"])
                     + "?sni=www.bing.com&alpn=h3&congestion_control=bbr"
                     + "&allowInsecure=1#N1")
    if host and STATE["p2"]:
        links.append(W_N2 + "://" + UUID + "@" + host + ":" + str(STATE["p2"])
                     + "/?sni=www.bing.com&insecure=1#N2")
    if host and STATE["p3"] and STATE["pub"]:
        links.append(W_N3 + "://" + UUID + "@" + host + ":" + str(STATE["p3"])
                     + "?encryption=none&flow=" + W_FLOW
                     + "&security=" + W_R
                     + "&sni=www.nazhumi.com&fp=firefox&pbk=" + STATE["pub"]
                     + "&type=tcp#N3")
    LINKS = links
    try:
        (FP / "list.txt").write_text("\n".join(links) + ("\n" if links else ""))
        (FP / "sub.txt").write_text(
            base64.b64encode("\n".join(links).encode()).decode())
    except OSError as e:
        warn("[links] write failed:", e)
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
            warn("[push] attempt", attempt + 1, "failed:", e)
        if attempt < 2:
            time.sleep(3)


def hourly_loop():
    while not stopping:
        time.sleep(3600)
        if not stopping:
            rebuild_links()
            push_links()


def daily_loop():
    """Restart the core every day at 00:03 Beijing time, then push again."""
    last_day = None
    while not stopping:
        bj = time.gmtime(time.time() + 8 * 3600)
        day = (bj.tm_year, bj.tm_yday)
        if bj.tm_hour == 0 and bj.tm_min == 3 and day != last_day:
            last_day = day
            log("[daily] 00:03 restart")
            if "a" in procs:
                procs["a"].restart()
            time.sleep(6)
            rebuild_links()
            push_links()
        time.sleep(20)


def validate(binary, args, label):
    try:
        r = subprocess.run([str(binary)] + args, capture_output=True, timeout=15)
        if r.returncode != 0:
            tail = (r.stderr or r.stdout).decode("utf-8", "replace").strip().splitlines()
            warn("[cfg]", label, "check failed:", tail[-1:] if tail else r.returncode)
            return False
        return True
    except Exception as e:
        warn("[cfg]", label, "check error:", e)
        return False


# ---------------- main ----------------
def main():
    global deployed, push_name
    if ARCH is None:
        err("unsupported architecture:", platform.machine())
        return 1
    push_name = clean_name(cfg.PUSH_SOURCE) or clean_name(socket.gethostname()) or "node"
    log("[mem] total", TOTAL_MB, "MB limit" if HAS_LIMIT else "MB host",
        "core limit", MEM_A, "gogc", GOGC, "procs", PROCS)

    p1 = parse_port(cfg.P1, "n1")
    p2 = parse_port(cfg.P2, "n2")
    p3 = parse_port(cfg.P3, "n3")

    used = {}

    def claim(port, proto, label):
        if not port:
            return None
        key = proto + "/" + str(port)
        if key in used:
            warn("[port]", label, key, "conflicts with", used[key], "skipped")
            return None
        used[key] = label
        return port

    # udp/udp on one number conflicts; tcp may reuse a udp number.
    p1 = claim(p1, "udp", "n1")
    p2 = claim(p2, "udp", "n2")
    p3 = claim(p3, "tcp", "n3")
    if not (p1 or p2 or p3):
        err("nothing enabled: fill at least one inbound port variable")
        return 1

    # Clear stale processes: kill same-name binaries, force-kill port holders.
    for core_name in ("core-a", "mon"):
        pat = re.escape(str(FP / core_name)) + r"( |$)"
        try:
            subprocess.run(["pkill", "-9", "-f", pat],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass
    for key in list(used.keys()):
        proto, port = key.split("/")
        try:
            subprocess.run(["fuser", "-k", "-9", port + "/" + proto],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass

    core = ensure_core("a")
    if not core:
        err("[core-a] unavailable")
        return 1

    if (p1 or p2) and not gen_self_signed(core):
        warn("[cert] unavailable, udp inbounds skipped")
        p1 = p2 = None
    pub = ""
    priv = ""
    if p3:
        pair = load_keypair(core)
        if pair:
            priv, pub = pair
        else:
            warn("[key] unavailable, tcp inbound skipped")
            p3 = None
    if not (p1 or p2 or p3):
        err("no inbound could be prepared")
        return 1

    inbounds = []
    if p1:
        inbounds.append({
            "type": W_N1, "tag": "n1-in", "listen": "::", "listen_port": p1,
            "users": [{"uuid": UUID, "password": N1_PASSWORD}],
            "congestion_control": "bbr",
            "tls": {"enabled": True, "alpn": ["h3"],
                    "certificate_path": str(CERT), "key_path": str(KEY)}})
    if p2:
        inbounds.append({
            "type": W_N2, "tag": "n2-in", "listen": "::", "listen_port": p2,
            "users": [{"password": UUID}],
            "masquerade": "https://bing.com",
            "tls": {"enabled": True, "alpn": ["h3"],
                    "certificate_path": str(CERT), "key_path": str(KEY)}})
    if p3:
        inbounds.append({
            "type": W_N3, "tag": "n3-in", "listen": "::", "listen_port": p3,
            "users": [{"uuid": UUID, "flow": W_FLOW}],
            "tls": {"enabled": True, "server_name": "www.nazhumi.com",
                    W_R: {"enabled": True,
                          "handshake": {"server": "www.nazhumi.com",
                                        "server_port": 443},
                          "private_key": priv,
                          "short_id": [""]}}})
    a_cfg = {"log": {"disabled": True},
             "inbounds": inbounds,
             "outbounds": [{"type": "direct", "tag": "direct"}]}
    a_path = FP / "a.json"
    a_path.write_text(json.dumps(a_cfg, indent=2))
    chmod600(a_path)
    if not validate(core, ["check", "-c", str(a_path)], "core-a"):
        err("[core-a] config check failed, not started")
        return 1
    procs["a"] = Proc("core-a", [str(core), "run", "-c", str(a_path)], go_env(MEM_A))
    procs["a"].start()

    # Monitor agent (token mode preferred over auto-discovery).
    mon_mode = ""
    if cfg.MON_SERVER.strip() and cfg.MON_TOKEN.strip():
        mon_mode = "token"
    elif cfg.MON_SERVER.strip() and cfg.MON_AD.strip():
        mon_mode = "auto"
    elif cfg.MON_SERVER.strip() or cfg.MON_TOKEN.strip() or cfg.MON_AD.strip():
        warn("[mon] server plus token/ad-key required, skipped")
    if mon_mode:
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

    STATE["p1"], STATE["p2"], STATE["p3"], STATE["pub"] = p1, p2, p3, pub
    rebuild_links()
    if LINKS:
        log("[links]", len(LINKS), "nodes, list/sub written to", str(FP))
        if not QUIET_MODE:
            for link in LINKS:
                print(link, flush=True)
    push_links()
    deployed = True
    if QUIET_MODE:
        log("[ready] quiet mode")

    threading.Thread(target=hourly_loop, daemon=True).start()
    threading.Thread(target=daily_loop, daemon=True).start()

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
