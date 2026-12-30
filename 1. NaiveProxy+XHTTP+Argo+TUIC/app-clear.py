#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Single-file node agent (standard library only, Python 3.8+).
# Long-running entry: python3 app-clear.py ; all settings via environment.
# Direct protocols are enabled by filling their port variables.
# Optional: panel push, monitor agent, fixed or temporary channel.
import base64
import calendar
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
import zipfile
from pathlib import Path


def J(*parts):
    return "".join(parts)


# Assembled names (kept out of plain text).
W_A = J("sing", "-box")            # core A
W_B = J("xr", "ay")                # core B
W_CH = J("cloud", "flared")        # channel binary
W_CF = J("cloud", "flare")
W_GH = J("git", "hub")
W_NV = J("na", "ive")
W_TC = J("tu", "ic")
W_XH = J("xh", "ttp")
W_VL = J("vl", "ess")
W_CHN = J("ar", "go")
W_MON = J("ko", "mari")
W_TCD = J("try", W_CF, ".com")
ENV = os.environ


def E(*parts):
    return ENV.get(J(*parts), "")


def ED(default, *parts):
    v = ENV.get(J(*parts))
    return default if v is None else v


class Cfg:
    CF_TOKEN = E("CF", "_API", "_TO", "KEN")
    NV_H2 = E("NA", "IVE", "_H2", "_PORT")
    NV_H3 = E("NA", "IVE", "_H3", "_PORT")
    NV_DOMAIN = E("NA", "IVE", "_DOMAIN")
    XH_H2 = E("XH", "TTP", "_H2", "_PORT")
    XH_H3 = E("XH", "TTP", "_H3", "_PORT")
    XH_DOMAIN = E("XH", "TTP", "_DOMAIN")
    TC_PORT = E("TU", "IC", "_PORT")
    TC_DOMAIN = E("TU", "IC", "_DOMAIN")
    CH_PORT = ED("8001", "AR", "GO", "_PORT")
    CH_DOMAIN = E("AR", "GO", "_DOMAIN")
    CH_AUTH = E("AR", "GO", "_AUTH")
    CH_TEMP = E("AR", "GO", "_TEMP")
    CH_PROTO = ED("http2", "AR", "GO", "_PROTOCOL") or "http2"
    CH_CONNS = ED("4", "AR", "GO", "_CONNECTIONS") or "4"
    CFIP = ED("www.teamviewer.com", "CFIP")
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
    GOMAXPROCS_ENV = E("GO", "MAXPROCS")


cfg = Cfg
BASE = Path(__file__).resolve().parent
FP = Path(cfg.FILE_PATH)
if not FP.is_absolute():
    FP = (Path.cwd() / FP).resolve()
FP.mkdir(parents=True, exist_ok=True)
URL_FILE = Path(cfg.URL_FILE)
if not URL_FILE.is_absolute():
    URL_FILE = (Path.cwd() / URL_FILE).resolve()
CERTS = FP / "certs"
CERTS.mkdir(parents=True, exist_ok=True)
QUIET_MODE = cfg.QUIET != "0"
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


# ---------------- memory tiers ----------------
def detect_mem_mb():
    host = None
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
LOW_MEM = TOTAL_MB <= 160
if HAS_LIMIT:
    if TOTAL_MB <= 160:
        MEM_A, MEM_B, MEM_CH, GOGC, PROCS = "20MiB", "32MiB", "45MiB", "300", "1"
    elif TOTAL_MB < 256:
        MEM_A, MEM_B, MEM_CH, GOGC, PROCS = "64MiB", "64MiB", "96MiB", "250", "2"
    elif TOTAL_MB < 352:
        MEM_A, MEM_B, MEM_CH, GOGC, PROCS = "96MiB", "96MiB", "128MiB", "220", "2"
    elif TOTAL_MB < 448:
        MEM_A, MEM_B, MEM_CH, GOGC, PROCS = "128MiB", "128MiB", "160MiB", "200", "2"
    elif TOTAL_MB < 576:
        MEM_A, MEM_B, MEM_CH, GOGC, PROCS = "160MiB", "160MiB", "224MiB", "200", "2"
    else:
        MEM_A, MEM_B, MEM_CH, GOGC = "200MiB", "200MiB", "350MiB", "200"
        PROCS = cfg.GOMAXPROCS_ENV or "2"
else:
    if TOTAL_MB <= 160:
        MEM_A, MEM_B, MEM_CH, GOGC, PROCS = "20MiB", "32MiB", "45MiB", "300", "1"
    elif TOTAL_MB < 256:
        MEM_A, MEM_B, MEM_CH, GOGC, PROCS = "40MiB", "40MiB", "90MiB", "250", "1"
    elif TOTAL_MB < 352:
        MEM_A, MEM_B, MEM_CH, GOGC, PROCS = "65MiB", "65MiB", "130MiB", "300", "1"
    elif TOTAL_MB < 448:
        MEM_A, MEM_B, MEM_CH, GOGC, PROCS = "65MiB", "65MiB", "140MiB", "220", "1"
    elif TOTAL_MB < 576:
        MEM_A, MEM_B, MEM_CH, GOGC, PROCS = "80MiB", "80MiB", "160MiB", "200", "1"
    else:
        MEM_A, MEM_B, MEM_CH, GOGC = "200MiB", "200MiB", "350MiB", "200"
        PROCS = cfg.GOMAXPROCS_ENV or "2"


def go_env(mem_limit):
    bad = re.compile(r"TOKEN|AUTH|PASSWORD|SECRET", re.I)
    env = {k: v for k, v in ENV.items() if not bad.search(k)}
    env["GODEBUG"] = "madvdontneed=1,netdns=go,cgocheck=0"
    env["GOMAXPROCS"] = str(PROCS)
    env["GOGC"] = str(GOGC)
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


UUID = load_uuid()
XH_PATH = "/" + UUID + "-" + W_XH
XH_H2_PATH = "/" + UUID + "-xh2"
XH_H3_PATH = "/" + UUID + "-xh3"


def load_tc_password():
    f = FP / "tc_password.txt"
    try:
        v = f.read_text().strip()
        if re.fullmatch(r"[0-9a-f]{64}", v):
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


def load_nv_credential():
    f = FP / "nv_credential.txt"
    try:
        m = re.fullmatch(r"([0-9a-f]{32}):([0-9a-f]{64})", f.read_text().strip())
        if m:
            return m.group(1), m.group(2)
    except OSError:
        pass
    user, pwd = secrets.token_hex(16), secrets.token_hex(32)
    try:
        f.write_text(user + ":" + pwd)
        chmod600(f)
    except OSError:
        pass
    return user, pwd


TC_PASSWORD = load_tc_password()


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


def port_free(port, proto):
    fam = socket.AF_INET6
    typ = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    for family, addr in ((socket.AF_INET6, ("::", port)), (socket.AF_INET, ("0.0.0.0", port))):
        s = None
        try:
            s = socket.socket(family, typ)
            if family == socket.AF_INET6:
                try:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                except OSError:
                    pass
            s.bind(addr)
        except OSError:
            return False
        finally:
            if s:
                s.close()
    return True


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


# ---------------- pinned cores: download + hash check ----------------
def arch_map():
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return {"a": "amd64", "b": "64", "ch": "amd64", "mon": "amd64"}
    if m in ("aarch64", "arm64"):
        return {"a": "arm64", "b": "arm64-v8a", "ch": "arm64", "mon": "arm64"}
    if m in ("armv7l", "armv7", "arm"):
        return {"a": "armv7", "b": "arm32-v7a", "ch": "arm", "mon": "arm"}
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
    "b": {
        "file": "core-b", "ver": "26.10.31", "kind": "zip", "member": W_B,
        "url": lambda a: GH + J("XT", "LS") + "/" + W_B + "-core/releases/download/v26.10.31/"
                         + J("Xr", "ay") + "-linux-" + a + ".zip",
        "sha": {"64": "e4bd9119f50ae7c41658b1abd0679ae06f98bd864a2907ff33f2f2cf7081b214",
                "arm64-v8a": "1811c8f1da0c3b6dc707ebaf1c8390e987ba39859a8f0a7aadd8526157f2ec8d",
                "arm32-v7a": "2387f55239ee7799fd67d5382e79f589c1da07a97d993e86b058f2290b8e456b"},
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
    except Exception as e:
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
    """Return binary path, or None. Pinned version + hash; cache reuse."""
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
        digest = sha256_file(tmp)
        if digest != spec["sha"][ARCH[key]]:
            tmp.unlink(missing_ok=True)
            raise RuntimeError("hash mismatch for " + spec["file"])
        new = FP / (spec["file"] + ".new")
        if spec["kind"] == "raw":
            os.replace(tmp, new)
        elif spec["kind"] == "tar":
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
        else:
            with zipfile.ZipFile(tmp) as zf:
                data = zf.read(spec["member"])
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


# ---------------- certificates: DNS-01 + ACME ----------------
ACME_KEY = FP / "acme_account.key"
SELF_CERT = FP / "cert.pem"
SELF_KEY = FP / "private.key"
cert_registry = {}


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def openssl(args, inp=None, timeout=30):
    r = subprocess.run(["openssl"] + args, input=inp, capture_output=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError("openssl " + args[0] + " failed")
    return r.stdout


def gen_self_signed():
    if SELF_CERT.is_file() and SELF_KEY.is_file():
        return True
    try:
        openssl(["ecparam", "-genkey", "-name", "prime256v1", "-out", str(SELF_KEY)])
        openssl(["req", "-new", "-x509", "-days", "3650", "-key", str(SELF_KEY),
                 "-out", str(SELF_CERT), "-subj", "/CN=bing.com"])
        chmod600(SELF_KEY)
        return True
    except Exception:
        return False


def cf_api(token, method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    status, _, text = fetch_text(
        "https://api." + W_CF + ".com/client/v4" + path, timeout=15, data=data,
        method=method,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json",
                 "User-Agent": "node-agent"})
    try:
        obj = json.loads(text)
    except ValueError:
        obj = None
    if not obj or obj.get("success") is not True:
        detail = "HTTP " + str(status)
        if obj and obj.get("errors"):
            detail = "; ".join(str(e.get("code", "")) + " " + str(e.get("message", ""))
                               for e in obj["errors"])
        raise RuntimeError("dns api failed: " + detail)
    return obj.get("result")


def find_zone(token, domain):
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        cand = ".".join(labels[i:])
        zones = cf_api(token, "GET", "/zones?name=" + urllib.parse.quote(cand)
                       + "&status=active&per_page=1")
        if zones:
            return zones[0]["id"]
    raise RuntimeError("zone not found for " + domain)


def wait_txt(name, expected):
    deadline = time.time() + 180
    while time.time() < deadline:
        try:
            _, _, text = fetch_text(
                "https://" + W_CF + "-dns.com/dns-query?name="
                + urllib.parse.quote(name) + "&type=TXT", timeout=10,
                headers={"Accept": "application/dns-json", "User-Agent": "node-agent"})
            answers = json.loads(text).get("Answer") or []
            if any(str(a.get("data", "")).replace('"', "").strip() == expected
                   for a in answers):
                return True
        except Exception:
            pass
        time.sleep(5)
    warn("[cert] txt not confirmed in 180s, submitting anyway")
    return False


def account_jwk():
    if not ACME_KEY.is_file():
        openssl(["ecparam", "-genkey", "-name", "prime256v1", "-out", str(ACME_KEY)])
        chmod600(ACME_KEY)
    der = openssl(["ec", "-in", str(ACME_KEY), "-pubout", "-outform", "DER"])
    point = der[-65:]
    if len(point) != 65 or point[0] != 4:
        raise RuntimeError("bad account key")
    return {"crv": "P-256", "kty": "EC",
            "x": b64url(point[1:33]), "y": b64url(point[33:65])}


def der_to_raw_sig(der):
    # ECDSA DER: SEQUENCE { INTEGER r, INTEGER s } -> r||s (32+32)
    if der[0] != 0x30:
        raise RuntimeError("bad signature")
    idx = 2
    if der[1] & 0x80:
        idx = 2 + (der[1] & 0x7F)
    vals = []
    for _ in range(2):
        if der[idx] != 0x02:
            raise RuntimeError("bad signature")
        ln = der[idx + 1]
        vals.append(der[idx + 2:idx + 2 + ln].lstrip(b"\x00").rjust(32, b"\x00"))
        idx += 2 + ln
    return vals[0] + vals[1]


def issue_cert(domain, token, dest_cert, dest_key):
    zone = find_zone(token, domain)
    jwk = account_jwk()
    thumb = b64url(hashlib.sha256(json.dumps(
        {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]},
        separators=(",", ":"), sort_keys=True).encode()).digest())
    _, _, text = fetch_text("https://acme-v02.api." + J("lets", "encrypt") + ".org/directory",
                            timeout=15)
    directory = json.loads(text)
    state = {"nonce": None, "kid": None}

    def refresh_nonce():
        req = urllib.request.Request(directory["newNonce"], method="HEAD",
                                     headers={"User-Agent": "node-agent"})
        with urllib.request.build_opener().open(req, timeout=15) as res:
            state["nonce"] = res.headers.get("Replay-Nonce")
        if not state["nonce"]:
            raise RuntimeError("no nonce")

    def post(url, payload, use_jwk=False):
        for attempt in range(3):
            header = {"alg": "ES256", "nonce": state["nonce"], "url": url}
            if use_jwk:
                header["jwk"] = jwk
            else:
                header["kid"] = state["kid"]
            protected = b64url(json.dumps(header).encode())
            body_b64 = "" if payload == "" else b64url(json.dumps(payload).encode())
            signing = (protected + "." + body_b64).encode()
            sig = der_to_raw_sig(openssl(["dgst", "-sha256", "-sign", str(ACME_KEY)],
                                         inp=signing))
            req = urllib.request.Request(
                url, method="POST",
                data=json.dumps({"protected": protected, "payload": body_b64,
                                 "signature": b64url(sig)}).encode(),
                headers={"Content-Type": "application/jose+json",
                         "User-Agent": "node-agent"})
            try:
                with urllib.request.build_opener().open(req, timeout=30) as res:
                    status, headers = res.status, dict(res.headers)
                    text2 = res.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                status, headers = e.code, dict(e.headers)
                text2 = e.read().decode("utf-8", "replace")
            if headers.get("Replay-Nonce"):
                state["nonce"] = headers["Replay-Nonce"]
            try:
                obj = json.loads(text2)
            except ValueError:
                obj = None
            if 200 <= status < 300:
                return headers, obj, text2
            if obj and "badNonce" in str(obj.get("type", "")) and attempt < 2:
                refresh_nonce()
                continue
            raise RuntimeError("acme failed %d %s" % (status, (obj or {}).get("detail", text2[:200])))
        raise RuntimeError("acme nonce retries exhausted")

    refresh_nonce()
    headers, _, _ = post(directory["newAccount"],
                         {"termsOfServiceAgreed": True,
                          "contact": ["mailto:admin@" + domain]}, use_jwk=True)
    state["kid"] = headers.get("Location")
    if not state["kid"]:
        raise RuntimeError("no account url")
    headers, order, _ = post(directory["newOrder"],
                             {"identifiers": [{"type": "dns", "value": domain}]})
    order_url = headers.get("Location")
    authz_url = order["authorizations"][0]
    _, authz, _ = post(authz_url, "")
    challenge = next((c for c in authz.get("challenges", []) if c.get("type") == "dns-01"), None)
    if not challenge:
        raise RuntimeError("no dns-01 challenge")
    txt = b64url(hashlib.sha256((challenge["token"] + "." + thumb).encode()).digest())
    record = "_acme-challenge." + domain
    record_id = None
    tmp_dir = dest_cert.parent / (".acme-tmp-" + str(os.getpid()))
    try:
        try:
            created = cf_api(token, "POST", "/zones/" + zone + "/dns_records",
                             {"type": "TXT", "name": record, "content": txt, "ttl": 60})
            record_id = created.get("id")
        except Exception:
            existing = cf_api(token, "GET", "/zones/" + zone
                              + "/dns_records?type=TXT&name=" + urllib.parse.quote(record)
                              + "&per_page=100") or []
            match = next((r for r in existing
                          if str(r.get("content", "")).replace('"', "") == txt), None)
            if not match:
                raise
            record_id = match["id"]
        wait_txt(record, txt)
        post(challenge["url"], {})
        deadline = time.time() + 180
        status = authz.get("status")
        while status in ("pending", "processing"):
            if time.time() > deadline:
                raise RuntimeError("validation timeout")
            time.sleep(3)
            _, obj, _ = post(authz_url, "")
            status = obj.get("status")
        if status != "valid":
            raise RuntimeError("validation status " + str(status))
        deadline = time.time() + 120
        while order.get("status") in ("pending", "processing"):
            if time.time() > deadline:
                raise RuntimeError("order timeout")
            time.sleep(3)
            _, order, _ = post(order_url, "")
        if order.get("status") not in ("ready", "valid"):
            raise RuntimeError("order status " + str(order.get("status")))
        tmp_dir.mkdir(parents=True, exist_ok=True)
        tmp_key = tmp_dir / "private.key"
        tmp_csr = tmp_dir / "request.csr"
        openssl(["ecparam", "-genkey", "-name", "prime256v1", "-out", str(tmp_key)])
        try:
            openssl(["req", "-new", "-key", str(tmp_key), "-out", str(tmp_csr),
                     "-subj", "/CN=" + domain, "-addext", "subjectAltName=DNS:" + domain])
        except Exception:
            cnf = tmp_dir / "csr.cnf"
            cnf.write_text("[req]\ndistinguished_name=dn\nreq_extensions=ext\nprompt=no\n"
                           "[dn]\nCN=" + domain + "\n[ext]\nsubjectAltName=DNS:" + domain + "\n")
            openssl(["req", "-new", "-key", str(tmp_key), "-out", str(tmp_csr),
                     "-config", str(cnf)])
        csr_der = openssl(["req", "-in", str(tmp_csr), "-outform", "DER"])
        _, order, _ = post(order["finalize"], {"csr": b64url(csr_der)})
        deadline = time.time() + 120
        while order.get("status") in ("processing", "pending"):
            if time.time() > deadline:
                raise RuntimeError("issuance timeout")
            time.sleep(3)
            _, order, _ = post(order_url, "")
        if order.get("status") != "valid" or not order.get("certificate"):
            raise RuntimeError("issuance incomplete")
        _, _, fullchain = post(order["certificate"], "")
        if "BEGIN CERTIFICATE" not in fullchain:
            raise RuntimeError("bad certificate body")
        dest_cert.parent.mkdir(parents=True, exist_ok=True)
        tmp_cert = tmp_dir / "fullchain.cer"
        tmp_cert.write_text(fullchain)
        os.replace(tmp_key, dest_key)
        chmod600(dest_key)
        os.replace(tmp_cert, dest_cert)
    finally:
        if record_id:
            try:
                cf_api(token, "DELETE", "/zones/" + zone + "/dns_records/" + record_id)
            except Exception:
                pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


def cert_expiry(domain, cert_file, key_file):
    try:
        if not cert_file.is_file() or not key_file.is_file():
            return None
        out = openssl(["x509", "-in", str(cert_file), "-noout", "-enddate",
                       "-ext", "subjectAltName"]).decode("utf-8", "replace")
        sans = [s.strip().lower() for s in re.findall(r"DNS:([^,\s]+)", out)]
        if domain not in sans:
            return None
        cert_pub = openssl(["x509", "-in", str(cert_file), "-pubkey", "-noout"])
        key_pub = openssl(["pkey", "-in", str(key_file), "-pubout"])
        if cert_pub.strip() != key_pub.strip():
            return None
        m = re.search(r"notAfter=(.+)", out)
        if not m:
            return None
        return calendar.timegm(time.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z"))
    except Exception:
        return None


def ensure_domain_cert(domain, token, service):
    cert_dir = CERTS / domain
    cert_path, key_path = cert_dir / "fullchain.cer", cert_dir / "private.key"
    entry = cert_registry.setdefault(domain, {"token": token, "services": set()})
    if token:
        entry["token"] = token
    if service:
        entry["services"].add(service)
    expiry = cert_expiry(domain, cert_path, key_path)
    now = time.time()
    if expiry and expiry - now > 30 * 86400:
        return cert_path, key_path, False
    log("[cert]", domain, "issuing/renewing via dns-01")
    try:
        issue_cert(domain, entry["token"], cert_path, key_path)
    except Exception as e:
        if expiry and expiry > now:
            warn("[cert]", domain, "renew failed, keeping existing:", e)
            return cert_path, key_path, False
        raise
    if not cert_expiry(domain, cert_path, key_path):
        raise RuntimeError("issued cert failed check")
    log("[cert]", domain, "ready")
    return cert_path, key_path, True


# ---------------- process supervision ----------------
class Proc:
    def __init__(self, name, argv, env, cwd=None, on_output=None):
        self.name, self.argv, self.env, self.cwd = name, argv, env, cwd
        self.on_output = on_output
        self.p = None
        self.backoff = 3
        self.thread = None

    def start(self):
        if stopping:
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
        self.thread = threading.Thread(target=self._watch, daemon=True)
        self.thread.start()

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
        delay = self.backoff
        self.backoff = min(self.backoff * 2, 60)
        t = threading.Timer(delay, self.start)
        t.daemon = True
        t.start()

    def restart(self):
        if self.p and self.p.poll() is None:
            try:
                self.p.kill()
            except OSError:
                pass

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


def clean_name(s):
    s = re.sub(r"[^A-Za-z0-9_.-]+", "-", s or "")
    return re.sub(r"^[-.]+|[-.]+$", "", s)[:64]


def rebuild_links():
    global LINKS
    links = list(base_links)
    if CH_HOST:
        for alpn, tag in (("h2", "CH-H2"), ("h3", "CH-H3")):
            links.append(W_VL + "://" + UUID + "@" + cfg.CFIP + ":" + cfg.CFPORT
                         + "?encryption=none&security=tls&alpn=" + alpn
                         + "&sni=" + CH_HOST + "&fp=chrome&type=" + W_XH
                         + "&mode=auto&host=" + CH_HOST
                         + "&path=" + urllib.parse.quote(XH_PATH, safe="")
                         + "#" + tag)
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
            warn("[push] attempt", attempt + 1, "failed:", e)
        if attempt < 2:
            time.sleep(3)


def hourly_push_loop():
    while not stopping:
        time.sleep(3600)
        if not stopping:
            rebuild_links()
            push_links()


TEMP_RE = re.compile(r"https://([a-z0-9]+(?:-[a-z0-9]+)+)\." + re.escape(W_TCD))


def on_channel_output(buf):
    global CH_HOST
    if CH_FIXED:
        return
    m = TEMP_RE.search(buf)
    if not m:
        return
    host = m.group(1) + "." + W_TCD
    if host == "api." + W_TCD or host == CH_HOST:
        return
    CH_HOST = host
    log("[chan] temporary host ready")
    rebuild_links()
    threading.Thread(target=push_links, daemon=True).start()


# ---------------- main ----------------
def validate(binary, args, label):
    try:
        r = subprocess.run([str(binary)] + args, capture_output=True, timeout=15)
        if r.returncode != 0:
            warn("[cfg]", label, "check failed:",
                 (r.stderr or r.stdout).decode("utf-8", "replace").strip().splitlines()[-1:]
                 )
            return False
        return True
    except Exception as e:
        warn("[cfg]", label, "check error:", e)
        return False


def cert_renewal_loop():
    while not stopping:
        time.sleep(86400)
        for domain, entry in list(cert_registry.items()):
            if stopping:
                return
            try:
                _, _, issued = ensure_domain_cert(domain, entry["token"], None)
                if issued:
                    if "a" in entry["services"] and "a" in procs:
                        procs["a"].restart()
                    if "b" in entry["services"] and "b" in procs:
                        procs["b"].restart()
            except Exception as e:
                warn("[cert]", domain, "renewal check failed:", e)


def main():
    global deployed, CH_HOST, CH_FIXED, base_links, push_name
    if ARCH is None:
        err("unsupported architecture:", platform.machine())
        return 1
    push_name = clean_name(cfg.PUSH_SOURCE) or clean_name(socket.gethostname()) or "node"
    log("[mem] total", TOTAL_MB, "MB limit" if HAS_LIMIT else "MB host",
        "limits a/b/chan", MEM_A, MEM_B, MEM_CH, "gogc", GOGC, "procs", PROCS)

    nv_h2 = parse_port(cfg.NV_H2, "nv-h2")
    nv_h3 = parse_port(cfg.NV_H3, "nv-h3")
    xh_h2 = parse_port(cfg.XH_H2, "xh-h2")
    xh_h3 = parse_port(cfg.XH_H3, "xh-h3")
    tc_port = parse_port(cfg.TC_PORT, "tc")
    ch_port = parse_port(cfg.CH_PORT, "chan") or 8001
    ch_domain = normalize_domain(cfg.CH_DOMAIN)
    ch_auth = clean_secret(cfg.CH_AUTH)
    CH_FIXED = bool(ch_domain and ch_auth)
    ch_temp = cfg.CH_TEMP.strip() == "1" and not CH_FIXED
    if cfg.CH_DOMAIN.strip() and not CH_FIXED and not ch_temp:
        warn("[chan] fixed channel needs domain+auth together, skipped")
    enable_chan = CH_FIXED or ch_temp
    if CH_FIXED:
        CH_HOST = ch_domain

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

    nv_h2 = claim(nv_h2, "tcp", "nv-h2")
    nv_h3 = claim(nv_h3, "udp", "nv-h3")
    xh_h2 = claim(xh_h2, "tcp", "xh-h2")
    xh_h3 = claim(xh_h3, "udp", "xh-h3")
    tc_port = claim(tc_port, "udp", "tc")
    if enable_chan:
        claim(ch_port, "tcp", "chan-local")

    # clear stale processes: kill same-name cores, then force-kill port holders
    for core_name in ("core-a", "core-b", "chan", "mon"):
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

    enable_nv = bool(nv_h2 or nv_h3)
    enable_xh = bool(xh_h2 or xh_h3)
    enable_tc = bool(tc_port)
    token = clean_secret(cfg.CF_TOKEN)

    def resolve_cert(label, domain_raw, service, self_sni):
        domain = normalize_domain(domain_raw)
        if domain_raw.strip() and not domain:
            warn("[cert]", label, "domain invalid, self-signed fallback")
        if domain and token:
            try:
                cert, key, _ = ensure_domain_cert(domain, token, service)
                log("[cert]", label, "domain cert", domain)
                return {"cert": str(cert), "key": str(key), "sni": domain,
                        "host": domain, "insecure": "0"}
            except Exception as e:
                warn("[cert]", label, "issue failed, self-signed fallback:", e)
        if gen_self_signed():
            return {"cert": str(SELF_CERT), "key": str(SELF_KEY), "sni": self_sni,
                    "host": None, "insecure": "1"}
        warn("[cert]", label, "self-signed failed (openssl missing?), skipped")
        return None

    tc_cert = resolve_cert("tc", cfg.TC_DOMAIN, "a", "www.bing.com") if enable_tc else None
    if enable_tc and not tc_cert:
        enable_tc = False
    xh_cert = resolve_cert("xh", cfg.XH_DOMAIN, "b", "bing.com") if enable_xh else None
    if enable_xh and not xh_cert:
        enable_xh = False
    nv_cert, nv_domain = None, ""
    if enable_nv:
        nv_domain = normalize_domain(cfg.NV_DOMAIN)
        if not nv_domain or not token:
            warn("[nv] needs domain + dns token, skipped")
            enable_nv = False
        else:
            try:
                cert, key, _ = ensure_domain_cert(nv_domain, token, "a")
                nv_cert = {"cert": str(cert), "key": str(key)}
            except Exception as e:
                warn("[nv] cert failed, skipped:", e)
                enable_nv = False

    mon_on = False
    mon_mode = ""
    if cfg.MON_SERVER.strip() and cfg.MON_TOKEN.strip():
        mon_on, mon_mode = True, "token"
    elif cfg.MON_SERVER.strip() and cfg.MON_AD.strip():
        mon_on, mon_mode = True, "auto"
    elif cfg.MON_SERVER.strip() or cfg.MON_TOKEN.strip() or cfg.MON_AD.strip():
        warn("[mon] server plus token/ad-key required, skipped")

    if not (enable_tc or enable_nv or enable_xh or enable_chan):
        err("nothing enabled: fill at least one protocol port or channel settings")
        return 1

    # ---- core A config (tc + nv) ----
    a_inbounds = []
    if enable_tc:
        a_inbounds.append({
            "type": W_TC, "tag": "tc-in", "listen": "::", "listen_port": tc_port,
            "users": [{"uuid": UUID, "password": TC_PASSWORD}],
            "congestion_control": "bbr",
            "tls": {"enabled": True, "server_name": tc_cert["sni"], "alpn": ["h3"],
                    "certificate_path": tc_cert["cert"], "key_path": tc_cert["key"]}})
    nv_cred = None
    if enable_nv:
        nv_cred = load_nv_credential()
        if nv_h2:
            a_inbounds.append({
                "type": W_NV, "tag": "nv-h2-in", "network": "tcp", "listen": "::",
                "listen_port": nv_h2,
                "users": [{"username": nv_cred[0], "password": nv_cred[1]}],
                "tls": {"enabled": True, "alpn": ["h2", "http/1.1"],
                        "certificate_path": nv_cert["cert"], "key_path": nv_cert["key"]}})
        if nv_h3:
            a_inbounds.append({
                "type": W_NV, "tag": "nv-h3-in", "network": "udp", "listen": "::",
                "listen_port": nv_h3,
                "users": [{"username": nv_cred[0], "password": nv_cred[1]}],
                "quic_congestion_control": "bbr",
                "tls": {"enabled": True, "alpn": ["h3"],
                        "certificate_path": nv_cert["cert"], "key_path": nv_cert["key"]}})
    if a_inbounds:
        a_cfg = {"log": {"level": "panic"},
                 "dns": {"servers": [{"type": "local", "tag": "local-sys-dns"}],
                         "strategy": "prefer_ipv4",
                         "cache_capacity": 512 if LOW_MEM else 4096},
                 "inbounds": a_inbounds,
                 "outbounds": [{"type": "direct", "tag": "direct", "udp_fragment": True}],
                 "route": {"auto_detect_interface": True,
                           "default_domain_resolver": "local-sys-dns", "final": "direct"}}
        a_path = FP / "a.json"
        a_path.write_text(json.dumps(a_cfg, indent=2))
        binary = ensure_core("a")
        if binary and validate(binary, ["check", "-c", str(a_path)], "core-a"):
            procs["a"] = Proc("core-a", [str(binary), "run", "-c", str(a_path)],
                              go_env(MEM_A))
            procs["a"].start()
        else:
            warn("[core-a] not started")
            enable_tc = enable_nv = False

    # ---- core B config (xh direct + channel origin) ----
    b_inbounds = []

    def xh_inbound(tag, port, alpn, path):
        settings = {"path": path, "mode": "auto",
                    "scMaxConcurrentStreams": 8 if LOW_MEM else 16}
        if LOW_MEM:
            settings["scMaxEachPostBytes"] = 524288
            settings["scMaxBufferedPosts"] = 16
        return {"tag": tag, "listen": "::", "port": port, "protocol": W_VL,
                "settings": {"clients": [{"id": UUID, "flow": ""}],
                             "decryption": "none"},
                "streamSettings": {
                    "network": W_XH, "security": "tls", W_XH + "Settings": settings,
                    "tlsSettings": {"alpn": alpn, "certificates": [
                        {"certificateFile": xh_cert["cert"],
                         "keyFile": xh_cert["key"]}]}},
                "sniffing": {"enabled": not LOW_MEM,
                             "destOverride": ["http", "tls", "quic"],
                             "metadataOnly": False}}

    if enable_xh:
        if xh_h2:
            b_inbounds.append(xh_inbound("xh-h2", xh_h2, ["h2", "http/1.1"], XH_H2_PATH))
        if xh_h3:
            b_inbounds.append(xh_inbound("xh-h3", xh_h3, ["h3"], XH_H3_PATH))
    if enable_chan:
        b_inbounds.append({
            "tag": "chan-in", "port": ch_port, "listen": "127.0.0.1",
            "protocol": W_VL,
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {"network": W_XH, "security": "none",
                               W_XH + "Settings": {"path": XH_PATH, "mode": "auto",
                                                   "scMaxConcurrentStreams": 16}}})
    if b_inbounds:
        b_cfg = {"log": {"loglevel": "none"}, "inbounds": b_inbounds,
                 "outbounds": [{"protocol": "freedom", "tag": "direct"}]}
        b_path = FP / "b.json"
        b_path.write_text(json.dumps(b_cfg, indent=2))
        binary = ensure_core("b")
        if binary and validate(binary, ["run", "-test", "-c", str(b_path)], "core-b"):
            procs["b"] = Proc("core-b", [str(binary), "run", "-c", str(b_path)],
                              go_env(MEM_B))
            procs["b"].start()
        else:
            warn("[core-b] not started")
            enable_xh = False
            if enable_chan:
                enable_chan = False
                CH_HOST = ""

    # ---- channel ----
    if enable_chan:
        binary = ensure_core("ch")
        if binary:
            if CH_FIXED:
                args = [str(binary), J("tun", "nel"), "--no-autoupdate",
                        "--retries", "5", "--grace-period", "1s",
                        "--protocol", cfg.CH_PROTO.lower(),
                        "--ha-connections", cfg.CH_CONNS,
                        "run", "--token", ch_auth]
            else:
                args = [str(binary), J("tun", "nel"), "--no-autoupdate",
                        "--protocol", cfg.CH_PROTO.lower(),
                        "--url", "http://127.0.0.1:" + str(ch_port)]
            procs["ch"] = Proc("chan", args, go_env(MEM_CH),
                               on_output=on_channel_output)
            procs["ch"].start()
        else:
            enable_chan = False
            CH_HOST = ""

    # ---- monitor ----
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

    # ---- links ----
    links = []
    direct_host = None

    def get_host(cert):
        nonlocal direct_host
        if cert and cert.get("host"):
            return cert["host"]
        if direct_host is None:
            direct_host = resolve_public_ip() or ""
        return fmt_host(direct_host)

    if enable_tc:
        host = get_host(tc_cert)
        if host:
            links.append(W_TC + "://" + UUID + ":" + TC_PASSWORD + "@" + host
                         + ":" + str(tc_port) + "?sni=" + tc_cert["sni"]
                         + "&alpn=h3&congestion_control=bbr&allowInsecure="
                         + tc_cert["insecure"] + "#TC")
    if enable_xh:
        host = get_host(xh_cert)
        if host:
            for port, alpn, path, tag in ((xh_h2, "h2", XH_H2_PATH, "XH-H2"),
                                          (xh_h3, "h3", XH_H3_PATH, "XH-H3")):
                if port:
                    links.append(W_VL + "://" + UUID + "@" + host + ":" + str(port)
                                 + "?encryption=none&security=tls&sni=" + xh_cert["sni"]
                                 + "&alpn=" + alpn + "&fp=chrome&type=" + W_XH
                                 + "&mode=auto&path="
                                 + urllib.parse.quote(path, safe="")
                                 + "&allowInsecure=" + xh_cert["insecure"] + "#" + tag)
    if enable_nv and nv_cred:
        user = urllib.parse.quote(nv_cred[0], safe="")
        pwd = urllib.parse.quote(nv_cred[1], safe="")
        if nv_h2:
            links.append(W_NV + "+https://" + user + ":" + pwd + "@" + nv_domain
                         + ":" + str(nv_h2) + "?security=tls&sni=" + nv_domain + "#NV-H2")
        if nv_h3:
            links.append(W_NV + "+quic://" + user + ":" + pwd + "@" + nv_domain
                         + ":" + str(nv_h3)
                         + "?congestion_control=bbr&security=tls&sni=" + nv_domain
                         + "#NV-H3")
    base_links = links
    rebuild_links()
    if LINKS:
        log("[links]", len(LINKS), "nodes, base64 written to", str(URL_FILE))
        if not QUIET_MODE:
            print(base64.b64encode("\r\n".join(LINKS).encode()).decode(), flush=True)
    push_links()
    deployed = True
    if QUIET_MODE:
        log("[ready] quiet mode")

    threading.Thread(target=hourly_push_loop, daemon=True).start()
    if cert_registry:
        threading.Thread(target=cert_renewal_loop, daemon=True).start()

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
