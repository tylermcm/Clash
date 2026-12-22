#!/usr/bin/env python3
"""
ctl - set up and manage a personal, China-resilient proxy on a home server.

Server side : sing-box (Docker) exposing
                1. VLESS + XTLS-Vision + REALITY  (TCP)   - primary, hardest to detect
                2. Hysteria2 (QUIC)                (UDP)  - fast on lossy links
                3. VLESS + WebSocket via Cloudflare Tunnel - optional, survives IP blocks / CGNAT
Client side : generated Clash (mihomo) YAML, sing-box JSON and share links / QR codes.

Only the Python 3 standard library and `openssl` are required to generate configs.
Docker (with the compose plugin) is required to run the server.

Usage: ./ctl <command> [args]   (./ctl help for the list)
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CONFIG_FILE = Path(os.environ.get("CTL_CONFIG", ROOT / "config.env"))
STATE_DIR = Path(os.environ.get("CTL_STATE", ROOT / "state"))
OUT_DIR = Path(os.environ.get("CTL_OUT", ROOT / "out"))
SECRETS_FILE = STATE_DIR / "secrets.json"
CERT_FILE = STATE_DIR / "hy2.crt"
KEY_FILE = STATE_DIR / "hy2.key"
HOP_STATE = STATE_DIR / "port-hop.applied"

DEFAULTS = {
    "SERVER_ADDRESS": "",
    "USERS": "me",
    "REALITY_PORT": "443",
    "REALITY_SNI": "",            # empty -> ./ctl init picks one from REALITY_TARGETS
    "REALITY_HANDSHAKE_PORT": "443",
    "HY2_ENABLED": "true",
    "HY2_PORT": "64443",
    "HY2_PORT_HOP_RANGE": "",
    "HY2_OBFS": "false",
    "HY2_SNI": "www.bing.com",
    "HY2_MASQUERADE": "https://www.bing.com",
    "HY2_UP_MBPS": "",
    "HY2_CLIENT_UP_MBPS": "",
    "CF_HOSTNAME": "",
    "CF_TUNNEL_TOKEN": "",
    "CF_CONNECT_ADDRESS": "",
    "CF_LOCAL_PORT": "10080",
    "TS_FUNNEL": "false",
    "TS_FUNNEL_HOSTNAME": "",
    "TS_FUNNEL_PORT": "10000",
    "DDNS_CF_API_TOKEN": "",
    "DDNS_IP_VERSION": "4",
    "DIRECT_NODES": "true",
    "ALLOW_LAN_ACCESS": "false",
    "SERVER_SELF_PORTS": "22",
    "SUB_ENABLED": "true",
    "SUB_PORT": "10081",
    "SUB_HOSTNAME": "",
    "SERVER_BLOCK_CN": "true",
    "CLIENT_MIXED_PORT": "7890",
    "LOG_LEVEL": "warn",
    "SINGBOX_IMAGE": "ghcr.io/sagernet/sing-box:v1.14.10",
    "CLOUDFLARED_IMAGE": "cloudflare/cloudflared:2026.12.2",
    "DDNS_IMAGE": "favonia/cloudflare-ddns:1",
    "SUB_IMAGE": "python:3.13-alpine",
}

# Candidate REALITY targets: big foreign sites reachable from China with TLS 1.3 + HTTP/2,
# not fronted by Cloudflare, and not on Xray's "raises block risk" list (apple / icloud /
# microsoft / .cn / .ru / .ir). `./ctl init` picks one at random so installs don't all share
# a single fingerprintable default. `./ctl doctor` re-checks whichever one you use.
REALITY_TARGETS = [
    "www.target.com", "www.bestbuy.com", "www.homedepot.com", "www.lowes.com",
    "www.costco.com", "www.walmart.com", "www.fedex.com", "www.ups.com",
    "www.dell.com", "www.hp.com", "www.amd.com", "www.nvidia.com", "www.cisco.com",
    "www.oracle.com", "www.salesforce.com", "www.logitech.com", "www.ebay.com",
]
RISKY_SNI = re.compile(r"(apple|icloud|microsoft)|\.(cn|ru|ir)$", re.I)

# Hostname that clients use to reach services on the server itself (e.g. SSH) through
# the proxy. Reserved special-use domain (RFC 8375), never resolves on the internet.
SELF_HOST = "server.home.arpa"

# Rule data mirrored on jsDelivr's China-reachable edge (raw GitHub is unreliable in China).
META_RULES = "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat"
SERVER_GEOIP_CN_URLS = [
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.srs",
    f"{META_RULES}@sing/geo/geoip/cn.srs",
]


# --------------------------------------------------------------------------- utils

def die(msg: str, code: int = 1) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def info(msg: str) -> None:
    print(f"==> {msg}")


def warn(msg: str) -> None:
    print(f"warning: {msg}", file=sys.stderr)


def truthy(v: str) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _parse_value(v: str, where: str) -> str:
    v = v.strip()
    if v[:1] in ("'", '"'):
        q = v[0]
        end = v.find(q, 1)
        if end < 0:
            die(f"{where}: unterminated quote")
        rest = v[end + 1:].strip()
        if rest and not rest.startswith("#"):
            die(f"{where}: unexpected text after closing quote")
        return v[1:end]
    return re.sub(r"\s+#.*$", "", v).strip()


def load_config() -> dict:
    cfg = dict(DEFAULTS)
    if CONFIG_FILE.exists():
        if CONFIG_FILE.stat().st_mode & 0o077:
            warn(f"{CONFIG_FILE} is readable by other users (chmod 600 it)")
        seen: set[str] = set()
        for n, raw in enumerate(CONFIG_FILE.read_text().splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                die(f"{CONFIG_FILE}:{n}: expected KEY=VALUE")
            k, v = line.split("=", 1)
            k = k.strip()
            if k in seen:
                warn(f"{CONFIG_FILE}:{n}: {k} is set more than once; the last one wins")
            seen.add(k)
            if k not in DEFAULTS:
                warn(f"{CONFIG_FILE}:{n}: unknown setting {k} (ignored)")
                continue
            cfg[k] = _parse_value(v, f"{CONFIG_FILE}:{n}")
    # environment overrides (used by tests / one-off runs)
    for k in DEFAULTS:
        if k in os.environ and os.environ[k] != cfg[k]:
            if not os.environ.get("CTL_QUIET_ENV"):
                warn(f"{k} overridden from environment")
            cfg[k] = os.environ[k]
            if k == "USERS":
                cfg["_USERS_FROM_ENV"] = True
    validate(cfg)
    return cfg


USER_RE = re.compile(r"[A-Za-z0-9_.-]{1,32}")
_LABEL = r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
HOST_RE = re.compile(rf"(?=.{{1,253}}$){_LABEL}(\.{_LABEL})*")


def users_of(cfg: dict) -> list[str]:
    return [u.strip() for u in cfg["USERS"].split(",") if u.strip()]


def port(cfg: dict, key: str) -> int:
    try:
        p = int(cfg[key])
    except ValueError:
        die(f"{key} must be a number, got {cfg[key]!r}")
    if not 1 <= p <= 65535:
        die(f"{key} out of range: {p}")
    return p


def hop_range(cfg: dict) -> tuple[int, int] | None:
    r = cfg["HY2_PORT_HOP_RANGE"].strip()
    if not r or not truthy(cfg["HY2_ENABLED"]):
        return None
    m = re.fullmatch(r"(\d+)\s*[-:]\s*(\d+)", r)
    if not m:
        die("HY2_PORT_HOP_RANGE must look like 60000-65000")
    a, b = int(m.group(1)), int(m.group(2))
    if not (1 <= a < b <= 65535):
        die("HY2_PORT_HOP_RANGE is not a valid ascending range")
    return a, b


def self_ports(cfg: dict) -> list[int]:
    out = []
    for p in re.split(r"[,\s]+", cfg["SERVER_SELF_PORTS"].strip()):
        if not p:
            continue
        if not p.isdigit() or not 1 <= int(p) <= 65535:
            die(f"SERVER_SELF_PORTS: bad port {p!r}")
        out.append(int(p))
    return out


def mbps(cfg: dict, key: str) -> int | None:
    v = cfg[key].strip()
    if not v:
        return None
    if not v.isdigit() or int(v) <= 0:
        die(f"{key} must be a positive whole number of Mbps")
    return int(v)


def normalize_host(h: str, key: str) -> str:
    h = h.strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if not h:
        return h
    if _is_ip(h) or HOST_RE.fullmatch(h):
        return h
    die(f"{key}={h!r} is not a plain IP address or hostname (no scheme, no :port)")


def validate(cfg: dict) -> None:
    users = users_of(cfg)
    if not users:
        die("USERS is empty")
    for u in users:
        if not USER_RE.fullmatch(u):
            die(f"invalid user name {u!r} (letters, digits, _ . - only, max 32)")
    if len(set(users)) != len(users):
        die("USERS contains duplicates")
    for k in ("REALITY_PORT", "REALITY_HANDSHAKE_PORT", "HY2_PORT", "CF_LOCAL_PORT", "CLIENT_MIXED_PORT", "SUB_PORT"):
        port(cfg, k)
    hop_range(cfg)
    self_ports(cfg)
    mbps(cfg, "HY2_UP_MBPS")
    mbps(cfg, "HY2_CLIENT_UP_MBPS")
    cfg["SERVER_ADDRESS"] = normalize_host(cfg["SERVER_ADDRESS"], "SERVER_ADDRESS")
    cfg["CF_HOSTNAME"] = normalize_host(cfg["CF_HOSTNAME"], "CF_HOSTNAME")
    cfg["CF_CONNECT_ADDRESS"] = normalize_host(cfg["CF_CONNECT_ADDRESS"], "CF_CONNECT_ADDRESS")
    cfg["SUB_HOSTNAME"] = normalize_host(cfg["SUB_HOSTNAME"], "SUB_HOSTNAME")
    for k in ("REALITY_SNI", "HY2_SNI"):
        if cfg[k] and not HOST_RE.fullmatch(cfg[k]):
            die(f"{k}={cfg[k]!r} must be a hostname")
    if cfg["LOG_LEVEL"] not in ("trace", "debug", "info", "warn", "error", "fatal", "panic"):
        die(f"LOG_LEVEL={cfg['LOG_LEVEL']!r} is not a sing-box log level")
    if (port(cfg, "REALITY_PORT") == port(cfg, "CF_LOCAL_PORT")):
        die("REALITY_PORT and CF_LOCAL_PORT must differ")
    if bool(cfg["CF_HOSTNAME"]) != bool(cfg["CF_TUNNEL_TOKEN"]):
        warn("set both CF_HOSTNAME and CF_TUNNEL_TOKEN for the Cloudflare fallback "
             "(one of them is empty)")
    if cfg["DDNS_IP_VERSION"] not in ("4", "6", "both"):
        die("DDNS_IP_VERSION must be 4, 6 or both")
    cfg["TS_FUNNEL_HOSTNAME"] = normalize_host(cfg["TS_FUNNEL_HOSTNAME"], "TS_FUNNEL_HOSTNAME")
    if cfg["TS_FUNNEL_PORT"] not in ("443", "10000"):
        die("TS_FUNNEL_PORT must be 10000 or 443 (Funnel's 8443 carries the subscriptions)")
    if truthy(cfg["TS_FUNNEL"]) and cfg["TS_FUNNEL_PORT"] == cfg["REALITY_PORT"]:
        die(f"TS_FUNNEL_PORT and REALITY_PORT are both {cfg['REALITY_PORT']}: tailscale and sing-box "
            "can't share a port. Use TS_FUNNEL_PORT=10000.")
    if not truthy(cfg["DIRECT_NODES"]) and not cfg["CF_HOSTNAME"] and not truthy(cfg["TS_FUNNEL"]):
        die("DIRECT_NODES=false leaves no way in: set up the Cloudflare tunnel (CF_HOSTNAME) "
            "or Tailscale Funnel (TS_FUNNEL=true) first")
    if cfg["DDNS_CF_API_TOKEN"] and not (cfg["SERVER_ADDRESS"] and not _is_ip(cfg["SERVER_ADDRESS"])):
        die("DDNS_CF_API_TOKEN needs SERVER_ADDRESS set to the hostname to keep updated")


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _is_ipv6(h: str) -> bool:
    try:
        return ipaddress.ip_address(h).version == 6
    except ValueError:
        return False


# ---------------------------------------------------------------- X25519 (RFC 7748)
# Pure-Python key generation for REALITY so no extra tooling is needed.

_P = 2**255 - 19
_A24 = 121665


def _x25519(k: bytes, u: bytes) -> bytes:
    kn = bytearray(k)
    kn[0] &= 248
    kn[31] &= 127
    kn[31] |= 64
    scalar = int.from_bytes(kn, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (scalar >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % _P, (x2 - z2) % _P
        aa, bb = a * a % _P, b * b % _P
        e = (aa - bb) % _P
        c, d = (x3 + z3) % _P, (x3 - z3) % _P
        da, cb = d * a % _P, c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def reality_keypair() -> tuple[str, str]:
    priv = bytearray(secrets.token_bytes(32))
    priv[0] &= 248
    priv[31] &= 127
    priv[31] |= 64
    pub = _x25519(bytes(priv), (9).to_bytes(32, "little"))
    return b64url(bytes(priv)), b64url(pub)


def reality_public_from_private(priv_b64: str) -> str:
    raw = base64.urlsafe_b64decode(priv_b64 + "=" * (-len(priv_b64) % 4))
    return b64url(_x25519(raw, (9).to_bytes(32, "little")))


# ------------------------------------------------------------------------ secrets

def new_user() -> dict:
    return {"uuid": str(uuid.uuid4()), "hy2_password": secrets.token_urlsafe(24),
            "controller_secret": secrets.token_urlsafe(24), "sub_token": secrets.token_urlsafe(24)}


def gen_cert(sni: str) -> None:
    if not shutil.which("openssl"):
        die("openssl is required (e.g. sudo apt install openssl)")
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-sha256", "-nodes", "-days", "3650",
         "-keyout", str(KEY_FILE), "-out", str(CERT_FILE),
         "-subj", f"/CN={sni}", "-addext", f"subjectAltName=DNS:{sni}"],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        die(f"openssl failed to create the Hysteria2 certificate:\n{r.stderr.strip()}")
    os.chmod(KEY_FILE, 0o600)


def cert_sha256() -> str:
    pem = CERT_FILE.read_text()
    m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", pem, re.S)
    if not m:
        die(f"cannot parse {CERT_FILE}")
    der = base64.b64decode("".join(m.group(1).split()))
    return hashlib.sha256(der).hexdigest()


def load_secrets() -> dict:
    if not SECRETS_FILE.exists():
        die("no secrets yet - run ./ctl init first")
    return json.loads(SECRETS_FILE.read_text())


def save_secrets(s: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    tmp = SECRETS_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(s, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    tmp.replace(SECRETS_FILE)


def ensure_secrets(cfg: dict, force: bool = False) -> dict:
    s = {} if force or not SECRETS_FILE.exists() else load_secrets()
    changed = False
    if "reality" not in s:
        priv, pub = reality_keypair()
        s["reality"] = {"private_key": priv, "public_key": pub,
                        "short_id": secrets.token_hex(8)}
        changed = True
    if "hy2_obfs_password" not in s:
        s["hy2_obfs_password"] = secrets.token_urlsafe(24)
        changed = True
    if "ws_path" not in s:
        s["ws_path"] = "/" + secrets.token_urlsafe(18)
        changed = True
    users = s.setdefault("users", {})
    active = users_of(cfg)
    for u in active:
        if u not in users:
            users[u] = new_user()
            changed = True
        else:
            for k in ("controller_secret", "sub_token"):
                if k not in users[u]:
                    users[u][k] = secrets.token_urlsafe(24)
                    changed = True
    # Users removed from USERS lose their credentials for good (re-adding issues new ones).
    # Not for a one-off USERS=... environment override, which must not destroy anything.
    if not cfg.get("_USERS_FROM_ENV"):
        for u in [u for u in users if u not in active]:
            del users[u]
            changed = True
    if "cert_sni" not in s and CERT_FILE.exists() and KEY_FILE.exists() and not force:
        s["cert_sni"] = cfg["HY2_SNI"]  # state from an older ctl: adopt the existing cert, keep pins valid
        changed = True
    if force or not CERT_FILE.exists() or not KEY_FILE.exists() or s.get("cert_sni") != cfg["HY2_SNI"]:
        if CERT_FILE.exists() and not force and s.get("cert_sni") not in (None, cfg["HY2_SNI"]):
            warn("HY2_SNI changed: new Hysteria2 certificate - every device must re-import its profile")
        gen_cert(cfg["HY2_SNI"])
        s["cert_sni"] = cfg["HY2_SNI"]
        changed = True
    if changed:
        save_secrets(s)
    return s


# ------------------------------------------------------------------ address detect

def detect_public_ip() -> str | None:
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://ipv4.icanhazip.com"):
        try:
            with urllib.request.urlopen(url, timeout=6) as r:
                ip = r.read().decode().strip()
                ipaddress.IPv4Address(ip)
                return ip
        except Exception:
            continue
    return None


def server_address(cfg: dict) -> str:
    addr = cfg["SERVER_ADDRESS"]
    if addr:
        return addr
    ip = detect_public_ip()
    if not ip:
        die("could not detect your public IP; set SERVER_ADDRESS in config.env")
    warn(f"SERVER_ADDRESS not set, baking the current public IP {ip} into client profiles.\n"
         "         If your ISP changes it while you're in China you lose access - set up a\n"
         "         hostname + DDNS (docs/NETWORK.md#3-dynamic-ip) before you rely on this.")
    return ip


def is_cgnat(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr) in ipaddress.ip_network("100.64.0.0/10")
    except ValueError:
        return False


def host_addresses() -> list[str]:
    """Every address configured on this host's interfaces (for the LAN-protection rules)."""
    addrs: set[str] = set()
    if shutil.which("ip"):
        r = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True)
        for m in re.finditer(r"\binet6?\s+([0-9a-fA-F:.]+)/(\d+)", r.stdout):
            try:
                a = ipaddress.ip_address(m.group(1))
            except ValueError:
                continue
            if not a.is_loopback:
                addrs.add(str(a))
    # fallbacks for minimal systems without iproute2
    fib = Path("/proc/net/fib_trie")
    if fib.exists():
        lines = fib.read_text().splitlines()
        for i, l in enumerate(lines):
            if "/32 host LOCAL" in l and i > 0:
                m = re.search(r"([0-9.]+)\s*$", lines[i - 1])
                if m and not m.group(1).startswith("127."):
                    addrs.add(m.group(1))
    v6 = Path("/proc/net/if_inet6")
    if v6.exists():
        for l in v6.read_text().splitlines():
            h = l.split()[0]
            a = ipaddress.ip_address(":".join(h[i:i + 4] for i in range(0, 32, 4)))
            if not a.is_loopback:
                addrs.add(str(a))
    lan = _lan_ip()
    if lan:
        addrs.add(lan)
    return sorted(addrs)


# ------------------------------------------------------------------ server config

def _hy2_masquerade(url: str):
    if url.startswith(("http://", "https://")):
        # rewrite_host so probes get a normal page instead of "400 bad host" from the target
        return {"type": "proxy", "url": url, "rewrite_host": True}
    return url


def server_config(cfg: dict, s: dict, container_paths: bool = True,
                  public_ips: list[str] | None = None) -> dict:
    users = users_of(cfg)
    srv_dir = "/etc/sing-box" if container_paths else str(OUT_DIR / "server")
    inbounds = [{
        "type": "vless",
        "tag": "vless-reality",
        "listen": "::",
        "listen_port": port(cfg, "REALITY_PORT"),
        "users": [{"name": u, "uuid": s["users"][u]["uuid"], "flow": "xtls-rprx-vision"}
                  for u in users],
        "tls": {
            "enabled": True,
            "server_name": cfg["REALITY_SNI"],
            "reality": {
                "enabled": True,
                "handshake": {"server": cfg["REALITY_SNI"],
                              "server_port": port(cfg, "REALITY_HANDSHAKE_PORT")},
                "private_key": s["reality"]["private_key"],
                "short_id": [s["reality"]["short_id"]],
                # reject replayed ClientHellos older than this (keep phone clocks on auto time)
                "max_time_difference": "2m",
            },
        },
    }]
    if truthy(cfg["HY2_ENABLED"]):
        hy2 = {
            "type": "hysteria2",
            "tag": "hysteria2",
            "listen": "::",
            "listen_port": port(cfg, "HY2_PORT"),
            "users": [{"name": u, "password": s["users"][u]["hy2_password"]} for u in users],
            "tls": {
                "enabled": True,
                "alpn": ["h3"],
                "certificate_path": f"{srv_dir}/hy2.crt",
                "key_path": f"{srv_dir}/hy2.key",
            },
        }
        up = mbps(cfg, "HY2_UP_MBPS")
        if up:
            hy2["up_mbps"] = up  # caps what any client may ask the server to send at
        if truthy(cfg["HY2_OBFS"]):
            hy2["obfs"] = {"type": "salamander", "password": s["hy2_obfs_password"]}
        elif cfg["HY2_MASQUERADE"]:
            hy2["masquerade"] = _hy2_masquerade(cfg["HY2_MASQUERADE"])
        inbounds.append(hy2)
    if cfg["CF_HOSTNAME"] or truthy(cfg["TS_FUNNEL"]):
        # plain WebSocket on localhost; Cloudflare / Tailscale Funnel terminate TLS in front
        inbounds.append({
            "type": "vless",
            "tag": "vless-ws-cf",
            "listen": "127.0.0.1",
            "listen_port": port(cfg, "CF_LOCAL_PORT"),
            "users": [{"name": u, "uuid": s["users"][u]["uuid"]} for u in users],
            "transport": {"type": "ws", "path": s["ws_path"],
                          "max_early_data": 2048,
                          "early_data_header_name": "Sec-WebSocket-Protocol"},
        })

    # ---- routing: what the server is allowed to connect to on behalf of clients
    rules: list[dict] = []
    sp = self_ports(cfg)
    if truthy(cfg["SUB_ENABLED"]) and port(cfg, "SUB_PORT") not in sp:
        sp.append(port(cfg, "SUB_PORT"))
    if sp:
        # server.home.arpa:<port> -> this machine's own localhost (SSH etc. through the proxy)
        rules.append({"domain": [SELF_HOST], "port": sp, "action": "route",
                      "outbound": "direct", "override_address": "127.0.0.1"})
    rules.append({"domain": [SELF_HOST], "action": "reject"})

    block_ip: list[dict] = [{"ip_cidr": ["127.0.0.0/8", "0.0.0.0/8", "::1/128", "::/128",
                                         "::ffff:127.0.0.0/104", "::ffff:0.0.0.0/104"],
                             "action": "reject"}]
    lan_blocked = not truthy(cfg["ALLOW_LAN_ACCESS"])
    if lan_blocked:
        own = sorted(set(public_ips or []))
        block_ip += [
            {"ip_is_private": True, "action": "reject"},
            # CGNAT/Tailscale, IETF special, benchmark ranges + this host's own addresses
            {"ip_cidr": ["100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15"]
                        + [f"{ip}/{128 if ':' in ip else 32}" for ip in own],
             "action": "reject"},
        ]
        # Limitation: sing-box routes a UDP session by its FIRST destination, so a client that
        # holds valid credentials can reuse one UDP session to reach other addresses. TCP and
        # each new UDP session are checked. (Verified in tests/e2e.sh; udp_connect doesn't help.)
    rules += block_ip
    rules.append({"action": "resolve", "strategy": "prefer_ipv4"})
    rules += block_ip

    rule_set = []
    if truthy(cfg["SERVER_BLOCK_CN"]) and (OUT_DIR / "server" / "geoip-cn.srs").exists():
        # Refuse to relay traffic back into China: a server that does so is a classic
        # tell-tale for the GFW, and Chinese sites should go direct from the client anyway.
        rules.append({"rule_set": ["geoip-cn"], "action": "reject"})
        rule_set.append({"type": "local", "tag": "geoip-cn", "format": "binary",
                         "path": f"{srv_dir}/geoip-cn.srs"})
    route = {"rules": rules, "final": "direct"}
    if rule_set:
        route["rule_set"] = rule_set
    return {
        "log": {"level": cfg["LOG_LEVEL"], "timestamp": True},
        "inbounds": inbounds,
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": route,
    }


def fetch_server_geoip(cfg: dict, quiet: bool) -> None:
    dst = OUT_DIR / "server" / "geoip-cn.srs"
    if not truthy(cfg["SERVER_BLOCK_CN"]):
        dst.unlink(missing_ok=True)
        return
    if dst.exists() and (dst.stat().st_size > 1000) and not os.environ.get("CTL_REFRESH_GEO"):
        return
    for url in SERVER_GEOIP_CN_URLS:
        try:
            with urllib.request.urlopen(url, timeout=20) as r:
                data = r.read()
            if len(data) > 1000:
                tmp = dst.with_suffix(".tmp")
                tmp.write_bytes(data)
                tmp.replace(dst)
                return
        except Exception:
            continue
    if not quiet:
        warn("could not download the China IP list; SERVER_BLOCK_CN skipped for now")


# ------------------------------------------------------------------ client configs

def client_nodes(cfg: dict, s: dict, user: str, addr: str) -> list[dict]:
    """Protocol-neutral description of the nodes a user can connect to."""
    u = s["users"][user]
    nodes: list[dict] = []
    direct = truthy(cfg["DIRECT_NODES"])
    if direct:
        nodes.append({
            "kind": "reality", "name": "Home-REALITY", "server": addr,
            "port": port(cfg, "REALITY_PORT"), "uuid": u["uuid"],
            "sni": cfg["REALITY_SNI"], "pbk": s["reality"]["public_key"],
            "sid": s["reality"]["short_id"],
        })
    if direct and truthy(cfg["HY2_ENABLED"]):
        nodes.append({
            "kind": "hy2", "name": "Home-Hysteria2", "server": addr,
            "port": port(cfg, "HY2_PORT"), "password": u["hy2_password"],
            "sni": cfg["HY2_SNI"], "pin": cert_sha256(), "hop": hop_range(cfg),
            "obfs": s["hy2_obfs_password"] if truthy(cfg["HY2_OBFS"]) else None,
            # client download == server upload; also the Brutal rate the server sends at
            "down": mbps(cfg, "HY2_UP_MBPS"),
            # client's OWN upload speed (in China). Must not exceed it: Brutal never backs off.
            "up": mbps(cfg, "HY2_CLIENT_UP_MBPS"),
        })
    if cfg["CF_HOSTNAME"]:
        nodes.append({
            "kind": "cfws", "name": "Cloudflare-WS",
            "server": cfg["CF_CONNECT_ADDRESS"] or cfg["CF_HOSTNAME"],
            "port": 443, "uuid": u["uuid"], "host": cfg["CF_HOSTNAME"],
            "path": s["ws_path"],
        })
    ts = funnel_hostname(cfg)
    if ts:
        # same WebSocket inbound, published by Tailscale Funnel at https://<machine>.<tailnet>.ts.net
        nodes.append({
            "kind": "cfws", "name": "Tailscale-Funnel", "server": ts,
            "port": int(cfg["TS_FUNNEL_PORT"]), "uuid": u["uuid"], "host": ts, "path": s["ws_path"],
        })
    return nodes


_funnel_host_cache: dict = {}


def funnel_hostname(cfg: dict) -> str:
    """The node's public Funnel name: TS_FUNNEL_HOSTNAME, else asked from tailscale."""
    if not truthy(cfg["TS_FUNNEL"]):
        return ""
    if cfg["TS_FUNNEL_HOSTNAME"]:
        return cfg["TS_FUNNEL_HOSTNAME"]
    if "h" not in _funnel_host_cache:
        h = ""
        if shutil.which("tailscale"):
            r = subprocess.run(["tailscale", "status", "--json"], capture_output=True, text=True)
            try:
                h = json.loads(r.stdout)["Self"]["DNSName"].rstrip(".")
            except (ValueError, KeyError, TypeError):
                h = ""
        _funnel_host_cache["h"] = h
    if not _funnel_host_cache["h"]:
        die("TS_FUNNEL=true but the Tailscale name is unknown: is tailscale running and logged in? "
            "(or set TS_FUNNEL_HOSTNAME=machine.tailnet.ts.net)")
    return _funnel_host_cache["h"]


def _funnel_mappings(use_sudo: bool = False) -> dict[str, tuple[str, bool]]:
    """Current `tailscale funnel status` as {public port: (local port, funnel_on)}."""
    r = subprocess.run((["sudo"] if use_sudo else []) + ["tailscale", "funnel", "status"],
                       capture_output=True, text=True)
    out: dict[str, tuple[str, bool]] = {}
    cur = None
    for line in (r.stdout or "").splitlines():
        m = re.match(r"^https://[^\s/:]+(?::(\d+))?\S*\s+\((.*?)\)", line.strip())
        if m:
            cur = (m.group(1) or "443", "Funnel on" in m.group(2))
            continue
        m = re.search(r"proxy https?://127\.0\.0\.1:(\d+)", line)
        if m and cur:
            out[cur[0]] = (m.group(1), cur[1])
    return out


def _funnel_published(local_port: str, use_sudo: bool = False) -> bool:
    return any(l == str(local_port) and on for l, on in _funnel_mappings(use_sudo).values())


def funnel(cfg: dict, enable: bool) -> None:
    """Publish (or withdraw) the WebSocket inbound and subscription server via Tailscale Funnel.

    Only touches Funnel ports that point at OUR local ports; anything else you serve is left alone."""
    if not shutil.which("tailscale"):
        if enable:
            die("TS_FUNNEL=true but the tailscale CLI isn't installed on this machine")
        return
    want = {cfg["TS_FUNNEL_PORT"]: cfg["CF_LOCAL_PORT"]}
    if truthy(cfg["SUB_ENABLED"]):
        want["8443"] = cfg["SUB_PORT"]
    ours = {cfg["CF_LOCAL_PORT"], cfg["SUB_PORT"]}
    # Reading the Funnel config works unprivileged; changing it may need root (unless
    # `tailscale set --operator=$USER` was run). Start without sudo, switch on "access denied".
    state = {"sudo": False}

    def ts_write(args: list[str], live: bool) -> tuple[int, str]:
        """Run a tailscale command that changes config. live=True echoes output as it comes
        (the first-time Funnel enable link must be visible while tailscale waits)."""
        for attempt in (0, 1):
            cmd = (["sudo"] if state["sudo"] else []) + ["tailscale"] + args
            if live:
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                lines = []
                for line in proc.stdout:
                    lines.append(line)
                    if not re.search(r"access denied|use 'sudo tailscale|to not require root", line, re.I):
                        print(line, end="", flush=True)
                rc, out = proc.wait(), "".join(lines)
            else:
                r = subprocess.run(cmd, capture_output=True, text=True)
                rc, out = r.returncode, r.stdout + r.stderr
            if (rc != 0 and attempt == 0 and not state["sudo"] and os.geteuid() != 0
                    and re.search(r"access denied|operator", out, re.I)):
                info("tailscale needs root to change Funnel here; using sudo "
                     "(to avoid this: sudo tailscale set --operator=$USER)")
                state["sudo"] = True
                continue
            return rc, out
        return rc, out

    use_sudo = False
    current = _funnel_mappings(use_sudo)
    # withdraw our mappings that shouldn't be there (all of them when disabling; old ports otherwise)
    for public, (local, _on) in current.items():
        if local in ours and (not enable or want.get(public) != local):
            rc, out = ts_write(["funnel", f"--https={public}", "off"], live=False)
            if rc != 0:
                warn(f"tailscale funnel --https={public} off failed: {out.strip()}")
            elif enable:
                info(f"removed old Tailscale Funnel mapping on port {public}")
    if not enable:
        return
    for public, local in want.items():
        if current.get(public) == (local, True):
            continue
        if public in current and current[public][0] not in ours:
            die(f"Tailscale Funnel/Serve port {public} is already used for 127.0.0.1:{current[public][0]} "
                f"(something else of yours). Free it or change TS_FUNNEL_PORT.")
        # Run with the terminal attached: the first time, tailscale prints a link to allow
        # Funnel and WAITS until you've approved it in the browser.
        info(f"publishing 127.0.0.1:{local} on Tailscale Funnel port {public} "
             "(first time: open the link tailscale prints and approve; it then continues)")
        rc, _ = ts_write(["funnel", "--bg", "--yes", f"--https={public}", f"http://127.0.0.1:{local}"],
                         live=True)
        if rc != 0:
            die(f"tailscale funnel ({public} -> {local}) failed (see its message above). "
                "More: docs/TAILSCALE.md")
        if _funnel_mappings(use_sudo).get(public) != (local, True):
            die("Tailscale did not publish the proxy (see its message above). If it showed a "
                "link, open it, allow Funnel and HTTPS certificates for this machine, then "
                "run ./ctl restart. More: docs/TAILSCALE.md")
    p = cfg["TS_FUNNEL_PORT"]
    info(f"Tailscale Funnel: https://{funnel_hostname(cfg)}{'' if p == '443' else ':' + p}/ (proxy)"
         + (", :8443 (subscriptions)" if truthy(cfg["SUB_ENABLED"]) else ""))


def wait_healthy(cfg: dict) -> None:
    """After (re)starting, make sure sing-box stays up instead of crash-looping."""
    import time
    q = lambda: subprocess.run(["docker", "inspect", "-f", "{{.State.Status}} {{.RestartCount}}",
                                "homeproxy-sing-box"], capture_output=True, text=True).stdout.split()
    first = q()
    time.sleep(4)
    now = q()
    if now and now[0] == "running" and first[1:] == now[1:]:
        return
    logs = subprocess.run(["docker", "logs", "--tail", "5", "homeproxy-sing-box"],
                          capture_output=True, text=True)
    die("sing-box is not staying up. Its last log lines:\n"
        + (logs.stdout + logs.stderr).strip()
        + "\n(\"address already in use\" = another program has one of its ports; see "
          "docs/TROUBLESHOOTING.md)")


def mihomo_proxy(n: dict) -> dict:
    if n["kind"] == "reality":
        return {
            "name": n["name"], "type": "vless", "server": n["server"], "port": n["port"],
            "uuid": n["uuid"], "network": "tcp", "tls": True, "udp": True,
            "flow": "xtls-rprx-vision", "servername": n["sni"],
            "client-fingerprint": "chrome",
            # real Chrome offers X25519MLKEM768; without it the "chrome" hello stands out
            "reality-opts": {"public-key": n["pbk"], "short-id": n["sid"],
                             "support-x25519mlkem768": True},
        }
    if n["kind"] == "hy2":
        p = {
            "name": n["name"], "type": "hysteria2", "server": n["server"], "port": n["port"],
            "password": n["password"], "sni": n["sni"], "alpn": ["h3"],
            "skip-cert-verify": False, "fingerprint": n["pin"],
        }
        if n["hop"]:
            p["ports"] = f"{n['hop'][0]}-{n['hop'][1]}"
            p["hop-interval"] = 30
        if n["obfs"]:
            p["obfs"] = "salamander"
            p["obfs-password"] = n["obfs"]
        if n["down"]:
            p["down"] = f"{n['down']} Mbps"
        if n["up"]:
            p["up"] = f"{n['up']} Mbps"
        return p
    if n["kind"] == "cfws":
        return {
            "name": n["name"], "type": "vless", "server": n["server"], "port": n["port"],
            "uuid": n["uuid"], "network": "ws", "tls": True, "udp": True,
            "servername": n["host"], "client-fingerprint": "chrome",
            "ws-opts": {"path": n["path"], "headers": {"Host": n["host"]},
                        "max-early-data": 2048,
                        "early-data-header-name": "Sec-WebSocket-Protocol"},
        }
    raise ValueError(n["kind"])


def _mihomo_rule_provider(behavior: str, path: str) -> dict:
    return {"type": "http", "behavior": behavior, "format": "mrs",
            "url": f"{META_RULES}@meta/geo/{path}.mrs",
            "path": f"./ruleset/{path.replace('/', '-').replace('!', 'not-')}.mrs",
            "interval": 86400,
            # Downloaded through your own server: works even when jsDelivr is flaky in China.
            # If a download fails the profile still loads; the rule is just empty until retry.
            "proxy": "Proxy"}


def direct_hosts(cfg: dict) -> list[str]:
    """Hosts that serve subscriptions without the proxy. Always reached DIRECT so a broken
    proxy can never block the subscription update that would fix it."""
    hosts = [funnel_hostname(cfg), cfg["SUB_HOSTNAME"]] if truthy(cfg["SUB_ENABLED"]) else []
    return [h for h in dict.fromkeys(hosts) if h]


def mihomo_config(cfg: dict, nodes: list[dict], controller_secret: str,
                  test_mode: bool = False) -> dict:
    names = [n["name"] for n in nodes]
    domestic_dns = ["https://223.5.5.5/dns-query", "https://120.53.53.53/dns-query"]
    any_v6 = any(_is_ipv6(n["server"]) for n in nodes) or cfg["DDNS_IP_VERSION"] != "4"
    conf = {
        "mixed-port": port(cfg, "CLIENT_MIXED_PORT"),
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": any_v6,
        "unified-delay": True,
        "tcp-concurrent": True,
        "find-process-mode": "off",
        # Local control API (GUI apps replace this with their own). The secret stops random
        # websites from flipping your client to DIRECT through the browser.
        "external-controller": "127.0.0.1:9090",
        "secret": controller_secret,
        "profile": {"store-selected": True, "store-fake-ip": True},
        "sniffer": {
            "enable": True,
            "sniff": {"HTTP": {"ports": [80, "8080-8880"], "override-destination": True},
                      "TLS": {"ports": [443, 8443]},
                      "QUIC": {"ports": [443, 8443]}},
        },
        "dns": {
            "enable": True,
            "ipv6": any_v6,  # needed to look up an IPv6 (AAAA) server hostname
            "listen": "127.0.0.1:1053",
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter": ["*.lan", "*.local", "+.msftconnecttest.com",
                               "+.msftncsi.com", "time.*.com", "ntp.*.com",
                               "+.stun.*.*", "localhost.ptlogin2.qq.com", *direct_hosts(cfg)],
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            # used to look up your server's hostname
            "proxy-server-nameserver": domestic_dns,
            # Everything is resolved by Cloudflare/Google *through your server* (unpoisoned,
            # and your lookups don't go to Chinese resolvers) except Chinese names, which use
            # domestic DoH for fast, correct CDN answers.
            "nameserver": ["https://1.1.1.1/dns-query#Proxy", "https://8.8.8.8/dns-query#Proxy"],
            "nameserver-policy": {
                "rule-set:cn,private": domestic_dns,
                **{h: domestic_dns for h in direct_hosts(cfg)},
            },
        },
        "proxies": [mihomo_proxy(n) for n in nodes],
        "proxy-groups": [
            {"name": "Proxy", "type": "select", "proxies": ["Auto"] + names + ["DIRECT"]},
            # fallback = use the first node (REALITY) while it's healthy, else the next one
            {"name": "Auto", "type": "fallback", "proxies": names,
             "url": "https://www.gstatic.com/generate_204", "interval": 120,
             "timeout": 5000, "lazy": False},
        ],
        "rule-providers": {
            "private": _mihomo_rule_provider("domain", "geosite/private"),
            "cn": _mihomo_rule_provider("domain", "geosite/cn"),
            "geolocation-not-cn": _mihomo_rule_provider("domain", "geosite/geolocation-!cn"),
            "private-ip": _mihomo_rule_provider("ipcidr", "geoip/private"),
            "cn-ip": _mihomo_rule_provider("ipcidr", "geoip/cn"),
        },
        "rules": [
            f"DOMAIN,{SELF_HOST},Proxy",
            *[f"DOMAIN,{h},DIRECT" for h in direct_hosts(cfg)],
            "RULE-SET,private,DIRECT",
            "RULE-SET,private-ip,DIRECT,no-resolve",
            "RULE-SET,cn,DIRECT",
            "RULE-SET,geolocation-not-cn,Proxy",
            "RULE-SET,cn-ip,DIRECT",
            "MATCH,Proxy",
        ],
    }
    if test_mode:
        # Offline end-to-end test: no rule downloads, no external DNS, everything proxied.
        for k in ("sniffer", "rule-providers"):
            conf.pop(k, None)
        conf["dns"] = {"enable": False}
        conf["rules"] = ["MATCH,Proxy"]
        conf["proxy-groups"][0]["proxies"] = names + ["DIRECT"]
        conf["proxy-groups"] = conf["proxy-groups"][:1]
    return conf


def singbox_outbound(n: dict) -> dict:
    if n["kind"] == "reality":
        return {
            "type": "vless", "tag": n["name"], "server": n["server"],
            "server_port": n["port"], "uuid": n["uuid"], "flow": "xtls-rprx-vision",
            "tls": {"enabled": True, "server_name": n["sni"],
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {"enabled": True, "public_key": n["pbk"], "short_id": n["sid"]}},
        }
    if n["kind"] == "hy2":
        o = {
            "type": "hysteria2", "tag": n["name"], "server": n["server"],
            "server_port": n["port"], "password": n["password"],
            "tls": {"enabled": True, "server_name": n["sni"], "alpn": ["h3"],
                    "certificate": [CERT_FILE.read_text().strip()]},
        }
        if n["hop"]:
            o["server_ports"] = [f"{n['hop'][0]}:{n['hop'][1]}"]
            o["hop_interval"] = "30s"
        if n["obfs"]:
            o["obfs"] = {"type": "salamander", "password": n["obfs"]}
        if n["down"]:
            o["down_mbps"] = n["down"]
        if n["up"]:
            o["up_mbps"] = n["up"]
        return o
    if n["kind"] == "cfws":
        return {
            "type": "vless", "tag": n["name"], "server": n["server"],
            "server_port": n["port"], "uuid": n["uuid"],
            "tls": {"enabled": True, "server_name": n["host"],
                    "utls": {"enabled": True, "fingerprint": "chrome"}},
            "transport": {"type": "ws", "path": n["path"], "headers": {"Host": n["host"]},
                          "max_early_data": 2048,
                          "early_data_header_name": "Sec-WebSocket-Protocol"},
        }
    raise ValueError(n["kind"])


def singbox_client_config(cfg: dict, nodes: list[dict], test_mode: bool = False) -> dict:
    names = [n["name"] for n in nodes]
    server_hosts = sorted({n["server"] for n in nodes if not _is_ip(n["server"])})

    def rs(tag: str, path: str) -> dict:
        # Downloaded directly from jsDelivr's China edge (works without any node being up;
        # sing-box can't fall back between nodes for this), then cached in cache.db.
        return {"type": "remote", "tag": tag, "format": "binary",
                "url": f"{META_RULES}@sing/geo/{path}.srs", "update_interval": "3d"}

    conf = {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [
                {"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": "Proxy"},
                {"type": "https", "tag": "dns-cn", "server": "223.5.5.5"},
                {"type": "fakeip", "tag": "dns-fake", "inet4_range": "198.18.0.0/15"},
            ],
            "rules": ([{"domain": sorted(set(server_hosts) | set(direct_hosts(cfg))), "server": "dns-cn"}]
                      if server_hosts or direct_hosts(cfg) else []) + [
                {"rule_set": ["geosite-cn"], "server": "dns-cn"},
                {"query_type": ["A", "AAAA"], "server": "dns-fake"},
            ],
            "final": "dns-remote",
            "strategy": "prefer_ipv4",
        },
        "inbounds": [
            {"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"],
             "auto_route": True, "strict_route": True, "stack": "mixed"},
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1",
             "listen_port": port(cfg, "CLIENT_MIXED_PORT")},
        ],
        "outbounds": [
            {"type": "selector", "tag": "Proxy", "outbounds": ["Auto"] + names + ["direct"],
             "default": "Auto"},
            {"type": "urltest", "tag": "Auto", "outbounds": names,
             "url": "https://www.gstatic.com/generate_204", "interval": "3m"},
            *[singbox_outbound(n) for n in nodes],
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"domain": [SELF_HOST], "outbound": "Proxy"},
                *([{"domain": direct_hosts(cfg), "outbound": "direct"}] if direct_hosts(cfg) else []),
                {"ip_is_private": True, "outbound": "direct"},
                {"rule_set": ["geosite-cn"], "outbound": "direct"},
                {"rule_set": ["geolocation-not-cn"], "outbound": "Proxy"},
                # Unlisted names: resolve through the proxy (unpoisoned), go direct if Chinese.
                {"action": "resolve", "server": "dns-remote", "strategy": "prefer_ipv4"},
                {"rule_set": ["geoip-cn"], "outbound": "direct"},
            ],
            "rule_set": [rs("geosite-cn", "geosite/cn"),
                         rs("geolocation-not-cn", "geosite/geolocation-!cn"),
                         rs("geoip-cn", "geoip/cn")],
            "final": "Proxy",
            "auto_detect_interface": True,
            "default_domain_resolver": "dns-cn",
            # rule-set downloads dial directly (otherwise they'd use the first outbound)
            "default_http_client": "direct-http",
        },
        "http_clients": [{"tag": "direct-http"}],   # sing-box >= 1.14
        "experimental": {"cache_file": {"enabled": True, "store_fakeip": True}},
    }
    if test_mode:
        conf["inbounds"] = conf["inbounds"][1:]
        conf.pop("dns")
        conf["route"] = {"rules": [], "final": "Proxy"}
        conf.pop("experimental")
        conf["outbounds"][0] = {"type": "selector", "tag": "Proxy",
                                "outbounds": names + ["direct"]}
        del conf["outbounds"][1]
    return conf


def _host_for_uri(h: str) -> str:
    return f"[{h}]" if _is_ipv6(h) else h


def share_link(n: dict) -> str:
    q = urllib.parse.urlencode
    frag = urllib.parse.quote(n["name"])
    h = _host_for_uri(n["server"])
    if n["kind"] == "reality":
        params = {"encryption": "none", "flow": "xtls-rprx-vision", "security": "reality",
                  "sni": n["sni"], "fp": "chrome", "pbk": n["pbk"], "sid": n["sid"],
                  "type": "tcp", "headerType": "none"}
        return f"vless://{n['uuid']}@{h}:{n['port']}?{q(params)}#{frag}"
    if n["kind"] == "hy2":
        # No insecure=1: apps that can't pin the certificate should import the full profile.
        params = {"sni": n["sni"], "alpn": "h3", "pinSHA256": n["pin"]}
        if n["obfs"]:
            params.update({"obfs": "salamander", "obfs-password": n["obfs"]})
        ports = str(n["port"])
        if n["hop"]:
            ports += f",{n['hop'][0]}-{n['hop'][1]}"   # official multi-port form
        pw = urllib.parse.quote(n["password"], safe="")
        return f"hysteria2://{pw}@{h}:{ports}/?{q(params)}#{frag}"
    if n["kind"] == "cfws":
        params = {"encryption": "none", "security": "tls", "sni": n["host"], "fp": "chrome",
                  "type": "ws", "host": n["host"], "path": n["path"] + "?ed=2048"}
        return f"vless://{n['uuid']}@{h}:{n['port']}?{q(params)}#{frag}"
    raise ValueError(n["kind"])


# --------------------------------------------------------------------- tiny YAML

_PLAIN_KEY = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")


def _yk(k) -> str:
    k = str(k)
    plain = _PLAIN_KEY.match(k) and k.lower() not in ("true", "false", "null", "yes", "no", "on", "off")
    return k if plain else json.dumps(k, ensure_ascii=False)


def _ys(v) -> str:
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        return "null"
    if isinstance(v, (int, float)):
        return str(v)
    return json.dumps(str(v), ensure_ascii=False)  # JSON string == YAML double-quoted scalar


def to_yaml(obj, indent: int = 0) -> str:
    pad = "  " * indent
    out = []
    if isinstance(obj, dict):
        if not obj:
            return pad + "{}\n"
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                out.append(f"{pad}{_yk(k)}:\n{to_yaml(v, indent + 1)}")
            elif isinstance(v, (dict, list)):
                out.append(f"{pad}{_yk(k)}: {'{}' if isinstance(v, dict) else '[]'}\n")
            else:
                out.append(f"{pad}{_yk(k)}: {_ys(v)}\n")
    elif isinstance(obj, list):
        for v in obj:
            if isinstance(v, dict) and v:
                body = to_yaml(v, indent + 1)
                out.append(f"{pad}- {body.lstrip()}")
            elif isinstance(v, list) and v:
                out.append(f"{pad}-\n{to_yaml(v, indent + 1)}")
            else:
                out.append(f"{pad}- {_ys(v)}\n")
    else:
        out.append(f"{pad}{_ys(obj)}\n")
    return "".join(out)


# ------------------------------------------------------------------------ render

def write(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    os.chmod(tmp, mode)
    tmp.replace(path)


def render(cfg: dict, quiet: bool = False, test_mode: bool = False) -> dict:
    if not cfg["REALITY_SNI"]:
        die("REALITY_SNI is empty - run ./ctl init (it picks one) or set it in config.env")
    s = ensure_secrets(cfg)
    active = users_of(cfg)
    addr = server_address(cfg) if truthy(cfg["DIRECT_NODES"]) else (cfg["SERVER_ADDRESS"] or "")
    if is_cgnat(addr):
        warn(f"{addr} is a carrier-grade NAT address: inbound connections to your home "
             "will not work. Use the Cloudflare tunnel (CF_HOSTNAME / CF_TUNNEL_TOKEN).")
    if RISKY_SNI.search(cfg["REALITY_SNI"]):
        warn(f"REALITY_SNI={cfg['REALITY_SNI']} is a target Xray warns raises the GFW block risk")

    for d in (OUT_DIR, OUT_DIR / "server", OUT_DIR / "clients"):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
    srv = OUT_DIR / "server"
    if not test_mode:
        fetch_server_geoip(cfg, quiet)
    else:
        (srv / "geoip-cn.srs").unlink(missing_ok=True)
    own_ips: list[str] = []
    if not truthy(cfg["ALLOW_LAN_ACCESS"]):
        # The proxy must not be usable to reach this machine itself via any of its addresses.
        own_ips = host_addresses()
        if _is_ip(addr):
            own_ips.append(addr)
        elif not test_mode and addr:
            pub = detect_public_ip()
            if pub:
                own_ips.append(pub)
    write(srv / "config.json",
          json.dumps(server_config(cfg, s, container_paths=not test_mode, public_ips=own_ips),
                     indent=2) + "\n")
    shutil.copyfile(CERT_FILE, srv / "hy2.crt")
    shutil.copyfile(KEY_FILE, srv / "hy2.key")
    os.chmod(srv / "hy2.key", 0o600)

    result = {"server": str(srv / "config.json"), "address": addr, "clients": {}}
    for u in active:
        nodes = client_nodes(cfg, s, u, addr)
        d = OUT_DIR / "clients" / u
        write(d / "clash.yaml",
              "# Clash / mihomo profile generated by ./ctl - keep private, it contains your keys.\n"
              "# Import into Clash Verge Rev, FlClash, Clash Meta for Android, Stash, Karing...\n"
              + to_yaml(mihomo_config(cfg, nodes, s["users"][u]["controller_secret"], test_mode)))
        write(d / "sing-box.json", json.dumps(singbox_client_config(cfg, nodes, test_mode), indent=2) + "\n")
        links = [share_link(n) for n in nodes]
        write(d / "links.txt", "\n".join(links) + "\n")
        result["clients"][u] = {"dir": str(d), "links": links, "subs": sub_urls(cfg, s, u)}
        if truthy(cfg["SUB_ENABLED"]):
            sd = OUT_DIR / "sub" / s["users"][u]["sub_token"]
            sd.mkdir(parents=True, exist_ok=True)
            for f in ("clash.yaml", "sing-box.json", "links.txt"):
                shutil.copyfile(d / f, sd / f)
            write(sd / "links.b64", base64.b64encode(("\n".join(links) + "\n").encode()).decode())
    # remove output for users no longer configured (and their subscription URLs)
    for p in (OUT_DIR / "clients").iterdir():
        if p.is_dir() and p.name not in active and not cfg.get("_USERS_FROM_ENV"):
            shutil.rmtree(p)
    tokens = {s["users"][u]["sub_token"] for u in active} if truthy(cfg["SUB_ENABLED"]) else set()
    subdir = OUT_DIR / "sub"
    subdir.mkdir(exist_ok=True)
    os.chmod(subdir, 0o700)
    for p in subdir.iterdir():
        if p.name not in tokens and not cfg.get("_USERS_FROM_ENV"):
            shutil.rmtree(p) if p.is_dir() else p.unlink()
    if not quiet:
        info(f"server config -> {srv / 'config.json'}")
        for u, r in result["clients"].items():
            info(f"client '{u}' -> {r['dir']}/{{clash.yaml,sing-box.json,links.txt}}")
    return result


def sub_urls(cfg: dict, s: dict, user: str) -> list[str]:
    if not truthy(cfg["SUB_ENABLED"]):
        return []
    tok = s["users"][user]["sub_token"]
    urls = [f"http://{SELF_HOST}:{cfg['SUB_PORT']}/{tok}/clash.yaml"]
    if cfg["SUB_HOSTNAME"]:
        urls.append(f"https://{cfg['SUB_HOSTNAME']}/{tok}/clash.yaml")
    ts = funnel_hostname(cfg)
    if ts:
        urls.append(f"https://{ts}:8443/{tok}/clash.yaml")
    return urls


# ---------------------------------------------------------------------- docker

ALL_PROFILES = ("cloudflare", "ddns", "sub")


def _profiles(cfg: dict) -> list[str]:
    p = []
    if cfg["CF_TUNNEL_TOKEN"]:
        p.append("cloudflare")
    if cfg["DDNS_CF_API_TOKEN"]:
        p.append("ddns")
    if truthy(cfg["SUB_ENABLED"]):
        p.append("sub")
    return p


def compose(cfg: dict, *args: str, profiles: list[str] | None = None, check: bool = True) -> int:
    if not shutil.which("docker"):
        die("docker is not installed - see https://docs.docker.com/engine/install/")
    env = dict(os.environ)
    for k in ("SINGBOX_IMAGE", "CLOUDFLARED_IMAGE", "DDNS_IMAGE", "SUB_IMAGE", "SUB_PORT",
              "CF_TUNNEL_TOKEN", "DDNS_CF_API_TOKEN", "SERVER_ADDRESS"):
        env[k] = cfg[k]
    v = cfg["DDNS_IP_VERSION"]
    env["DDNS_IP4_PROVIDER"] = "cloudflare.trace" if v in ("4", "both") else "none"
    env["DDNS_IP6_PROVIDER"] = "cloudflare.trace" if v in ("6", "both") else "none"
    cmd = ["docker", "compose", "-f", str(ROOT / "docker-compose.yml"), "-p", "homeproxy"]
    for p in (_profiles(cfg) if profiles is None else profiles):
        cmd += ["--profile", p]
    r = subprocess.run(cmd + list(args), env=env, cwd=ROOT)
    if check and r.returncode != 0:
        die(f"docker compose {' '.join(args)} failed")
    return r.returncode


def compose_up(cfg: dict, recreate: bool = False) -> None:
    args = ["up", "-d", "--remove-orphans"] + (["--force-recreate"] if recreate else [])
    compose(cfg, *args)
    # stop optional services that were switched off in config.env
    off = [p for p in ALL_PROFILES if p not in _profiles(cfg)]
    svc = {"cloudflare": "cloudflared", "ddns": "ddns", "sub": "sub"}
    if off:
        compose(cfg, "rm", "-sf", *[svc[p] for p in off], profiles=list(ALL_PROFILES), check=False)


def port_hopping(cfg: dict, enable: bool, force_off: bool = False) -> None:
    """Apply/remove the iptables redirect for Hysteria2 port hopping.

    Applying is idempotent and always done (rules don't survive reboots, so a state file
    can't be trusted). The state file only remembers that cleanup may be needed."""
    want = hop_range(cfg) if enable else None
    try:
        had = HOP_STATE.exists()
    except OSError:
        had = True
    if not want and not had and not force_off:
        return
    script = str(ROOT / "scripts" / "port-hopping.sh")
    sudo = [] if os.geteuid() == 0 else ["sudo"]
    if want:
        r = subprocess.run(sudo + [script, "on", f"{want[0]}:{want[1]}", cfg["HY2_PORT"]])
        if r.returncode != 0:
            die("could not install the port-hopping iptables rules")
        _write_hop_state(f"{want[0]}:{want[1]}:{cfg['HY2_PORT']}\n")
        return
    r = subprocess.run(sudo + [script, "off"])
    if r.returncode != 0:
        warn("could not remove the port-hopping rules (run: sudo scripts/port-hopping.sh off)")
        return
    try:
        HOP_STATE.unlink(missing_ok=True)
    except OSError:
        subprocess.run(sudo + ["rm", "-f", str(HOP_STATE)])


def _write_hop_state(text: str) -> None:
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        HOP_STATE.write_text(text)
        if os.geteuid() == 0:  # e.g. from the boot unit: keep it owned by the repo's user
            st = STATE_DIR.stat()
            os.chown(HOP_STATE, st.st_uid, st.st_gid)
    except OSError:
        pass  # only a hint; not fatal


def hop_rules_live(cfg: dict) -> bool | None:
    """True/False if we can inspect iptables (root or passwordless sudo), else None."""
    r = hop_range(cfg)
    if not r or not shutil.which("iptables"):
        return None
    base = [] if os.geteuid() == 0 else ["sudo", "-n"]
    q = subprocess.run(base + ["iptables", "-t", "nat", "-S", "HOMEPROXY-HY2"],
                       capture_output=True, text=True)
    if q.returncode != 0:
        if "sudo" in q.stderr or "password" in q.stderr:
            return None
        return False
    return f"--dport {r[0]}:{r[1]} -j REDIRECT --to-ports {cfg['HY2_PORT']}" in q.stdout


# --------------------------------------------------------------------- commands

def cmd_init(args: list[str]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    if not CONFIG_FILE.exists():
        text = (ROOT / "config.env.example").read_text()
        sni = secrets.choice(REALITY_TARGETS)
        text = re.sub(r"(?m)^REALITY_SNI=.*$", f"REALITY_SNI={sni}", text)
        CONFIG_FILE.write_text(text)
        os.chmod(CONFIG_FILE, 0o600)
        info(f"created {CONFIG_FILE} (REALITY target: {sni}) - review it, then ./ctl up")
    cfg = load_config()
    if not cfg["REALITY_SNI"]:
        sni = secrets.choice(REALITY_TARGETS)
        _set_config_value("REALITY_SNI", sni)
        cfg["REALITY_SNI"] = sni
    force = "--force" in args
    if force and SECRETS_FILE.exists():
        warn("regenerating ALL keys - every device needs the new profile, and if you're\n"
             "         connected to this server THROUGH the proxy you'll be cut off after restart.")
    ensure_secrets(cfg, force=force)
    info(f"secrets in {STATE_DIR} (back this folder + config.env up; never commit them)")


def cmd_render(args: list[str]) -> None:
    render(load_config(), test_mode="--test" in args)


def cmd_up(args: list[str]) -> None:
    if not CONFIG_FILE.exists() or not SECRETS_FILE.exists():
        cmd_init([])
    cfg = load_config()
    render(cfg)
    funnel(cfg, truthy(cfg["TS_FUNNEL"]))
    compose_up(cfg)
    wait_healthy(cfg)
    port_hopping(cfg, True)
    info("server is up. Next: forward the ports on your router (./ctl ports), then\n"
         "    ./ctl show --qr to get each device's profile.")


def cmd_down(args: list[str]) -> None:
    cfg = load_config()
    port_hopping(cfg, False)
    funnel(cfg, False)
    compose(cfg, "down", profiles=list(ALL_PROFILES))


def cmd_restart(args: list[str]) -> None:
    cfg = load_config()
    render(cfg, quiet=True)
    funnel(cfg, truthy(cfg["TS_FUNNEL"]))
    compose_up(cfg, recreate=True)
    wait_healthy(cfg)
    port_hopping(cfg, True)
    info("restarted - if keys, ports, SNI or users changed, re-import profiles on your devices")


def cmd_update(args: list[str]) -> None:
    if (ROOT / ".git").exists() and shutil.which("git"):
        subprocess.run(["git", "-C", str(ROOT), "pull", "--ff-only"], check=False)
        os.execv(sys.executable, [sys.executable, str(ROOT / "ctl"), "_update2"])
    cmd__update2(args)


def cmd__update2(args: list[str]) -> None:
    cfg = load_config()
    render(cfg, quiet=True)
    compose(cfg, "pull")
    funnel(cfg, truthy(cfg["TS_FUNNEL"]))
    compose_up(cfg)
    wait_healthy(cfg)
    port_hopping(cfg, True)
    info("updated. Client profiles only need re-importing if ./ctl said keys/ports changed.")


def cmd_hop(args: list[str]) -> None:
    """Re-apply the port-hopping redirect (used at boot by the systemd unit)."""
    cfg = load_config()
    if "--off" in args:
        port_hopping(cfg, False, force_off=True)
    else:
        port_hopping(cfg, True, force_off=True)


def cmd_boot_install(args: list[str]) -> None:
    if os.geteuid() != 0:
        die("run as root: sudo ./ctl boot-install")
    unit = f"""[Unit]
Description=homeproxy Hysteria2 port-hopping redirect
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=CTL_CONFIG={CONFIG_FILE} CTL_STATE={STATE_DIR} CTL_OUT={OUT_DIR}
ExecStart={sys.executable} {ROOT / 'ctl'} hop
ExecStop={sys.executable} {ROOT / 'ctl'} hop --off

[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/homeproxy-hop.service").write_text(unit)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "docker.service"], check=False)
    subprocess.run(["systemctl", "enable", "homeproxy-hop.service"], check=True)
    info("installed homeproxy-hop.service; Docker restarts the containers itself.\n"
         "    Reboot once now and run ./ctl doctor while you can still reach the machine.")


def cmd_logs(args: list[str]) -> None:
    compose(load_config(), "logs", "--tail", "200", "-f", *args, check=False)


def cmd_ports(args: list[str]) -> None:
    cfg = load_config()
    if not truthy(cfg["DIRECT_NODES"]):
        print("DIRECT_NODES=false: tunnel-only mode (Cloudflare / Tailscale Funnel), no port forwarding needed.")
        return
    if cfg["DDNS_IP_VERSION"] == "6" or _is_ipv6(cfg["SERVER_ADDRESS"]):
        print("IPv6 mode: there is no forwarding; instead allow these INBOUND to this machine's")
        print("IPv6 address in your router's IPv6 firewall:")
    else:
        print("Forward these from your router to this machine's LAN IP:")
    print(f"  TCP {cfg['REALITY_PORT']:<12} VLESS-REALITY (required)")
    if truthy(cfg["HY2_ENABLED"]):
        print(f"  UDP {cfg['HY2_PORT']:<12} Hysteria2")
        r = hop_range(cfg)
        if r:
            print(f"  UDP {f'{r[0]}-{r[1]}':<12} Hysteria2 port hopping")
    if cfg["CF_HOSTNAME"]:
        print("  (the Cloudflare tunnel needs no port forwarding)")
    lan = _lan_ip()
    if lan:
        print(f"This machine's LAN IP looks like: {lan}")


def _lan_ip() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
            so.connect(("10.255.255.255", 1))
            return so.getsockname()[0]
    except Exception:
        return None


def cmd_show(args: list[str]) -> None:
    cfg = load_config()
    res = render(cfg, quiet=True)
    want = [a for a in args if not a.startswith("-")]
    if want and want[0] not in res["clients"]:
        die(f"no user {want[0]!r} (./ctl user list)")
    for u, r in res["clients"].items():
        if want and u != want[0]:
            continue
        print(f"\n######## user: {u}")
        print(f"Clash profile : {r['dir']}/clash.yaml   <- import this (recommended)")
        print(f"sing-box      : {r['dir']}/sing-box.json")
        for url in r["subs"]:
            print(f"Subscription  : {url}")
            # QR for the subscription links that work without the proxy (Funnel / Cloudflare)
            if "--qr" in args and shutil.which("qrencode") and SELF_HOST not in url:
                print("  scan to add this subscription in the app:")
                subprocess.run(["qrencode", "-t", "ansiutf8", url])
        for link in r["links"]:
            print(f"\n{link}")
            # single-node QR codes only when there's no subscription to scan instead
            if shutil.which("qrencode") and "--qr" in args and not any(
                    SELF_HOST not in u for u in r["subs"]):
                subprocess.run(["qrencode", "-t", "ansiutf8", link])
    if "--qr" in args and not shutil.which("qrencode"):
        warn("install qrencode to print QR codes (sudo apt install qrencode)")
    if any(r["subs"] for r in res["clients"].values()):
        print("\nSubscription URLs auto-update profiles (docs/CLIENTS.md#subscriptions). The\n"
              f"{SELF_HOST} one only works while the app is connected (enable 'update through\n"
              "proxy'). Treat them like passwords; ./ctl user rm revokes them.")
    print("\nThe Hysteria2 link pins the server certificate; apps that can't pin it won't\n"
          "connect with the bare link - import clash.yaml instead.")


def cmd_user(args: list[str]) -> None:
    usage = "usage: ./ctl user add NAME | ./ctl user rm NAME | ./ctl user list"
    if not args or args[0] not in ("add", "rm", "list") or (args[0] != "list" and len(args) != 2):
        die(usage)
    cfg = load_config()
    users = users_of(cfg)
    if args[0] == "list":
        print("\n".join(users))
        return
    name = args[1]
    if not USER_RE.fullmatch(name):
        die(f"invalid user name {name!r} (letters, digits, _ . - only, max 32)")
    if args[0] == "add":
        if name in users:
            die(f"{name} already exists")
        users.append(name)
    else:
        if name not in users:
            die(f"{name} not found")
        if len(users) == 1:
            die("can't remove the last user")
        users.remove(name)
    _set_config_value("USERS", ",".join(users))
    cfg["USERS"] = ",".join(users)
    ensure_secrets(cfg)  # issues / destroys credentials immediately
    info(f"USERS={','.join(users)} - run ./ctl restart to apply")


def _set_config_value(key: str, value: str) -> None:
    if not CONFIG_FILE.exists():
        shutil.copyfile(ROOT / "config.env.example", CONFIG_FILE)
    os.chmod(CONFIG_FILE, 0o600)
    out, done = [], False
    for l in CONFIG_FILE.read_text().splitlines():
        if re.match(rf"^\s*{key}\s*=", l):
            if not done:
                out.append(f"{key}={value}")
                done = True
            continue  # drop duplicate definitions so the file has exactly one
        out.append(l)
    if not done:
        out.append(f"{key}={value}")
    CONFIG_FILE.write_text("\n".join(out) + "\n")


def _resolve(host: str) -> set[str]:
    try:
        return {a[4][0] for a in socket.getaddrinfo(host, None)}
    except OSError:
        return set()


def cmd_doctor(args: list[str]) -> None:
    cfg = load_config()
    fails = 0

    def check(cond: bool, good: str, bad: str, soft: bool = False) -> None:
        nonlocal fails
        if cond:
            print("  [ok]   " + good)
        else:
            print(("  [warn] " if soft else "  [FAIL] ") + bad)
            fails += 0 if soft else 1

    print("Host:")
    check(bool(shutil.which("openssl")), "openssl installed", "openssl not installed")
    has_docker = bool(shutil.which("docker"))
    check(has_docker, "docker installed", "docker not installed (https://docs.docker.com/engine/install/)")
    if has_docker:
        r = subprocess.run(["docker", "compose", "version"], capture_output=True)
        check(r.returncode == 0, "docker compose plugin present",
              "`docker compose` missing - install the docker-compose-plugin package")
        r = subprocess.run(["docker", "info"], capture_output=True)
        check(r.returncode == 0, "docker daemon reachable",
              "can't talk to docker - is it running, and are you in the docker group?")
    check(SECRETS_FILE.exists(), "secrets generated", "no secrets: run ./ctl init")

    print("Address:")
    pub = detect_public_ip()
    check(pub is not None, f"public IPv4 is {pub}", "could not determine public IP")
    addr = cfg["SERVER_ADDRESS"]
    mine = set(host_addresses()) | ({pub} if pub else set())
    v6 = sorted(a for a in mine if _is_ipv6(a) and ipaddress.ip_address(a).is_global)
    if v6:
        print(f"  [info] public IPv6 on this host: {', '.join(v6)} - usable even behind CGNAT "
              "(docs/NETWORK.md#4-ipv6)")
    else:
        print("  [info] no public IPv6 on this host (behind CGNAT that leaves the Cloudflare tunnel)")
    if addr and not _is_ip(addr):
        ips = _resolve(addr)
        check(bool(ips), f"{addr} resolves to {', '.join(sorted(ips))}", f"{addr} does not resolve")
        if ips:
            check(bool(ips & mine), f"{addr} points at this server",
                  f"{addr} -> {', '.join(sorted(ips))}, but this server is {pub} (DDNS not updating?)")
    elif addr and _is_ipv6(addr):
        check(addr in mine, "SERVER_ADDRESS is one of this host's IPv6 addresses",
              f"SERVER_ADDRESS={addr} is not configured on this host (IPv6 prefix changed?)")
    elif addr and pub:
        check(addr == pub, "SERVER_ADDRESS matches public IP",
              f"SERVER_ADDRESS={addr} but your public IP is now {pub}: update it, ./ctl restart, re-import")
    elif truthy(cfg["DIRECT_NODES"]):
        check(False, "", "SERVER_ADDRESS is empty: profiles contain a raw IP that can change - "
              "set up a hostname + DDNS (docs/NETWORK.md)", soft=True)
        baked = set()
        for f in (OUT_DIR / "clients").glob("*/clash.yaml"):
            m = re.search(r'name: "Home-REALITY"\s+type: "vless"\s+server: "([^"]+)"', f.read_text())
            if m:
                baked.add(m.group(1))
        if pub and baked:
            check(baked == {pub}, "profiles contain the current public IP",
                  f"profiles point at {', '.join(baked)} but your IP is now {pub}: ./ctl restart and re-import")

    print("REALITY target:")
    sni = cfg["REALITY_SNI"]
    check(not RISKY_SNI.search(sni), f"{sni} is not on Xray's high-risk list",
          f"{sni} is a target Xray warns increases the block risk - pick another", soft=True)
    try:
        r = subprocess.run(
            ["openssl", "s_client", "-connect", f"{sni}:{cfg['REALITY_HANDSHAKE_PORT']}",
             "-servername", sni, "-tls1_3", "-alpn", "h2"],
            input=b"", capture_output=True, timeout=15)
        txt = r.stdout.decode(errors="replace")
        check("TLSv1.3" in txt, f"{sni} speaks TLS 1.3", f"{sni} did not negotiate TLS 1.3 - pick another REALITY_SNI")
        check("ALPN protocol: h2" in txt, f"{sni} supports HTTP/2", f"{sni} lacks HTTP/2 - pick another REALITY_SNI")
    except (subprocess.TimeoutExpired, FileNotFoundError):
        check(False, "", f"could not reach {sni}:443 from this server")
    try:
        req = urllib.request.Request(f"https://{sni}/", method="HEAD", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            server_hdr = resp.headers.get("server", "")
    except urllib.error.HTTPError as e:
        server_hdr = e.headers.get("server", "")
    except Exception:
        server_hdr = ""
    check("cloudflare" not in server_hdr.lower(), f"{sni} is not behind Cloudflare",
          f"{sni} is served by Cloudflare - a REALITY target on Cloudflare can be abused/detected; pick another")

    if truthy(cfg["TS_FUNNEL"]):
        print("Tailscale Funnel:")
        if not shutil.which("tailscale"):
            check(False, "", "TS_FUNNEL=true but tailscale isn't installed")
        else:
            cur = _funnel_mappings()
            p = cfg["TS_FUNNEL_PORT"]
            check(cur.get(p, ("",))[0] == cfg["CF_LOCAL_PORT"],
                  f"proxy published on Funnel port {p}",
                  f"Funnel doesn't publish the proxy on port {p} - run ./ctl restart (docs/TAILSCALE.md)")
            if truthy(cfg["SUB_ENABLED"]):
                check(cur.get("8443", ("",))[0] == cfg["SUB_PORT"], "subscriptions published on Funnel port 8443",
                      "Funnel doesn't publish the subscription server - run ./ctl restart", soft=True)
            if cur.get(p, ("",))[0] == cfg["CF_LOCAL_PORT"]:
                check(cur[p][1], "Funnel is switched on (public)",
                      "the mapping exists but is tailnet-only: allow Funnel for this machine in the "
                      "Tailscale admin console, then ./ctl restart (docs/TAILSCALE.md)")
            stale = [q for q, (l, _) in cur.items() if l == cfg["CF_LOCAL_PORT"] and q != p]
            check(not stale, "no stale Funnel mappings",
                  f"old Funnel mapping on port {', '.join(stale)} still points at the proxy - ./ctl restart removes it")

    print("Running server (informational until ./ctl up):")
    if has_docker:
        st = subprocess.run(["docker", "inspect", "-f", "{{.State.Status}} {{.State.Restarting}}",
                             "homeproxy-sing-box"], capture_output=True, text=True).stdout.split()
        if st:
            check(st == ["running", "false"], "sing-box container running",
                  f"sing-box container is {' '.join(st)} - see `docker logs --tail 20 homeproxy-sing-box`")
    if shutil.which("ss"):
        tcp = subprocess.run(["ss", "-Hltn"], capture_output=True, text=True).stdout
        udp = subprocess.run(["ss", "-Hlun"], capture_output=True, text=True).stdout
        check(re.search(rf":{cfg['REALITY_PORT']}\b", tcp) is not None,
              f"TCP {cfg['REALITY_PORT']} listening", f"nothing on TCP {cfg['REALITY_PORT']} (run ./ctl up)", soft=True)
        if truthy(cfg["HY2_ENABLED"]):
            check(re.search(rf":{cfg['HY2_PORT']}\b", udp) is not None,
                  f"UDP {cfg['HY2_PORT']} listening", f"nothing on UDP {cfg['HY2_PORT']} (run ./ctl up)", soft=True)
    if hop_range(cfg):
        live = hop_rules_live(cfg)
        if live is None:
            print("  [info] can't inspect iptables without root: run `sudo ./ctl doctor` to check port hopping")
        else:
            check(live, "port-hopping redirect active",
                  "port hopping configured but the iptables redirect is missing "
                  "(./ctl restart; sudo ./ctl boot-install to restore it at boot)")
    print()
    if not truthy(cfg["DIRECT_NODES"]):
        print("Tunnel-only mode (DIRECT_NODES=false): nothing to forward on the router. Test by opening")
        print("your subscription URL (./ctl show) in a phone browser with your old VPN off.")
        sys.exit(1 if fails else 0)
    print("Router port forwarding can't be verified from inside your network. From a phone on")
    print("mobile data (not your Wi-Fi) import the profile and check a node connects, or use an")
    print(f"online TCP port checker against {pub or 'your public IP'}:{cfg['REALITY_PORT']}. From China,")
    print("https://www.itdog.cn/tcping/ tests whether Chinese networks can reach that port.")
    sys.exit(1 if fails else 0)


COMMANDS = {
    "init": (cmd_init, "create config.env + generate keys (--force rotates every key)"),
    "up": (cmd_up, "render configs and start the server (docker compose)"),
    "show": (cmd_show, "print client profile paths + share links ([user] [--qr])"),
    "ports": (cmd_ports, "list the router port forwards you need"),
    "doctor": (cmd_doctor, "diagnose common setup problems"),
    "restart": (cmd_restart, "re-render and restart (after editing config.env / users)"),
    "user": (cmd_user, "user add NAME | user rm NAME | user list"),
    "update": (cmd_update, "git pull + pull new images + restart"),
    "logs": (cmd_logs, "follow server logs"),
    "down": (cmd_down, "stop the server"),
    "render": (cmd_render, "only write server + client configs into ./out"),
    "boot-install": (cmd_boot_install, "(root) restore port hopping at boot via systemd"),
    "hop": (cmd_hop, "re-apply the port-hopping redirect"),
    "_update2": (cmd__update2, None),
}


def main(argv: list[str]) -> None:
    os.umask(0o077)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__.strip().split("\n\n")[0] + "\n\nCommands:")
        for name, (_, desc) in COMMANDS.items():
            if desc:
                print(f"  {name:<13} {desc}")
        return
    cmd = COMMANDS.get(argv[0])
    if not cmd:
        die(f"unknown command {argv[0]!r} (try ./ctl help)")
    cmd[0](argv[1:])


if __name__ == "__main__":
    main(sys.argv[1:])
