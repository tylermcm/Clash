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

DEFAULTS = {
    "SERVER_ADDRESS": "",
    "REALITY_PORT": "443",
    "REALITY_SNI": "www.microsoft.com",
    "REALITY_HANDSHAKE_PORT": "443",
    "HY2_ENABLED": "true",
    "HY2_PORT": "443",
    "HY2_PORT_HOP_RANGE": "",
    "HY2_OBFS": "false",
    "HY2_SNI": "www.bing.com",
    "HY2_MASQUERADE": "https://www.bing.com",
    "CF_HOSTNAME": "",
    "CF_TUNNEL_TOKEN": "",
    "CF_LOCAL_PORT": "10080",
    "USERS": "me",
    "ALLOW_LAN_ACCESS": "false",
    "CLIENT_MIXED_PORT": "7890",
    "SINGBOX_IMAGE": "ghcr.io/sagernet/sing-box:v1.14.10",
    "CLOUDFLARED_IMAGE": "cloudflare/cloudflared:latest",
    "LOG_LEVEL": "warn",
}

# Rule data mirrored on jsDelivr's China-reachable CDN edge, because raw GitHub
# downloads are unreliable from mainland China.
GEO_MIRROR = "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release"
SB_RULESET_MIRROR = "https://testingcf.jsdelivr.net/gh/SagerNet"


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


def load_config() -> dict:
    cfg = dict(DEFAULTS)
    if CONFIG_FILE.exists():
        for n, raw in enumerate(CONFIG_FILE.read_text().splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                die(f"{CONFIG_FILE}:{n}: expected KEY=VALUE")
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            else:
                v = re.sub(r"\s+#.*$", "", v)  # trailing comment
            cfg[k] = v
    # environment overrides (handy for CI / one-off runs)
    for k in DEFAULTS:
        if k in os.environ:
            cfg[k] = os.environ[k]
    return cfg


def users_of(cfg: dict) -> list[str]:
    users = [u.strip() for u in cfg["USERS"].split(",") if u.strip()]
    for u in users:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", u):
            die(f"invalid user name {u!r} (letters, digits, _ . - only)")
    if not users:
        die("USERS is empty")
    if len(set(users)) != len(users):
        die("USERS contains duplicates")
    return users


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
    if not r:
        return None
    m = re.fullmatch(r"(\d+)\s*[-:]\s*(\d+)", r)
    if not m:
        die("HY2_PORT_HOP_RANGE must look like 20000-40000")
    a, b = int(m.group(1)), int(m.group(2))
    if not (1 <= a < b <= 65535):
        die("HY2_PORT_HOP_RANGE is not a valid ascending range")
    return a, b


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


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
    return {"uuid": str(uuid.uuid4()), "hy2_password": secrets.token_urlsafe(24)}


def gen_cert(cfg: dict) -> None:
    if not shutil.which("openssl"):
        die("openssl is required (apt install openssl)")
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    sni = cfg["HY2_SNI"]
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-sha256", "-nodes", "-days", "3650",
         "-keyout", str(KEY_FILE), "-out", str(CERT_FILE),
         "-subj", f"/CN={sni}", "-addext", f"subjectAltName=DNS:{sni}"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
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
    s.setdefault("users", {})
    for u in users_of(cfg):
        if u not in s["users"]:
            s["users"][u] = new_user()
            changed = True
    if force or not CERT_FILE.exists() or not KEY_FILE.exists():
        gen_cert(cfg)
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
    addr = cfg["SERVER_ADDRESS"].strip()
    if addr:
        return addr
    ip = detect_public_ip()
    if not ip:
        die("could not detect your public IP; set SERVER_ADDRESS in config.env")
    warn(f"SERVER_ADDRESS not set, using detected public IP {ip}")
    return ip


def is_cgnat(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr) in ipaddress.ip_network("100.64.0.0/10")
    except ValueError:
        return False


# ------------------------------------------------------------------ server config

def server_config(cfg: dict, s: dict, container_paths: bool = True) -> dict:
    users = users_of(cfg)
    cert_dir = "/etc/sing-box" if container_paths else str(OUT_DIR / "server")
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
                "certificate_path": f"{cert_dir}/hy2.crt",
                "key_path": f"{cert_dir}/hy2.key",
            },
        }
        if truthy(cfg["HY2_OBFS"]):
            hy2["obfs"] = {"type": "salamander", "password": s["hy2_obfs_password"]}
        elif cfg["HY2_MASQUERADE"]:
            hy2["masquerade"] = cfg["HY2_MASQUERADE"]
        inbounds.append(hy2)
    if cfg["CF_HOSTNAME"]:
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

    rules: list[dict] = []
    if not truthy(cfg["ALLOW_LAN_ACCESS"]):
        # Don't let the proxy be used to reach your home LAN / router admin page.
        rules += [
            {"ip_is_private": True, "action": "reject"},
            {"action": "resolve", "strategy": "prefer_ipv4"},
            {"ip_is_private": True, "action": "reject"},
        ]
    return {
        "log": {"level": cfg["LOG_LEVEL"], "timestamp": True},
        "inbounds": inbounds,
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"rules": rules, "final": "direct"},
    }


# ------------------------------------------------------------------ client configs

def client_nodes(cfg: dict, s: dict, user: str, addr: str) -> list[dict]:
    """Protocol-neutral description of the nodes a user can connect to."""
    u = s["users"][user]
    nodes = [{
        "kind": "reality", "name": "Home-REALITY", "server": addr,
        "port": port(cfg, "REALITY_PORT"), "uuid": u["uuid"],
        "sni": cfg["REALITY_SNI"], "pbk": s["reality"]["public_key"],
        "sid": s["reality"]["short_id"],
    }]
    if truthy(cfg["HY2_ENABLED"]):
        nodes.append({
            "kind": "hy2", "name": "Home-Hysteria2", "server": addr,
            "port": port(cfg, "HY2_PORT"), "password": u["hy2_password"],
            "sni": cfg["HY2_SNI"], "pin": cert_sha256(), "hop": hop_range(cfg),
            "obfs": s["hy2_obfs_password"] if truthy(cfg["HY2_OBFS"]) else None,
        })
    if cfg["CF_HOSTNAME"]:
        nodes.append({
            "kind": "cfws", "name": "Cloudflare-WS", "server": cfg["CF_HOSTNAME"],
            "port": 443, "uuid": u["uuid"], "host": cfg["CF_HOSTNAME"],
            "path": s["ws_path"],
        })
    return nodes


def mihomo_proxy(n: dict) -> dict:
    if n["kind"] == "reality":
        return {
            "name": n["name"], "type": "vless", "server": n["server"], "port": n["port"],
            "uuid": n["uuid"], "network": "tcp", "tls": True, "udp": True,
            "flow": "xtls-rprx-vision", "servername": n["sni"],
            "client-fingerprint": "chrome",
            "reality-opts": {"public-key": n["pbk"], "short-id": n["sid"]},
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


def mihomo_config(cfg: dict, nodes: list[dict], test_mode: bool = False) -> dict:
    names = [n["name"] for n in nodes]
    domestic_dns = ["https://223.5.5.5/dns-query", "https://120.53.53.53/dns-query"]
    conf = {
        "mixed-port": port(cfg, "CLIENT_MIXED_PORT"),
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "unified-delay": True,
        "tcp-concurrent": True,
        "find-process-mode": "off",
        "external-controller": "127.0.0.1:9090",
        "profile": {"store-selected": True, "store-fake-ip": True},
        "geodata-mode": True,
        "geo-auto-update": True,
        "geo-update-interval": 72,
        "geox-url": {
            "geoip": f"{GEO_MIRROR}/geoip.dat",
            "geosite": f"{GEO_MIRROR}/geosite.dat",
            "mmdb": f"{GEO_MIRROR}/country.mmdb",
            "asn": f"{GEO_MIRROR}/GeoLite2-ASN.mmdb",
        },
        "sniffer": {
            "enable": True,
            "sniff": {"HTTP": {"ports": [80, "8080-8880"], "override-destination": True},
                      "TLS": {"ports": [443, 8443]},
                      "QUIC": {"ports": [443, 8443]}},
        },
        "dns": {
            "enable": True,
            "ipv6": False,
            "listen": "127.0.0.1:1053",
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter": ["*.lan", "*.local", "+.msftconnecttest.com",
                               "+.msftncsi.com", "time.*.com", "ntp.*.com",
                               "+.stun.*.*", "localhost.ptlogin2.qq.com"],
            # Used only to look up the proxy server's own hostname and the DoH hosts.
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "proxy-server-nameserver": domestic_dns,
            # Domestic names resolve in China (fast + correct CDN), everything else
            # is resolved by Cloudflare/Google *through the proxy* so it can't be poisoned.
            "nameserver": domestic_dns,
            "nameserver-policy": {
                "geosite:geolocation-!cn": ["https://1.1.1.1/dns-query#Proxy",
                                            "https://8.8.8.8/dns-query#Proxy"],
            },
        },
        "proxies": [mihomo_proxy(n) for n in nodes],
        "proxy-groups": [
            {"name": "Proxy", "type": "select", "proxies": ["Auto"] + names + ["DIRECT"]},
            {"name": "Auto", "type": "fallback", "proxies": names,
             "url": "https://www.gstatic.com/generate_204", "interval": 120,
             "timeout": 5000, "lazy": False},
        ],
        "rules": [
            "GEOSITE,private,DIRECT",
            "GEOIP,private,DIRECT,no-resolve",
            "GEOSITE,cn,DIRECT",
            "GEOSITE,geolocation-!cn,Proxy",
            "GEOIP,CN,DIRECT",
            "MATCH,Proxy",
        ],
    }
    if test_mode:
        # No geo databases / external DNS in the offline end-to-end test.
        for k in ("geodata-mode", "geo-auto-update", "geo-update-interval", "geox-url", "sniffer"):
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
    rs = lambda tag, kind, name: {
        "type": "remote", "tag": tag, "format": "binary",
        "url": f"{SB_RULESET_MIRROR}/sing-{kind}@rule-set/{name}.srs",
        "download_detour": "direct", "update_interval": "3d",
    }
    conf = {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [
                {"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": "Proxy"},
                {"type": "https", "tag": "dns-cn", "server": "223.5.5.5"},
                {"type": "fakeip", "tag": "dns-fake", "inet4_range": "198.18.0.0/15"},
            ],
            "rules": ([{"domain": server_hosts, "server": "dns-cn"}] if server_hosts else []) + [
                {"rule_set": "geosite-cn", "server": "dns-cn"},
                {"query_type": ["A", "AAAA"], "server": "dns-fake"},
            ],
            "final": "dns-remote",
            "strategy": "ipv4_only",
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
                {"ip_is_private": True, "outbound": "direct"},
                {"rule_set": ["geosite-cn", "geoip-cn"], "outbound": "direct"},
            ],
            "rule_set": [rs("geosite-cn", "geosite", "geosite-cn"),
                         rs("geoip-cn", "geoip", "geoip-cn")],
            "final": "Proxy",
            "auto_detect_interface": True,
            "default_domain_resolver": "dns-cn",
        },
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


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _host_for_uri(h: str) -> str:
    return f"[{h}]" if ":" in h and _is_ip(h) else h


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
        pin = ":".join(n["pin"][i:i + 2] for i in range(0, len(n["pin"]), 2)).upper()
        params = {"sni": n["sni"], "alpn": "h3", "insecure": "1", "pinSHA256": pin}
        if n["obfs"]:
            params.update({"obfs": "salamander", "obfs-password": n["obfs"]})
        if n["hop"]:
            params["mport"] = f"{n['hop'][0]}-{n['hop'][1]}"
        pw = urllib.parse.quote(n["password"], safe="")
        return f"hysteria2://{pw}@{h}:{n['port']}/?{q(params)}#{frag}"
    if n["kind"] == "cfws":
        params = {"encryption": "none", "security": "tls", "sni": n["host"], "fp": "chrome",
                  "type": "ws", "host": n["host"], "path": n["path"] + "?ed=2048"}
        return f"vless://{n['uuid']}@{h}:{n['port']}?{q(params)}#{frag}"
    raise ValueError(n["kind"])


# --------------------------------------------------------------------- tiny YAML

_PLAIN_KEY = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")


def _yk(k) -> str:
    k = str(k)
    return k if _PLAIN_KEY.match(k) and k.lower() not in ("true", "false", "null", "yes", "no", "on", "off") else json.dumps(k, ensure_ascii=False)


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
    path.write_text(text)
    os.chmod(path, mode)


def render(cfg: dict, quiet: bool = False, test_mode: bool = False) -> dict:
    s = ensure_secrets(cfg)
    # Drop users that were removed from USERS so they lose access on next restart.
    active = users_of(cfg)
    addr = server_address(cfg)
    if is_cgnat(addr):
        warn(f"{addr} is a carrier-grade NAT address: inbound connections to your home "
             "will not work. Use the Cloudflare tunnel (CF_HOSTNAME / CF_TUNNEL_TOKEN).")

    srv = OUT_DIR / "server"
    write(srv / "config.json", json.dumps(server_config(cfg, s, container_paths=not test_mode), indent=2) + "\n")
    shutil.copyfile(CERT_FILE, srv / "hy2.crt")
    shutil.copyfile(KEY_FILE, srv / "hy2.key")
    os.chmod(srv / "hy2.key", 0o644)  # container runs as non-root; directory itself is private
    os.chmod(srv, 0o755)

    result = {"server": str(srv / "config.json"), "clients": {}}
    for u in active:
        nodes = client_nodes(cfg, s, u, addr)
        d = OUT_DIR / "clients" / u
        write(d / "clash.yaml",
              "# Clash / mihomo profile generated by ./ctl - keep private, it contains your keys.\n"
              f"# Import into Clash Verge Rev, FlClash, Clash Meta for Android, Stash, Karing...\n"
              + to_yaml(mihomo_config(cfg, nodes, test_mode)))
        write(d / "sing-box.json", json.dumps(singbox_client_config(cfg, nodes, test_mode), indent=2) + "\n")
        links = [share_link(n) for n in nodes]
        write(d / "links.txt", "\n".join(links) + "\n")
        result["clients"][u] = {"dir": str(d), "links": links}
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(OUT_DIR, 0o700)
    # remove output for users no longer configured
    cdir = OUT_DIR / "clients"
    for p in cdir.iterdir() if cdir.exists() else []:
        if p.is_dir() and p.name not in active:
            shutil.rmtree(p)
    if not quiet:
        info(f"server config  -> {srv / 'config.json'}")
        for u, r in result["clients"].items():
            info(f"client '{u}'   -> {r['dir']}/{{clash.yaml,sing-box.json,links.txt}}")
    return result


# ---------------------------------------------------------------------- docker

def compose(cfg: dict, *args: str) -> None:
    if not shutil.which("docker"):
        die("docker is not installed - see https://docs.docker.com/engine/install/")
    env = dict(os.environ)
    env["SINGBOX_IMAGE"] = cfg["SINGBOX_IMAGE"]
    env["CLOUDFLARED_IMAGE"] = cfg["CLOUDFLARED_IMAGE"]
    env["CF_TUNNEL_TOKEN"] = cfg["CF_TUNNEL_TOKEN"]
    cmd = ["docker", "compose", "-f", str(ROOT / "docker-compose.yml"), "-p", "homeproxy"]
    if cfg["CF_TUNNEL_TOKEN"]:
        cmd += ["--profile", "cloudflare"]
    subprocess.run(cmd + list(args), check=True, env=env, cwd=ROOT)


def port_hopping(cfg: dict, enable: bool) -> None:
    r = hop_range(cfg)
    if not r or not truthy(cfg["HY2_ENABLED"]):
        return
    script = ROOT / "scripts" / "port-hopping.sh"
    args = [str(script), "on" if enable else "off", f"{r[0]}:{r[1]}", cfg["HY2_PORT"]]
    if os.geteuid() != 0:
        args = ["sudo"] + args
    subprocess.run(args, check=True)


# --------------------------------------------------------------------- commands

def cmd_init(args: list[str]) -> None:
    if not CONFIG_FILE.exists():
        shutil.copyfile(ROOT / "config.env.example", CONFIG_FILE)
        os.chmod(CONFIG_FILE, 0o600)
        info(f"created {CONFIG_FILE} - review it, then run ./ctl up")
    cfg = load_config()
    force = "--force" in args
    if force and SECRETS_FILE.exists():
        warn("regenerating ALL keys - every device will need the new profile")
    ensure_secrets(cfg, force=force)
    info(f"secrets in {STATE_DIR} (back this folder up; never commit it)")


def cmd_render(args: list[str]) -> None:
    render(load_config(), test_mode="--test" in args)


def cmd_up(args: list[str]) -> None:
    cfg = load_config()
    if not CONFIG_FILE.exists():
        cmd_init([])
        cfg = load_config()
    render(cfg)
    compose(cfg, "up", "-d", "--remove-orphans")
    port_hopping(cfg, True)
    info("server is up. Next: forward the ports on your router (see ./ctl ports), "
         "then ./ctl show to get the client profile.")


def cmd_down(args: list[str]) -> None:
    cfg = load_config()
    port_hopping(cfg, False)
    compose(cfg, "down")


def cmd_restart(args: list[str]) -> None:
    cfg = load_config()
    render(cfg, quiet=True)
    compose(cfg, "up", "-d", "--force-recreate", "--remove-orphans")
    port_hopping(cfg, True)


def cmd_logs(args: list[str]) -> None:
    compose(load_config(), "logs", "--tail", "200", "-f", *args)


def cmd_ports(args: list[str]) -> None:
    cfg = load_config()
    print("Forward these from your router to this machine's LAN IP:")
    print(f"  TCP {cfg['REALITY_PORT']:<12} VLESS-REALITY (required)")
    if truthy(cfg["HY2_ENABLED"]):
        print(f"  UDP {cfg['HY2_PORT']:<12} Hysteria2")
        r = hop_range(cfg)
        if r:
            print(f"  UDP {r[0]}-{r[1]:<6} Hysteria2 port hopping")
    if cfg["CF_HOSTNAME"]:
        print(f"  (Cloudflare tunnel needs no port forwarding)")
    lan = _lan_ip()
    if lan:
        print(f"This machine's LAN IP looks like: {lan}")


def _lan_ip() -> str | None:
    import socket
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
            so.connect(("10.255.255.255", 1))
            return so.getsockname()[0]
    except Exception:
        return None


def cmd_show(args: list[str]) -> None:
    cfg = load_config()
    res = render(cfg, quiet=True)
    want = args[0] if args else None
    for u, r in res["clients"].items():
        if want and u != want:
            continue
        print(f"\n######## user: {u}")
        print(f"Clash profile : {r['dir']}/clash.yaml")
        print(f"sing-box      : {r['dir']}/sing-box.json")
        for link in r["links"]:
            print(f"\n{link}")
            if shutil.which("qrencode") and "--qr" in args:
                subprocess.run(["qrencode", "-t", "ansiutf8", link])
    if "--qr" in args and not shutil.which("qrencode"):
        warn("install qrencode to print QR codes (apt install qrencode)")


def cmd_user(args: list[str]) -> None:
    if len(args) < 2 or args[0] not in ("add", "rm", "list"):
        if args[:1] == ["list"]:
            pass
        else:
            die("usage: ./ctl user add NAME | ./ctl user rm NAME | ./ctl user list")
    cfg = load_config()
    users = users_of(cfg)
    if args[0] == "list":
        print("\n".join(users))
        return
    name = args[1]
    if args[0] == "add":
        if name in users:
            die(f"{name} already exists")
        users.append(name)
    else:
        if name not in users:
            die(f"{name} not found")
        users.remove(name)
        s = load_secrets()
        s["users"].pop(name, None)
        save_secrets(s)
    _set_config_value("USERS", ",".join(users))
    info(f"USERS={','.join(users)} - run ./ctl restart to apply")


def _set_config_value(key: str, value: str) -> None:
    if not CONFIG_FILE.exists():
        shutil.copyfile(ROOT / "config.env.example", CONFIG_FILE)
    lines = CONFIG_FILE.read_text().splitlines()
    for i, l in enumerate(lines):
        if re.match(rf"^\s*{key}\s*=", l):
            lines[i] = f"{key}={value}"
            break
    else:
        lines.append(f"{key}={value}")
    CONFIG_FILE.write_text("\n".join(lines) + "\n")


def cmd_doctor(args: list[str]) -> None:
    cfg = load_config()
    ok = True

    def check(cond: bool, good: str, bad: str) -> None:
        nonlocal ok
        print(("  [ok]   " + good) if cond else ("  [FAIL] " + bad))
        ok &= cond

    print("Host:")
    check(bool(shutil.which("docker")), "docker installed", "docker not installed")
    check(bool(shutil.which("openssl")), "openssl installed", "openssl not installed")
    check(SECRETS_FILE.exists(), "secrets generated", "no secrets: run ./ctl init")
    pub = detect_public_ip()
    check(pub is not None, f"public IP {pub}", "could not determine public IP")
    if pub and cfg["SERVER_ADDRESS"] and _is_ip(cfg["SERVER_ADDRESS"]):
        check(cfg["SERVER_ADDRESS"] == pub, "SERVER_ADDRESS matches public IP",
              f"SERVER_ADDRESS={cfg['SERVER_ADDRESS']} but public IP is {pub} "
              "(IP changed? update it or use a DDNS hostname)")
    if pub:
        check(not is_cgnat(pub), "not behind CGNAT", "CGNAT detected - use the Cloudflare tunnel")

    print("REALITY target:")
    sni = cfg["REALITY_SNI"]
    if shutil.which("openssl"):
        r = subprocess.run(
            ["openssl", "s_client", "-connect", f"{sni}:{cfg['REALITY_HANDSHAKE_PORT']}",
             "-servername", sni, "-tls1_3", "-alpn", "h2"],
            input=b"", capture_output=True, timeout=15)
        txt = r.stdout.decode(errors="replace")
        check("TLSv1.3" in txt, f"{sni} speaks TLS 1.3", f"{sni} did not negotiate TLS 1.3 - pick another REALITY_SNI")
        check("ALPN protocol: h2" in txt, f"{sni} supports HTTP/2", f"{sni} lacks HTTP/2 - pick another REALITY_SNI")

    print("Listening sockets (on this host):")
    if shutil.which("ss"):
        tcp = subprocess.run(["ss", "-Hltn"], capture_output=True, text=True).stdout
        udp = subprocess.run(["ss", "-Hlun"], capture_output=True, text=True).stdout
        check(re.search(rf":{cfg['REALITY_PORT']}\b", tcp) is not None,
              f"TCP {cfg['REALITY_PORT']} listening", f"nothing on TCP {cfg['REALITY_PORT']} (is ./ctl up running?)")
        if truthy(cfg["HY2_ENABLED"]):
            check(re.search(rf":{cfg['HY2_PORT']}\b", udp) is not None,
                  f"UDP {cfg['HY2_PORT']} listening", f"nothing on UDP {cfg['HY2_PORT']}")
    print()
    print("Router port forwarding can't be verified from inside your network. From a phone on")
    print("mobile data (not your Wi-Fi), import the profile and check the node turns green, or use")
    print(f"an online TCP port checker against {pub or 'your public IP'}:{cfg['REALITY_PORT']}.")
    sys.exit(0 if ok else 1)


COMMANDS = {
    "init": (cmd_init, "create config.env + generate keys (--force to rotate every key)"),
    "render": (cmd_render, "write server + client configs into ./out"),
    "up": (cmd_up, "render configs and start the server (docker compose)"),
    "down": (cmd_down, "stop the server"),
    "restart": (cmd_restart, "re-render and restart (after editing config.env / users)"),
    "logs": (cmd_logs, "follow server logs"),
    "show": (cmd_show, "print client profile paths + share links ([user] [--qr])"),
    "ports": (cmd_ports, "list the router port forwards you need"),
    "user": (cmd_user, "user add NAME | user rm NAME | user list"),
    "doctor": (cmd_doctor, "diagnose common setup problems"),
}


def main(argv: list[str]) -> None:
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__.strip().split("\n\n")[0] + "\n\nCommands:")
        for name, (_, desc) in COMMANDS.items():
            print(f"  {name:<9} {desc}")
        return
    cmd = COMMANDS.get(argv[0])
    if not cmd:
        die(f"unknown command {argv[0]!r} (try ./ctl help)")
    cmd[0](argv[1:])


if __name__ == "__main__":
    main(sys.argv[1:])
