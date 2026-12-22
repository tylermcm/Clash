# homeproxy: your own China-proof proxy on your US home server

A free, self-hosted replacement for a paid "airport" or VPN subscription. Your home server
in the US runs [sing-box](https://github.com/SagerNet/sing-box). Your devices in China run
a Clash (mihomo) app. There's no third party and no node shared with thousands of
strangers, which is the usual reason commercial VPNs get blocked. You also get a clean
US residential IP.

```
 China                                       │GFW│                         US home
 ┌──────────────┐ 1. VLESS+REALITY  TCP 443   (looks like HTTPS to a big US site) ┌──────────┐
 │ Clash Verge  │ ───────────────────────────────────────────────────────────────▶│          │
 │ FlClash      │ 2. Hysteria2      UDP 64443 (QUIC, fast on lossy links)          │ sing-box │──▶ internet
 │ Karing ...   │ ───────────────────────────────────────────────────────────────▶│ (docker) │
 └──────────────┘ 3. VLESS+WS ─▶ Cloudflare ─▶ tunnel (optional, if 1+2 blocked)  └──────────┘
```

| | What it is | Why it survives the GFW | Weakness |
|---|---|---|---|
| **REALITY** (primary) | VLESS + XTLS-Vision over TLS 1.3, borrowing a real site's TLS handshake | No domain or cert of your own. Probes get the real site's certificate. No TLS-in-TLS pattern. Chrome-identical ClientHello, including post-quantum key exchange | One TCP stream, so it slows down on very lossy evening links |
| **Hysteria2** | QUIC with optional "Brutal" congestion control | Fastest on lossy, high-latency China→US paths once you set your bandwidth. Probes see a normal website. A high port dodges most QUIC inspection | Some Chinese ISPs throttle UDP at times (port hopping and obfs help) |
| **Cloudflare tunnel** (optional) | WebSocket through Cloudflare's CDN | Works even if your home IP is blocked or you're behind CGNAT. Hides your home IP | Slower. Needs a domain (~$10/yr) |
| **Tailscale Funnel** (optional) | the same WebSocket through Tailscale's relays at `*.ts.net` | Free, no domain, works behind CGNAT. ~40 Mbps from China in a real test | Unpublished bandwidth limit; one shared domain, so keep a second path |

Your apps get all of them in an `Auto` group and fall back automatically when one is blocked.

## Behind CGNAT?

Many ISPs (Starlink, 5G home internet and more) share one public IPv4 address between
customers, so nothing can connect *in* to your house. While that's the case:

* **Already have Tailscale on the server?** Turn on **Funnel** with `TS_FUNNEL=true`
  ([docs/TAILSCALE.md](docs/TAILSCALE.md)). It's free, needs no domain, and works today.
  It reached ~40 Mbps from China in a real test.
* **Use the Cloudflare tunnel** ([docs/CLOUDFLARE.md](docs/CLOUDFLARE.md)). It needs a
  domain (~$10/yr) and is faster than Funnel. Both need no inbound connections. Set
  `DIRECT_NODES=false` until CGNAT is gone.
* **Check for IPv6** (`./ctl doctor`). If the server has a public IPv6 address you can use
  the fast direct nodes over IPv6, with `DDNS_IP_VERSION=6`.
* **Ask the ISP for a public IPv4.** When they do it, flip `DIRECT_NODES=true` and
  `./ctl restart`. Devices pick up the new nodes through their subscription.

Details: [docs/NETWORK.md](docs/NETWORK.md#2-cgnat).

## Before you start: the things that strand people abroad

1. **Use a hostname, not your raw home IP.** If your ISP changes your IP while you're in
   China, profiles that contain the IP stop working, and so does SSH to the box. Buy a
   cheap domain on Cloudflare (~$10/yr) and let the built-in DDNS keep `home.yourdomain.com`
   pointed at your house ([docs/NETWORK.md](docs/NETWORK.md#3-dynamic-ip)). The same domain
   enables the Cloudflare fallback.
2. **Have a second way in** before you change anything remotely
   ([docs/MANAGING.md](docs/MANAGING.md)). SSH through your own proxy, the Cloudflare
   tunnel, or your old VPN all work.
3. **Install the client apps before your old VPN dies** ([docs/CLIENTS.md](docs/CLIENTS.md)).

## Quick start (on the home server)

Requirements:

- A Linux box: Debian, Ubuntu, Raspberry Pi OS, Proxmox VM, etc. Docker Desktop on
  Mac/Windows and rootless Docker are not supported, because host networking is required.
- Docker with the compose plugin, Python 3.8+, `openssl`, `git`. Optional: `qrencode`.

```bash
curl -fsSL https://get.docker.com | sh && sudo usermod -aG docker $USER   # then log out/in
sudo apt install -y python3 openssl git qrencode

git clone https://github.com/tylermcm/clash homeproxy && cd homeproxy
./ctl init          # creates config.env (+ picks a REALITY target) and generates all keys
nano config.env     # set SERVER_ADDRESS (+ DDNS_CF_API_TOKEN), USERS, HY2_UP_MBPS ...
./ctl doctor        # sanity checks
./ctl up            # starts everything in docker
./ctl ports         # what to forward on your router
./ctl show --qr     # per-device profiles, subscription URLs, QR codes
```

Then:

1. **Forward the ports** listed by `./ctl ports` on your router: TCP 443 and UDP 64443 by
   default. See [docs/NETWORK.md](docs/NETWORK.md).
2. **Import the profile** on each device ([docs/CLIENTS.md](docs/CLIENTS.md)), then add its
   subscription URL so future changes arrive on their own.
3. **Test from outside your house.** A phone on mobile data works, not your home Wi-Fi.
   From China, [itdog.cn/tcping](https://www.itdog.cn/tcping/) shows whether Chinese
   networks can reach your port. See [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).
4. If you use port hopping: `sudo ./ctl boot-install`. Then reboot once and run
   `./ctl doctor`, while you're still near the machine if possible.

## Day-to-day

| Command | |
|---|---|
| `./ctl user add ipad` / `./ctl user rm ipad` | one set of credentials per device; `rm` revokes keys and subscription (then `./ctl restart`) |
| `./ctl restart` | after editing `config.env` |
| `./ctl update` | `git pull`, new images, restart |
| `./ctl show [user] [--qr]` | profile paths, subscription URLs, share links |
| `./ctl doctor` | checks IP/DNS drift, REALITY target, docker, ports |
| `./ctl logs` | live server log |
| `./ctl init --force` | rotate **all** keys. Every device needs the new profile. Make sure you have a second way in first |
| `./ctl down` | stop |

**Back up** `config.env` and `state/`. They hold your keys and tokens. With them, a
fresh clone on a new machine plus `./ctl up` restores everything, and existing profiles
keep working if the address is unchanged. `out/` is regenerated. The docker volume only
holds a cache. All three are git-ignored, so never commit them.

## If it gets blocked

Short version. [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) explains how to tell
which of these you're facing.

1. Only REALITY is dead: change `REALITY_SNI` to another entry from the list in `ctl`
   (`./ctl doctor` checks it), then `./ctl restart`. Devices refresh via subscription.
2. Only Hysteria2 is dead or slow: set `HY2_PORT_HOP_RANGE=60000-65000` and/or `HY2_OBFS=true`.
3. Your IP is blocked (itdog shows it unreachable from China): use the Cloudflare node,
   and get a new IP. With DDNS, profiles keep working.

## Security model

- Every device has its own UUID and password. Removing a user revokes them on the next restart.
- The server refuses to proxy into your home LAN, to itself (any of its addresses), or
  into China.
  - The exceptions are `SERVER_SELF_PORTS` (default SSH) and the subscription server's
    `SUB_PORT`. Both are reachable only as `server.home.arpa` through the proxy.
  - Known limitation: these checks apply to TCP connections and to the first destination
    of each UDP session. Someone holding a valid key could reuse a UDP session to reach
    LAN addresses. Keys only live on your own devices, so revoke any device you lose.
- The generated profile gives mihomo's local control API a per-device secret. GUI apps
  replace that with their own settings. In Clash Verge Rev, set a strong secret under
  Settings → External Controller, since the default is a well-known value.
- The subscription server only listens on localhost.

## Tests

`tests/e2e.sh` runs a real sing-box server and real mihomo and sing-box clients on one
machine. It checks:

- REALITY and Hysteria2 carry both TCP and UDP traffic
- unknown and revoked users are rejected
- an active prober only ever sees the impersonated site's certificate
- LAN and self-protection
- the subscription server
- the control-API secret
- a control run: nothing gets through with the server down

```bash
SINGBOX=/path/to/sing-box MIHOMO=/path/to/mihomo tests/e2e.sh
HY2_OBFS=true HY2_UP_MBPS=50 SINGBOX=... MIHOMO=... tests/e2e.sh
```

## Legal note

Using unapproved circumvention tools in mainland China is a legal grey area. Enforcement
against individuals using them for personal browsing is rare but not zero. Keep this for
yourself and your family. Don't resell or widely share access, which also gets IPs noticed.
