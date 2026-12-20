# homeproxy — your own China-proof proxy, on your own US home server

A free, self-hosted replacement for a paid "airport" / VPN subscription. Your home server
in the US runs [sing-box](https://github.com/SagerNet/sing-box); your devices in China run
any Clash (mihomo) app. There's no third party in the middle and nothing shared with
thousands of other users, which is the usual reason commercial nodes get blocked.

```
 China                                   │GFW│                       US home
 ┌──────────────┐  1. VLESS+REALITY TCP 443 (looks like https to microsoft.com) ┌──────────┐
 │ Clash Verge  │ ─────────────────────────────────────────────────────────────▶│          │
 │ FlClash      │  2. Hysteria2  UDP 443 (QUIC, fast on bad links)              │ sing-box │──▶ internet
 │ Karing ...   │ ─────────────────────────────────────────────────────────────▶│ (docker) │
 └──────────────┘  3. VLESS+WS ─▶ Cloudflare ─▶ tunnel (optional, if 1+2 fail)   └──────────┘
```

Why these three:

| | What it is | Why it survives the GFW | Weakness |
|---|---|---|---|
| **REALITY** (primary) | VLESS + XTLS-Vision over TLS 1.3, borrowing a real site's TLS handshake | No cert or domain of your own. Probes get the *real* microsoft.com cert back. No TLS-in-TLS signature | Single TCP stream, so it slows down on very lossy links |
| **Hysteria2** | QUIC with aggressive congestion control | Very fast on lossy, high-latency China→US paths. Unauthenticated probes see a normal website | Some Chinese ISPs throttle or block UDP at times (port hopping and obfs help) |
| **Cloudflare tunnel** (optional) | WebSocket through Cloudflare's CDN | Works even if your home IP is blocked or you're behind CGNAT. Hides your home IP | Slower. Needs a domain (~$10/yr) |

The client profile includes all of them in an `Auto` fallback group, so if one gets
blocked your apps switch to the next without you doing anything.

## Quick start (on the home server)

Requirements: Linux (or anything that runs Docker), Docker with the compose plugin,
Python 3.8+, `openssl`. Works on a Raspberry Pi, NAS, mini PC, etc.

```bash
git clone https://github.com/tylermcm/clash homeproxy && cd homeproxy
./ctl init          # creates config.env + generates all keys into ./state
nano config.env     # optional: set SERVER_ADDRESS, USERS, ...
./ctl doctor        # sanity checks (REALITY target, public IP, CGNAT)
./ctl up            # starts sing-box in docker
./ctl ports         # what to forward on your router
./ctl show --qr     # share links + QR codes; profiles in out/clients/<user>/
```

Then:

1. **Forward ports** on your home router to the server: TCP 443 and UDP 443
   ([docs/NETWORK.md](docs/NETWORK.md)). If port 443 is taken or blocked by your ISP,
   pick another port (e.g. 8443) in `config.env`.
2. **Get the profile onto your devices.** Copy `out/clients/<user>/clash.yaml` and
   import it as a local profile, or scan the QR codes. See [docs/CLIENTS.md](docs/CLIENTS.md)
   for which app to use on iPhone/Android/Windows/Mac and how to install it from inside China.
3. **Test from outside your house first.** Use a phone on mobile data, not your home
   Wi-Fi. If it doesn't connect, see [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

Already in China and setting this up remotely? SSH to your home server from China usually
works, even if slowly. Set everything up through your current VPN while it still works.

## Day-to-day

| Command | |
|---|---|
| `./ctl user add ipad` / `./ctl user rm ipad` | one set of credentials per device, revoke any time (then `./ctl restart`) |
| `./ctl restart` | after editing `config.env` |
| `./ctl logs` | live server log |
| `./ctl show [user] [--qr]` | profile paths + share links |
| `./ctl init --force` | rotate **all** keys (every device needs the new profile) |
| `./ctl down` | stop |

`state/` holds your keys. Back it up. It, `config.env` and `out/` are git-ignored, so
never commit them.

## If it gets blocked

Work down this list ([docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) has more detail):

1. Change `REALITY_SNI` to another big TLS 1.3 site (`./ctl doctor` checks it), then
   `./ctl restart` and re-import the profile.
2. Hysteria2 slow or dead: set `HY2_PORT_HOP_RANGE=20000-40000` and/or `HY2_OBFS=true`.
3. Ports blocked: move `REALITY_PORT` / `HY2_PORT` to something else.
4. Home IP blocked: enable the [Cloudflare tunnel](docs/CLOUDFLARE.md), or get a new IP from
   your ISP (rebooting the modem often does it).

## Tests

`tests/e2e.sh` starts a real sing-box server and real mihomo and sing-box clients on
localhost. It pushes traffic through REALITY and Hysteria2 and checks four things:

- an unknown user is rejected
- nothing gets through with the server down
- an active prober only ever sees the impersonated site's certificate

```bash
SINGBOX=/path/to/sing-box MIHOMO=/path/to/mihomo tests/e2e.sh
HY2_OBFS=true SINGBOX=... MIHOMO=... tests/e2e.sh
```

## Legal note

Using unapproved circumvention tools in mainland China is a legal grey area. Enforcement
against individuals using them for personal browsing is rare but not zero. Keep this for
your own use, and don't resell access or share it widely. Sharing also makes your IP more
likely to be noticed and blocked.
