# Home network setup

## 1. Port forwarding

Run `./ctl ports`. On your router (usually http://192.168.1.1 or http://192.168.0.1 →
"Port Forwarding" / "Virtual Server" / "NAT"), forward:

| Protocol | External port | Internal IP | Internal port |
|---|---|---|---|
| TCP | 443 | your server's LAN IP | 443 |
| UDP | 443 | your server's LAN IP | 443 |
| UDP | 20000-40000 (only if `HY2_PORT_HOP_RANGE` set) | server | 20000-40000 |

Give the server a **DHCP reservation** (static LAN IP) so the forward doesn't break.

Something already on 443 (a web server, Plex, Nginx Proxy Manager...)? Set
`REALITY_PORT=8443` and `HY2_PORT=8443` (or any free port) and forward that instead.
REALITY is fine on non-443 ports, though 443 looks most natural.

Host firewall (`ufw`, `firewalld`) must allow the same ports:

```bash
sudo ufw allow 443/tcp && sudo ufw allow 443/udp
# with port hopping:
sudo ufw allow 20000:40000/udp
```

## 2. Check you're not behind CGNAT

Compare the **WAN IP shown in your router's status page** with `curl -4 ifconfig.me`.
If they differ, or the router's WAN IP starts with `100.64`–`100.127`, your ISP uses
carrier-grade NAT and nothing from outside can reach you. Options:

* Ask your ISP for a public IPv4 address. Often free; some charge a small fee.
* Use the [Cloudflare tunnel](CLOUDFLARE.md), which needs no inbound ports.
* Starlink and many 5G home internet providers (T-Mobile, Verizon) are CGNAT.

## 3. Dynamic IP

Residential IPs usually stay the same for weeks or months, but they can change. Options:

* Do nothing. If it stops working, run `./ctl doctor`. It tells you if your IP changed.
  Then `./ctl restart` and re-import the profile.
* **Recommended:** buy a cheap domain (Cloudflare Registrar, Porkbun, ~$10/yr) and
  point `home.yourdomain.com` at your IP with a DDNS updater (e.g.
  [favonia/cloudflare-ddns](https://github.com/favonia/cloudflare-ddns), or your router's
  built-in DDNS). Set `SERVER_ADDRESS=home.yourdomain.com`. The same domain also
  serves the Cloudflare tunnel.
* Avoid free DDNS domains (duckdns.org, no-ip): many are DNS-poisoned or blocked in China.
  Use a DNS-only (grey-cloud) record for the home hostname, not proxied (orange).

## 4. Upload speed

Your browsing speed in China is limited by your home **upload** speed. Cable plans
often have only 10–35 Mbps up, which is fine for browsing and 1080p video. Fiber is ideal.

## 5. Surviving reboots

The containers restart automatically (`restart: unless-stopped`) as long as Docker
starts at boot (`sudo systemctl enable docker`). Port-hopping iptables rules are **not**
persistent. If you use port hopping, add `@reboot cd /path/to/homeproxy && ./ctl up` to
root's crontab (`sudo crontab -e`).
