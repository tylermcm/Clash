# Home network setup

## 1. Port forwarding

Run `./ctl ports`. On your router (usually http://192.168.1.1 or http://192.168.0.1, under
"Port Forwarding", "Virtual Server" or "NAT"), forward:

| Protocol | External port | Internal IP | Internal port |
|---|---|---|---|
| TCP | 443 | server's LAN IP | 443 |
| UDP | 64443 | server's LAN IP | 64443 |
| UDP | 60000-65000 (only if `HY2_PORT_HOP_RANGE` is set) | server | same range |

* Give the server a **DHCP reservation**, so its LAN IP never changes.
* Something already on 443 (Nginx Proxy Manager, Plex, a NAS UI)? Set `REALITY_PORT=8443`
  or any free TCP port and forward that instead. 443 looks most natural, but other ports work.
* Host firewall (`ufw`): allow SSH **first** so you don't lock yourself out, then the
  proxy ports:
  ```bash
  sudo ufw allow OpenSSH          # or your custom SSH port - do this BEFORE enabling ufw
  sudo ufw allow 443/tcp && sudo ufw allow 64443/udp
  sudo ufw allow 60000:65000/udp  # only with port hopping
  ```

## 2. CGNAT check

Compare the **WAN IP on your router's status page** with `curl -4 ifconfig.me`. If they
differ, or the router's WAN IP is in `100.64.x.x`–`100.127.x.x`, your ISP uses
carrier-grade NAT and nothing from outside can reach you over IPv4. `./ctl doctor` can't
detect this from inside your network, so check the router. Options:

* Ask your ISP for a public IPv4 address. Often free, sometimes a small fee.
* Use IPv6 (section 4) if your ISP provides it.
* Use the [Cloudflare tunnel](CLOUDFLARE.md), which needs no inbound ports.

Starlink and most 5G home internet (T-Mobile, Verizon) are CGNAT on IPv4.

## 3. Dynamic IP

Residential IPs usually stay the same for weeks or months, but they do change, and you
can't fix it from China if your profiles contain the raw IP. Set up a hostname:

1. Buy a domain on [Cloudflare Registrar](https://www.cloudflare.com/products/registrar/)
   (at-cost, ~$10/yr), or move an existing domain's DNS to Cloudflare (free plan).
2. Create an API token: Cloudflare dashboard → My Profile → API Tokens → Create Token →
   "Edit zone DNS" template → limit it to your zone.
3. In `config.env`:
   ```
   SERVER_ADDRESS=home.yourdomain.com
   DDNS_CF_API_TOKEN=<token>
   ```
4. `./ctl restart`. The `homeproxy-ddns` container creates and updates the record. It's
   **DNS only** (grey cloud), never proxied, and IPv4 only. Check with `./ctl doctor`.

Your router's built-in DDNS works too, if it supports your provider. Avoid free
dynamic-DNS domains (duckdns.org, no-ip): many are DNS-poisoned or blocked in China.

## 4. IPv6 (optional)

Many US ISPs give every device a public IPv6 address, and Chinese mobile networks have
good IPv6. Check with `curl -6 ifconfig.me` on the server. To use it:

* Your router's **IPv6 firewall** must allow inbound TCP 443 and UDP 64443 to the server's
  IPv6 address. That is a separate setting from IPv4 port forwarding.
* Set `SERVER_ADDRESS` to that IPv6 address, or to a hostname with an AAAA record. Profiles
  enable IPv6 automatically for IPv6 literals. The built-in DDNS only updates IPv4 (A)
  records, so for an AAAA hostname use your router's DDNS. Many home IPv6 prefixes change
  over time too.
* Note: if your server has public IPv6 and the router allows it, the proxy is reachable on
  IPv6 even without any port forward. That's harmless, since it requires your keys, but
  worth knowing.

## 5. Upload speed

Your speed in China is capped by your home **upload** speed. Cable plans often have
only 10–35 Mbps up, which is fine for browsing and 1080p video. Fiber is ideal. Set
`HY2_UP_MBPS` to about 90% of your measured upload to enable Hysteria2's Brutal mode.

## 6. Surviving reboots and power cuts

* Containers restart by themselves (`restart: unless-stopped`) once Docker starts at boot:
  `sudo systemctl enable docker`.
* Port-hopping iptables rules are not persistent. Run `sudo ./ctl boot-install` once,
  which installs a small systemd unit that restores them.
* Then reboot once and run `./ctl doctor` to confirm everything came back.
* Set your BIOS to "power on after AC loss" if available, and consider a cheap UPS.
