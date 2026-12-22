# Troubleshooting

Start with `./ctl doctor` and `./ctl logs` on the server.

## Diagnosing from China

| US-side port checker on `ip:443` | [itdog.cn tcping](https://www.itdog.cn/tcping/) from China | Node in the app | Meaning → fix |
|---|---|---|---|
| closed | closed | dead | Server or port forward problem: check `docker ps`, router, CGNAT |
| open | **closed (most nodes)** | dead | **Your IP is blocked**: use the Cloudflare node; get a new IP from your ISP (with DDNS, profiles keep working) |
| open | open | REALITY dead, Hysteria2 works | REALITY target or fingerprint flagged: change `REALITY_SNI` |
| open | open | Hysteria2 dead, REALITY works | UDP throttled: `HY2_PORT_HOP_RANGE`, `HY2_OBFS=true` |
| open | open | everything slow in the evening | Normal China→US peak congestion. Use Hysteria2 with `HY2_UP_MBPS` set |

Test on both home broadband and mobile data. China Telecom, Unicom and Mobile behave
differently, and a block on one doesn't mean all.

## sing-box keeps restarting ("address already in use")

`docker ps` shows `homeproxy-sing-box` as *Restarting*, and `docker logs homeproxy-sing-box`
says `bind: address already in use`. Another program holds one of its ports: TCP
`REALITY_PORT` (443) or UDP `HY2_PORT` (64443).

* Find it: `sudo ss -ltnp 'sport = :443'` and `sudo ss -lunp 'sport = :64443'`.
* **tailscaled** listed: a `tailscale serve`/`funnel` on 443. Use `TS_FUNNEL_PORT=10000`
  (the default), and `./ctl restart` removes the old mapping.
* Anything else (nginx, Caddy, a NAS UI): stop it, or move `REALITY_PORT` to another port.

`./ctl up` / `restart` now check that sing-box stays up and show its log if it doesn't.

## Nothing connects

1. `docker ps` should show `homeproxy-sing-box`.
2. Test from a phone on mobile data, not your home Wi-Fi. Many routers don't do hairpin
   NAT, so connecting to your own public IP from inside the house fails.
3. Port forward: use an online TCP port checker for your public IP and port 443.
   UDP can't be checked that way; test Hysteria2 with the app itself.
4. CGNAT? See [NETWORK.md](NETWORK.md#2-cgnat-check).
5. IP changed? `./ctl doctor` compares your profiles, DNS and current IP.

## Picking a new REALITY target

* Use a big **foreign** site that is **not blocked** in China, speaks **TLS 1.3 + HTTP/2**,
  and is **not on Cloudflare**.
* Avoid apple, icloud and microsoft (Xray warns these raise block risk) and anything `.cn`.
* The list in `ctl` (`REALITY_TARGETS`) is a starting point. `./ctl doctor` checks
  TLS 1.3, h2 and Cloudflare.
* Check the site isn't blocked from China with an itdog/chinaz website test. Then
  `./ctl restart`, and devices refresh via subscription.

## Connects but slow

* Set `HY2_UP_MBPS` to about 90% of your home upload speed, which is your download speed
  in China. Then select `Home-Hysteria2`. Optionally set `HY2_CLIENT_UP_MBPS` to about
  80% of your upload speed *in China*; never more.
  Brutal mode makes the biggest difference on bad links. Don't overstate the number:
  that causes congestion.
* Your home upload speed is the ceiling.
* REALITY is often better for latency-sensitive browsing, Hysteria2 for video and downloads.

## Chinese apps or sites broke

Keep the client in **Rule** mode. If `GLOBAL` (or the `Proxy` group in Global mode)
points at one of your nodes, Chinese sites fail. The server refuses Chinese destinations
on purpose (`SERVER_BLOCK_CN`).

## The app says the profile is invalid

Update the app. Profiles target a current mihomo core (≥ 1.19.x) / sing-box ≥ 1.14.
