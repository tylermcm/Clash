# Troubleshooting

Start with `./ctl doctor` and `./ctl logs` on the server.

**Nothing connects (all nodes time out / red)**
1. Is it running? `docker ps` should show `homeproxy-sing-box`.
2. Test from a phone on mobile data, not your home Wi-Fi. Many routers don't
   support hairpin NAT, so connecting to your own public IP from inside fails.
3. Port forward correct? Use an online port checker for TCP 443 on your public IP.
   UDP can't be checked that way; test Hysteria2 with the app itself.
4. CGNAT? See [NETWORK.md](NETWORK.md#2-check-youre-not-behind-cgnat).
5. Did your public IP change? `./ctl doctor` warns about it.

**Works in the US / from mobile data, not from China**
* REALITY dead, Hysteria2 works: the SNI may be flagged. Change `REALITY_SNI`
  (try `www.apple.com`, `www.amazon.com`, `addons.mozilla.org`, `www.nvidia.com`). Check it
  with `./ctl doctor`, then `./ctl restart` and re-import.
* Hysteria2 dead or very slow, REALITY works: UDP is being throttled. Enable
  `HY2_PORT_HOP_RANGE` and/or `HY2_OBFS=true`.
* Both dead: your IP may be blocked. Wait a few hours (blocks around sensitive dates
  are often temporary). Otherwise get a new IP from your ISP, or use the Cloudflare tunnel.
  Using a residential IP that only you use makes this much less likely than with commercial VPNs.

**Connects but slow**
* Use the node that's fastest for you (Hysteria2 is usually best for downloads and
  video, REALITY for latency-sensitive browsing). Pick it in the `Proxy` group.
* Check your home upload speed. That's your ceiling.
* Evening hours (8pm–midnight Beijing time) are congested on China→US links, which
  affects every VPN.

**Chinese apps/sites broke**
Keep the client in **Rule** mode, not Global. Chinese sites should go direct.

**Rule data download fails on first launch**
Switch to Global mode briefly, update the geo data or restart the app, then switch back to Rule.

**"The app says the profile is invalid"**
Your client's core is too old. Update it. The profile targets current mihomo (≥ 1.19).
