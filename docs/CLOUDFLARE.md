# Optional: Cloudflare Tunnel fallback (+ subscription + SSH)

Use this if you're behind CGNAT, your ISP blocks inbound ports, or China blocks your home
IP. Traffic goes China → Cloudflare edge → tunnel → your server, so your home IP never
appears and no ports need forwarding. It's slower than the direct protocols, so it's the
fallback.

You need a free Cloudflare account and a domain whose DNS is on Cloudflare.

*Cloudflare renames its menus often. What matters is the tunnel token plus "hostname →
http://localhost:PORT" routes.*

1. Cloudflare dashboard → **Networking → Tunnels → Create a tunnel**. Name it `homeproxy`.
   On the install page pick **Docker** and copy the long `eyJ...` string after `--token`.
   Don't run the command. Skip the "waiting for connector" step.
2. Open the tunnel → **Routes → Add route → Published application**:
   * Subdomain `cdn` (pick something boring), your domain, Service URL
     `http://localhost:10080` (= `CF_LOCAL_PORT`).
   * Optional, a second route: subdomain `sub`, Service URL `http://localhost:10081`
     (= `SUB_PORT`). This serves your subscription URLs over Cloudflare.
   * Optional, a third route for SSH: subdomain `ssh`, Service URL `ssh://localhost:22`.
     See [MANAGING.md](MANAGING.md).
3. In `config.env`:
   ```
   CF_HOSTNAME=cdn.yourdomain.com
   CF_TUNNEL_TOKEN=eyJhIjoi...
   SUB_HOSTNAME=sub.yourdomain.com     # if you added the sub route
   ```
4. `./ctl restart`. A new node, `Cloudflare-WS`, appears in profiles.

Notes:

* WebSockets are on by default on Cloudflare (Network settings). Leave them on.
* **Speed from China** depends heavily on which Cloudflare IP you land on. Chinese users
  often pick a "preferred IP" (优选IP) that's fast on their carrier. Set it as
  `CF_CONNECT_ADDRESS=` (an IP or hostname). SNI and Host stay `CF_HOSTNAME`.
* Cloudflare terminates TLS, so it can see the inner traffic metadata and your
  subscription contents. Almost everything you browse is HTTPS inside anyway.
* Cloudflare's terms frown on using the free plan mainly as a bulk proxy. That's one more
  reason to treat this as the fallback, not the main path.
