# Optional: Cloudflare Tunnel fallback

Use this if you're behind CGNAT, your ISP blocks inbound ports, or China starts blocking
your home IP. Traffic goes China → Cloudflare edge → tunnel → your server, so your home
IP never appears and no ports need forwarding. It's slower than the direct protocols
and meant as a fallback.

You need a free Cloudflare account and a domain whose DNS is on Cloudflare.

1. Cloudflare dashboard → **Zero Trust → Networks → Tunnels → Create a tunnel**
   → *Cloudflared* → name it `homeproxy`. Copy the **token** (the long string after
   `--token` in the install command). Don't run their install command.
2. In the tunnel's **Public Hostname** tab add:
   * Subdomain: something boring, e.g. `cdn` → `cdn.yourdomain.com`
   * Service: **HTTP** → `localhost:10080` (= `CF_LOCAL_PORT`)
3. In `config.env`:
   ```
   CF_HOSTNAME=cdn.yourdomain.com
   CF_TUNNEL_TOKEN=eyJhIjoi...
   ```
4. `./ctl restart`, then re-import the profile. A new node `Cloudflare-WS` appears.

Notes:

* Under **SSL/TLS → Edge Certificates**, make sure "Always Use HTTPS" doesn't break
  anything and that **WebSockets** are enabled (Network tab, on by default).
* Cloudflare can see inner traffic metadata (VLESS isn't separately encrypted), but
  almost everything you browse is HTTPS inside it anyway.
* Cloudflare's terms discourage using the free plan mainly as a proxy for non-HTML
  traffic. Light personal use is generally tolerated, but this is one reason it's the
  fallback rather than the main path.
