# Optional: Tailscale Funnel fallback (free, no domain needed)

Already running Tailscale on the server? **Funnel** can publish the proxy to the public
internet at `https://<machine>.<tailnet>.ts.net` through Tailscale's relay servers. Like
the Cloudflare tunnel it needs no inbound connections, so it works **behind CGNAT**. Unlike
Cloudflare it needs no domain, and TLS is terminated on *your* machine, so the relay can't
see inside.

**Why not just use the Tailscale IP (100.x.y.z)?** It's only reachable from devices
logged into your tailnet. Running the Tailscale app itself in China means plain WireGuard,
which the GFW detects and blocks easily: the same spottiness you're escaping. Funnel
instead carries normal-looking HTTPS (VLESS over WebSocket), like the Cloudflare path.

**Know the limits before relying on it:**

* Tailscale says Funnel traffic has **"non-configurable bandwidth limits"** and doesn't
  publish them. In one real test from mainland China (December 2026) Funnel delivered
  **~40 Mbps** on fast.com, enough for HD YouTube. Your result depends on your carrier,
  the time of day and your home upload speed, so measure it.
* `*.ts.net` was reachable from China in that test, but it's one domain shared by every
  Tailscale user, so if the GFW ever minds it, it goes all at once. Keep a second path
  (IPv6 direct nodes or Cloudflare) so a block doesn't cut you off.
* Funnel takes ports **443** (proxy) and **8443** (subscriptions) of your machine's
  `ts.net` name. If you already `tailscale serve`/`funnel` something on those, it gets
  replaced.

It's a perfectly usable main path behind CGNAT, as long as you also have a second one. If
you have several, keep them all: `Auto` uses whichever is up.

## Setup

1. On the server, `tailscale version` should be ≥ 1.52, and the server must be logged
   into your tailnet.
2. In `config.env`:
   ```
   TS_FUNNEL=true
   DIRECT_NODES=false   # while behind CGNAT with no usable IPv6
   ```
3. `./ctl restart`. ctl runs:
   ```
   tailscale funnel --bg --yes --https=443  http://127.0.0.1:10080   # the proxy
   tailscale funnel --bg --yes --https=8443 http://127.0.0.1:10081   # subscriptions
   ```
   The first time, Tailscale may print a link to **allow Funnel** for your tailnet
   (it enables MagicDNS/HTTPS certificates and adds the `funnel` attribute to your
   access-control policy). Open it, approve it, and run `./ctl restart` again. If
   `tailscale` needs root on your system, either run `sudo tailscale set --operator=$USER`
   once, or ctl will retry with sudo.
4. `./ctl doctor` checks that both mappings exist and that Funnel is on.
5. DNS for the new name can take ~10 minutes to appear. Then `./ctl show` lists a
   `Tailscale-Funnel` node and a `https://<machine>.<tailnet>.ts.net:8443/<secret>/clash.yaml`
   subscription URL that works without your proxy running, like the Cloudflare one.

`./ctl down` withdraws both mappings (`tailscale funnel --https=443 off`, same for 8443).
Other serve/funnel settings are left alone.

## Tailscale is still useful for management

While you're *outside* China, or for someone at home, plain Tailscale is the easiest way
into the server (`ssh you@<machine>`). From inside China, reach it through your proxy
instead ([MANAGING.md](MANAGING.md)). `server.home.arpa` works over the Funnel node too.
