# Managing the server from China

Every fix (new SNI, ports, keys) needs a shell on the server. Set up at least **two** of
these before you leave, or while things still work.

### 1. SSH through your own proxy (built in)

The server lets proxy users reach its own ports listed in `SERVER_SELF_PORTS` (default
`22`) as `server.home.arpa`. That works even when SSH to your home IP is blocked or not
forwarded. With the Clash app running on your laptop, use the app's local proxy port:

* **Clash Verge Rev: 7897** by default (it ignores the profile's port; see Settings → Port Config)
* FlClash, Clash Meta for Android, plain mihomo with the generated profile: **7890**

The examples use 7897; change it to match your app.

```bash
# macOS / Linux (OpenBSD netcat; on Linux: apt install netcat-openbsd)
ssh -o ProxyCommand='nc -X 5 -x 127.0.0.1:7897 %h %p' you@server.home.arpa
```

Put it in `~/.ssh/config` to make it permanent:

```
Host home
  HostName server.home.arpa
  User you
  ProxyCommand nc -X 5 -x 127.0.0.1:7897 %h %p
```

On Windows, use the OpenSSH that ships with Windows plus `ncat` from Nmap
(`ProxyCommand ncat --proxy 127.0.0.1:7897 --proxy-type socks5 %h %p`), or use Termius or
PuTTY with a SOCKS5 proxy of 127.0.0.1:7897.

Caveat: this path goes through the proxy you might be about to change. Before you rotate
keys or change the SNI or ports, make sure a second path works.

### 2. SSH over the Cloudflare tunnel (independent)

Add a route `ssh.yourdomain.com → ssh://localhost:22` to your tunnel
([CLOUDFLARE.md](CLOUDFLARE.md)). On your laptop, install `cloudflared`, then:

```
Host home-cf
  HostName ssh.yourdomain.com
  ProxyCommand cloudflared access ssh --hostname %h
```

Protect it with Cloudflare Access (Zero Trust → Access → Applications) using email
one-time PINs, so only you can reach it.

> **Behind CGNAT** there is no direct SSH, so use #1 and #2. Both work through the
> Cloudflare tunnel: `server.home.arpa` is reachable over the `Cloudflare-WS` node as well.

### 3. Direct SSH

If you forward SSH from your router, use a non-standard external port, **key-only** auth
(`PasswordAuthentication no` in `/etc/ssh/sshd_config`), and fail2ban or crowdsec.
Direct SSH to a US IP from China usually works, if slowly.

### Safe change procedure

1. Confirm a second path works, e.g. SSH over Cloudflare, or Hysteria2 while you change REALITY.
2. Change `config.env`, then `./ctl render`.
3. Let every device refresh its subscription, or have the Cloudflare subscription route ready.
4. `./ctl restart`, then check from a device.

`./ctl init --force` (rotate all keys) cuts off every device at once. Only do it with the
Cloudflare subscription route or a non-proxy SSH path working.
