# Client apps

*Last checked: December 2026.*

Every app below imports `out/clients/<user>/clash.yaml` or its subscription URL. The
sing-box apps use `sing-box.json`. All are free unless marked otherwise.

| Platform | App | Import |
|---|---|---|
| Windows / macOS / Linux | **Clash Verge Rev**: github.com/clash-verge-rev/clash-verge-rev | Profiles → New → Local file, or paste the subscription URL |
| Windows / macOS / Linux / Android | **FlClash**: github.com/chen08209/FlClash | Profiles → Add → File / URL |
| Android | **Clash Meta for Android**: github.com/MetaCubeX/ClashMetaForAndroid | Profile → New → File / URL |
| iPhone / iPad | **Karing** (App Store, `apps.apple.com/app/id6472431552`) | import `clash.yaml` or the subscription URL |
| iPhone / iPad | **sing-box MT**: the official sing-box app. Install it from the link on sing-box.sagernet.org → Clients → Apple, **not** by searching, because look-alikes such as "sing-box VT" exist | import `sing-box.json` |
| iPhone / iPad | Stash (paid, `apps.apple.com/app/id1596063349`) or Shadowrocket (paid) | `clash.yaml` in Stash; QR codes in Shadowrocket |

The profiles target a current mihomo core (≥ 1.19) and sing-box ≥ 1.14. If an app
says the profile is invalid, update the app.

## Getting the apps while you're in China

* **iPhone:** proxy apps are not in the China App Store. In the App Store app (not
  iCloud), tap your avatar, sign out, and sign in with a US Apple ID. Creating one is
  free; choose "None" for payment.
* **Android / desktop:** download from the project's GitHub *Releases* page. If GitHub
  is slow, use your current VPN once, or download on another machine and transfer it.
* Do this while your old VPN still works.

## First import

* Easiest: run `./ctl show --qr` on the server over SSH and scan the codes, or copy
  `clash.yaml` to your laptop (`scp`) and AirDrop it to your phone.
* Don't send profiles through WeChat or QQ. Chinese messengers scan files and links,
  and the file contains your keys.

## Subscriptions

With a subscription, future changes (new SNI, ports, keys, IP) reach your devices
without re-copying files. `./ctl show` prints one URL per device. Treat it like a
password. `./ctl user rm` revokes it.

* `http://server.home.arpa:10081/<secret>/clash.yaml` works only *through your proxy*.
  Add it as a second, remote profile **while the file-imported profile is connected**,
  and turn on "update through proxy" for it. In Clash Verge Rev that's the "Use Clash
  proxy" toggle on the profile; FlClash and CMFA update through the running proxy by
  default. Then switch to the remote profile.
* `https://<SUB_HOSTNAME>/<secret>/clash.yaml`: if you set up the Cloudflare tunnel, add
  a second route for this (see [CLOUDFLARE.md](CLOUDFLARE.md)). It keeps working even
  when your home proxy doesn't. Note that Cloudflare can see the profile in transit.

Update order when you change things on the server: make sure every device has refreshed
its subscription first, or has the Cloudflare route. Then restart. Profiles that point at
the old settings can't fetch the new ones through a server that no longer accepts them.

## Recommended settings

* **System proxy** is enough for browsers. Turn on **TUN mode** to cover apps that ignore
  it (games, some chat apps, `git`). In Clash Verge Rev that's Settings → TUN. Mobile apps
  use VPN mode, which is TUN.
* Keep the mode on **Rule**. Chinese sites go direct, which is fast and keeps Taobao,
  Alipay and Bilibili working. Everything else goes through your server.
  * In **Global** mode everything uses the `GLOBAL` group, which defaults to DIRECT, so
    blocked sites stop working.
  * If you set `GLOBAL` to `Proxy`, Chinese sites fail instead, because the server refuses
    to connect back into China.
* The `Proxy` group defaults to `Auto`.
  * In Clash apps, `Auto` uses REALITY while it's healthy, then Hysteria2, then Cloudflare.
  * The sing-box profile instead picks whichever is fastest.
  * Either way, you can pin one node in the `Proxy` group.
* On first start, Clash apps download the rule lists through your server. Until they
  arrive (a few seconds), everything goes through the proxy.
* The sing-box app downloads them directly from jsDelivr's China edge, and must succeed
  once before it starts.
* Keep your phone's clock on automatic. REALITY rejects clocks more than 2 minutes off.
