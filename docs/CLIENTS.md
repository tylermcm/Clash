# Client apps

Every app below can import `out/clients/<user>/clash.yaml` (Clash/mihomo format) or the
share links in `links.txt` / `./ctl show --qr`. All of them are free unless marked otherwise.

| Platform | Recommended app | Import |
|---|---|---|
| Windows / macOS / Linux | **Clash Verge Rev** (github.com/clash-verge-rev/clash-verge-rev) | Profiles → New → Local → pick `clash.yaml` |
| Windows / macOS / Linux / Android | **FlClash** (github.com/chen08209/FlClash) | Profiles → Add → File |
| Android | **Clash Meta for Android** (github.com/MetaCubeX/ClashMetaForAndroid) | Profile → New → File |
| iPhone / iPad | **Karing** (free, App Store) | import `clash.yaml`, or scan QR links |
| iPhone / iPad | **sing-box** (free, App Store, non-China Apple ID) | import `sing-box.json` as a local profile |
| iPhone / iPad | Shadowrocket / Stash (paid) | scan the QR codes / import `clash.yaml` in Stash |

### Getting the apps while you're in China

* **iPhone:** most proxy apps are removed from the China App Store. Sign the App Store
  (not iCloud) into a US/HK Apple ID: App Store → your avatar → sign out → sign in with the
  other ID. Creating a US Apple ID is free; choose "None" for payment.
* **Android / desktop:** download the APK or installer from the project's GitHub
  *Releases* page. If GitHub is slow, use your current VPN once, or download on your
  computer and transfer it.
* Do it **before** you lose your current working VPN if you can.

### Getting the profile onto your phone

* Easiest: `./ctl show --qr` on the server (over SSH), then scan each QR with the app.
* Or copy `clash.yaml` from the server (`scp`) to your laptop and AirDrop it or send it
  to yourself. Don't send it through WeChat or QQ. Chinese messengers scan files and
  links, and the file contains your keys.

### Recommended settings

* **System proxy** is enough for browsers. Enable **TUN mode** (Clash Verge Rev:
  Settings → TUN; Android/iOS apps use VPN mode automatically) to cover apps that
  ignore the system proxy (games, some chat apps, `git`, etc.).
* Keep the mode on **Rule**. Chinese sites go direct, which is fast and keeps Taobao,
  Alipay and Bilibili working. Everything else goes through your server.
* The `Proxy` group defaults to `Auto` (fallback: REALITY → Hysteria2 → Cloudflare).
  If one protocol is faster for you, pick it manually in the `Proxy` group.
* On first start the app downloads its geo rule data from jsDelivr's China edge
  (`testingcf.jsdelivr.net`). If that fails, switch to Global mode for a minute so the
  download goes through the proxy, then switch back to Rule.
