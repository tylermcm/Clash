#!/usr/bin/env bash
# Checks how ./ctl drives the tailscale CLI, using a fake `tailscale` that records its calls.
set -euo pipefail
cd "$(dirname "$0")/.."
T=$PWD/tests/.tmp/funnel; rm -rf "$T"; mkdir -p "$T/bin"
export CTL_CONFIG=$T/config.env CTL_STATE=$T/state CTL_OUT=$T/out CTL_QUIET_ENV=1
cat > "$T/bin/tailscale" <<'FAKE'
#!/bin/sh
echo "$*" >> "$FAKE_LOG"
if [ -n "${FAKE_NOT_ENABLED:-}" ]; then
  case "$1 $2" in
    "status --json") echo '{"Self":{"DNSName":"homebox.tail1234.ts.net."}}' ;;
    "funnel status") echo "No serve config" ;;
    *) printf '\nFunnel is not enabled on your tailnet.\nTo enable, visit:\n\n         https://login.tailscale.com/f/funnel?node=abc\n\n' ;;
  esac
  exit 0
fi
case "$1 $2" in
  "status --json") echo '{"Self":{"DNSName":"homebox.tail1234.ts.net."}}' ;;
  "funnel status") printf 'https://homebox.tail1234.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:10080\n\nhttps://homebox.tail1234.ts.net:8443 (Funnel on)\n|-- / proxy http://127.0.0.1:10081\n' ;;
esac
FAKE
chmod +x "$T/bin/tailscale"; export PATH=$T/bin:$PATH FAKE_LOG=$T/calls.log
fail() { echo "FAIL: $*"; cat "$T/calls.log" 2>/dev/null; exit 1; }
./ctl init >/dev/null
printf 'DIRECT_NODES=false\nTS_FUNNEL=true\n' >> "$CTL_CONFIG"
sed -i '/^DIRECT_NODES=true/d;/^TS_FUNNEL=false/d' "$CTL_CONFIG"
./ctl render >/dev/null
grep -q '"homebox.tail1234.ts.net"' "$CTL_OUT/clients/me/clash.yaml" || fail "hostname not auto-detected from tailscale status"
grep -q 'Home-REALITY' "$CTL_OUT/clients/me/clash.yaml" && fail "direct nodes present in tunnel-only mode"
python3 -I - "$PWD/ctl" <<'PY' || fail "funnel() calls"
import importlib.machinery as m, os, sys
c = m.SourceFileLoader("ctl", sys.argv[1]).load_module()
cfg = c.load_config()
c.funnel(cfg, True); c.funnel(cfg, False)
calls = open(os.environ["FAKE_LOG"]).read().splitlines()
want = ["funnel status", "funnel --https=443 off", "funnel --https=8443 off"]
missing = [w for w in want if w not in calls]
assert not missing, missing
PY
./ctl doctor 2>/dev/null | grep -E 'Funnel|published' | grep -q 'FAIL' && fail "doctor flags a healthy Funnel"
out=$(FAKE_NOT_ENABLED=1 python3 -I - "$PWD/ctl" 2>&1 <<'PY' || true
import importlib.machinery as m, sys
c = m.SourceFileLoader("ctl", sys.argv[1]).load_module()
c.funnel(c.load_config(), True)
PY
)
echo "$out" | grep -q "https://login.tailscale.com/f/funnel" || fail "enable link not shown when Funnel isn't enabled: $out"
echo "$out" | grep -q "did not publish" || fail "unpublished Funnel not detected"
grep -q -- "funnel --bg --yes --https=443 http://127.0.0.1:10080" "$T/calls.log" || fail "publish command not run"
echo "ok  ctl drives tailscale funnel correctly (publish, withdraw, auto hostname, doctor)"
