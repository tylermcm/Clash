#!/usr/bin/env bash
# Checks how ./ctl drives the tailscale CLI, using a stateful fake `tailscale`.
set -euo pipefail
cd "$(dirname "$0")/.."
T=$PWD/tests/.tmp/funnel; rm -rf "$T"; mkdir -p "$T/bin"
export CTL_CONFIG=$T/config.env CTL_STATE=$T/state CTL_OUT=$T/out CTL_QUIET_ENV=1
cat > "$T/bin/tailscale" <<'FAKE'
#!/bin/sh
# state file: lines "PUBLICPORT LOCALPORT"
echo "${FAKE_AS_ROOT:+[root] }$*" >> "$FAKE_LOG"; S=$FAKE_STATE; touch "$S"
if [ -n "${FAKE_REQUIRE_ROOT:-}" ] && [ -z "${FAKE_AS_ROOT:-}" ] && [ "$1" = funnel ] && [ "$2" != status ]; then
  printf "sending serve config: Access denied: serve config denied\n\nUse 'sudo tailscale %s'.\nTo not require root, use 'sudo tailscale set --operator=\$USER' once.\n" "$*" >&2; exit 1
fi
if [ -n "${FAKE_NOT_ENABLED:-}" ] && [ "$1 $2" = "funnel --bg" ]; then
  printf '\nFunnel is not enabled on your tailnet.\nTo enable, visit:\n\n         https://login.tailscale.com/f/funnel?node=abc\n\n'; exit 0
fi
case "$*" in
  "status --json") echo '{"Self":{"DNSName":"homebox.tail1234.ts.net."}}' ;;
  "funnel status")
    while read -r p l; do
      [ "$p" = 443 ] && h="https://homebox.tail1234.ts.net" || h="https://homebox.tail1234.ts.net:$p"
      printf '%s (Funnel on)\n|-- / proxy http://127.0.0.1:%s\n\n' "$h" "$l"
    done < "$S" ;;
  "funnel --bg --yes --https="*)
    p=${4#--https=}; l=${5##*:}; grep -v "^$p " "$S" > "$S.n" || true; echo "$p $l" >> "$S.n"; mv "$S.n" "$S" ;;
  "funnel --https="*" off")
    p=${2#--https=}; grep -v "^$p " "$S" > "$S.n" || true; mv "$S.n" "$S" ;;
esac
FAKE
chmod +x "$T/bin/tailscale"
printf '#!/bin/sh\nFAKE_AS_ROOT=1 exec "$@"\n' > "$T/bin/sudo"; chmod +x "$T/bin/sudo"
export PATH=$T/bin:$PATH FAKE_LOG=$T/calls.log FAKE_STATE=$T/funnel.state
fail() { echo "FAIL: $*"; echo "--- calls"; cat "$T/calls.log" 2>/dev/null; echo "--- state"; cat "$FAKE_STATE" 2>/dev/null; exit 1; }
call() { python3 -I - "$PWD/ctl" "$1" <<'PY'
import importlib.machinery as m, sys
c = m.SourceFileLoader("ctl", sys.argv[1]).load_module()
c.funnel(c.load_config(), sys.argv[2] == "on")
PY
}
./ctl init >/dev/null
sed -i 's/^DIRECT_NODES=.*/DIRECT_NODES=false/; s/^TS_FUNNEL=.*/TS_FUNNEL=true/' "$CTL_CONFIG"
./ctl render >/dev/null
grep -q '"homebox.tail1234.ts.net"' "$CTL_OUT/clients/me/clash.yaml" || fail "hostname not auto-detected"
grep -A3 'name: "Tailscale-Funnel"' "$CTL_OUT/clients/me/clash.yaml" | grep -q 'port: 10000' || fail "Funnel node not on port 10000"
grep -q 'Home-REALITY' "$CTL_OUT/clients/me/clash.yaml" && fail "direct nodes present in tunnel-only mode"

# migration from the old layout (proxy on 443) + an unrelated mapping that must survive
printf '443 10080\n8443 10081\n10000 3000\n' > "$FAKE_STATE"
out=$(call on 2>&1) && fail "should refuse to take port 10000 from another service"
echo "$out" | grep -q "already used" || fail "no clear message for a foreign mapping: $out"
printf '443 10080\n8443 10081\n' > "$FAKE_STATE"
call on >/dev/null 2>&1 || fail "publish failed"
[ "$(sort "$FAKE_STATE" | tr '\n' ' ')" = "10000 10080 8443 10081 " ] || fail "migration result wrong: $(cat "$FAKE_STATE")"
call on >/dev/null 2>&1; [ "$(grep -c -- '--bg' "$T/calls.log")" = 1 ] || fail "re-publishing when already published"
./ctl doctor 2>/dev/null | sed -n '/Tailscale Funnel/,/Running/p' | grep -q FAIL && fail "doctor flags a healthy Funnel"
printf '9999 5000\n' >> "$FAKE_STATE"
call off >/dev/null 2>&1
[ "$(cat "$FAKE_STATE")" = "9999 5000" ] || fail "off removed the wrong mappings: $(cat "$FAKE_STATE")"
echo "ok  Funnel: migrates 443 -> 10000, keeps other services, idempotent, clean withdraw"

: > "$FAKE_STATE"
out=$(FAKE_NOT_ENABLED=1 call on 2>&1 || true)
echo "$out" | grep -q "https://login.tailscale.com/f/funnel" || fail "enable link not shown: $out"
echo "$out" | grep -q "did not publish" || fail "unpublished Funnel not detected"
echo "ok  Funnel: first-time enable link is shown and a missing publish is reported"
if [ "$(id -u)" != 0 ]; then
  printf '443 10080\n8443 10081\n' > "$FAKE_STATE"; : > "$T/calls.log"
  out=$(FAKE_REQUIRE_ROOT=1 call on 2>&1) || fail "publish with root-only tailscale failed: $out"
  [ "$(sort "$FAKE_STATE" | tr '\n' ' ')" = "10000 10080 8443 10081 " ] || fail "sudo migration wrong: $(cat "$FAKE_STATE")"
  grep -q '^\[root\] funnel --https=443 off' "$T/calls.log" || fail "off not retried with sudo"
  grep -q '^\[root\] funnel --bg --yes --https=10000' "$T/calls.log" || fail "publish not retried with sudo"
  echo "$out" | grep -q "Access denied" && fail "raw access-denied noise shown to the user: $out"
  echo "ok  Funnel: falls back to sudo when tailscale denies an unprivileged change"
else
  echo "skip sudo-fallback check (run as a non-root user to include it)"
fi
: # end is shown and a missing publish is reported"
