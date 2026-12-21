#!/usr/bin/env bash
# End-to-end test: real sing-box server + real mihomo and sing-box clients on this machine.
#   SINGBOX=/path/sing-box MIHOMO=/path/mihomo tests/e2e.sh
#   HY2_OBFS=true SINGBOX=... MIHOMO=... tests/e2e.sh
set -euo pipefail
cd "$(dirname "$0")/.."
SINGBOX=${SINGBOX:-sing-box}; MIHOMO=${MIHOMO:-mihomo}
T=$PWD/tests/.tmp/e2e; rm -rf "$T"; mkdir -p "$T"
export CTL_CONFIG=$T/config.env CTL_STATE=$T/state CTL_OUT=$T/out CTL_QUIET_ENV=1
pids=(); cleanup() { kill "${pids[@]}" 2>/dev/null || true; wait 2>/dev/null || true; }; trap cleanup EXIT
fail() { echo "FAIL: $*"; for f in "$T"/*.log; do echo "--- $f"; tail -15 "$f"; done; exit 1; }
pass=0; ok() { echo "ok  $*"; pass=$((pass+1)); }
MIX=27890; CTRL=127.0.0.1:9090
pcurl() { curl -sf --noproxy '' --max-time "${2:-10}" -x "socks5h://127.0.0.1:$MIX" "$1"; }
bg() { "$@" & pids+=($!); }

# Clients send loopback traffic DIRECT, so the destination must be a non-loopback address.
DEST=${DEST_IP:-$( (ip -4 route get 1.1.1.1 2>/dev/null || true) | sed -n 's/.* src \([0-9.]*\).*/\1/p')}
[ -n "$DEST" ] || DEST=$(hostname -I | awk '{print $1}')
[ -n "$DEST" ] || { echo "no non-loopback IPv4 address to test with"; exit 1; }
URL=http://$DEST:28080/

# fake REALITY target (stands in for www.<big-site>.com): TLS 1.3 + h2
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -keyout "$T/t.key" -out "$T/t.crt" -subj /CN=target.example.com 2>/dev/null
bg openssl s_server -accept 127.0.0.1:28443 -cert "$T/t.crt" -key "$T/t.key" -tls1_3 -alpn h2 -www -quiet >"$T/target.log" 2>&1
mkdir -p "$T/www"; echo "hello-through-proxy" > "$T/www/index.html"
bg python3 -m http.server 28080 --bind 0.0.0.0 -d "$T/www" >"$T/www.log" 2>&1
bg python3 tests/udp_echo.py 28053
# a localhost-only service that is NOT in SERVER_SELF_PORTS (must stay unreachable)
mkdir -p "$T/priv"; echo "private-local-service" > "$T/priv/index.html"
bg python3 -m http.server 28084 --bind 127.0.0.1 -d "$T/priv" >"$T/priv.log" 2>&1

cat > "$CTL_CONFIG" <<CFG
SERVER_ADDRESS=127.0.0.1
USERS=alice,bob
REALITY_PORT=24443
REALITY_SNI=localhost
REALITY_HANDSHAKE_PORT=28443
HY2_PORT=24443
HY2_OBFS=${HY2_OBFS:-false}
HY2_MASQUERADE=
HY2_UP_MBPS=${HY2_UP_MBPS:-}
ALLOW_LAN_ACCESS=true
SERVER_SELF_PORTS=28080
SUB_PORT=28082
CF_HOSTNAME=cdn.example.com
CF_TUNNEL_TOKEN=test-token
CF_LOCAL_PORT=28090
TS_FUNNEL=true
TS_FUNNEL_HOSTNAME=homebox.tail1234.ts.net
SERVER_BLOCK_CN=false
CLIENT_MIXED_PORT=$MIX
LOG_LEVEL=info
CFG
chmod 600 "$CTL_CONFIG"
./ctl init >/dev/null
./ctl render --test >/dev/null
bg python3 -I scripts/subserver.py "$CTL_OUT/sub" 127.0.0.1 28082 2>"$T/sub.log"
tok() { python3 -c "import json,sys;print(json.load(open('$CTL_STATE/secrets.json'))['users'][sys.argv[1]]['sub_token'])" "$1"; }
BOBTOK=$(tok bob)
srv=
start_server() {
  "$SINGBOX" check -c "$CTL_OUT/server/config.json" || fail "server config invalid"
  "$SINGBOX" run -c "$CTL_OUT/server/config.json" >>"$T/server.log" 2>&1 & srv=$!; pids+=($srv); sleep 1.5
}
stop_server() { kill "$srv"; wait "$srv" 2>/dev/null || true; }
start_server

# ---------------------------------------------------------------- mihomo client
SECRET=$(sed -n 's/^secret: "\(.*\)"$/\1/p' "$CTL_OUT/clients/alice/clash.yaml")
[ -n "$SECRET" ] || fail "no controller secret in profile"
grep -q 'support-x25519mlkem768: true' "$CTL_OUT/clients/alice/clash.yaml" || fail "ML-KEM not enabled"
bg "$MIHOMO" -f "$CTL_OUT/clients/alice/clash.yaml" -d "$T/mihomo" >"$T/mihomo.log" 2>&1; mh=$!
sleep 2
code=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -X PUT "$CTRL/proxies/Proxy" -d '{"name":"DIRECT"}')
[ "$code" = 401 ] || fail "controller accepted a request without the secret (HTTP $code)"
ok "control API requires the secret"
for node in Home-REALITY Home-Hysteria2; do
  curl -sf --noproxy '*' -H "Authorization: Bearer $SECRET" -X PUT "$CTRL/proxies/Proxy" -d "{\"name\":\"$node\"}" || fail "select $node"
  [ "$(pcurl "$URL")" = hello-through-proxy ] || fail "mihomo TCP via $node"
  [ "$(python3 tests/udp_probe.py $MIX "$DEST:28053")" = OK ] || fail "mihomo UDP via $node"
  ok "mihomo   -> $node (TCP + UDP)"
done
[ "$(pcurl "http://server.home.arpa:28080/")" = hello-through-proxy ] || fail "server.home.arpa self access"
ok "server.home.arpa:<SERVER_SELF_PORTS> reaches the server itself"
sleep 0.3; curl -sf --noproxy '*' http://127.0.0.1:28084/ >/dev/null || fail "test service on 28084 not up"
if pcurl "http://server.home.arpa:28084/" 5 >/dev/null; then fail "server.home.arpa reached a port not in SERVER_SELF_PORTS"; fi
ok "server.home.arpa other ports refused"
SUB=http://server.home.arpa:28082
pcurl "$SUB/$(tok alice)/clash.yaml" | cmp -s - "$CTL_OUT/clients/alice/clash.yaml" || fail "subscription content mismatch"
ok "subscription URL serves the profile through the proxy"
for bad in "/$(tok alice)/" "/$(tok alice)/../state" "/AAAAAAAAAAAAAAAAAAAAAAAA/clash.yaml" "/"; do
  if pcurl "$SUB$bad" 5 >/dev/null; then fail "subscription server served $bad"; fi
done
ok "subscription server refuses listings / wrong tokens"
kill $mh; wait $mh 2>/dev/null || true; sleep 0.5

# -------------------------------------------------------------- sing-box client
sbconf() { # user node out [mutation]
  python3 - "$CTL_OUT/clients/$1/sing-box.json" "$2" "$3" "${4:-}" <<'PY'
import json,sys
c=json.load(open(sys.argv[1])); c["outbounds"][0]["default"]=sys.argv[2]
if sys.argv[4]=="baduuid":
    for o in c["outbounds"]:
        if o["tag"]=="Home-REALITY": o["uuid"]="00000000-0000-4000-8000-000000000000"
json.dump(c,open(sys.argv[3],"w"))
PY
}
run_sb() { "$SINGBOX" run -c "$1" >"$T/sb-$(basename "$1").log" 2>&1 & sb=$!; pids+=($sb); sleep 1.5; }
for node in Home-REALITY Home-Hysteria2; do
  sbconf bob $node "$T/bob-$node.json"; run_sb "$T/bob-$node.json"
  [ "$(pcurl "$URL")" = hello-through-proxy ] || fail "sing-box via $node"
  ok "sing-box -> $node"
  kill $sb; wait $sb 2>/dev/null || true
done

# Cloudflare path: cloudflared + Cloudflare's edge terminate TLS and hand plain WebSocket to
# 127.0.0.1:CF_LOCAL_PORT, so point the Cloudflare node straight there with TLS off.
python3 - "$CTL_OUT/clients/bob/sing-box.json" "$T/bob-cf.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1])); c["outbounds"][0]["default"]="Cloudflare-WS"
for o in c["outbounds"]:
    if o["tag"]=="Cloudflare-WS": o.update(server="127.0.0.1", server_port=28090); o.pop("tls")
json.dump(c,open(sys.argv[2],"w"))
PY
run_sb "$T/bob-cf.json"
[ "$(pcurl "$URL")" = hello-through-proxy ] || fail "sing-box via Cloudflare-WS (local)"
ok "sing-box -> Cloudflare-WS path (WebSocket + early data, TLS stripped as by Cloudflare)"
kill $sb; wait $sb 2>/dev/null || true
sed -e '/name: "Cloudflare-WS"/,/early-data-header-name/{s/server: "cdn.example.com"/server: "127.0.0.1"/;s/port: 443/port: 28090/;s/tls: true/tls: false/}' \
    "$CTL_OUT/clients/alice/clash.yaml" > "$T/alice-cf.yaml"
bg "$MIHOMO" -f "$T/alice-cf.yaml" -d "$T/mihomo" >"$T/mihomo-cf.log" 2>&1; mh=$!; sleep 2
curl -sf --noproxy '*' -H "Authorization: Bearer $SECRET" -X PUT "$CTRL/proxies/Proxy" -d '{"name":"Cloudflare-WS"}' || fail "select Cloudflare-WS"
[ "$(pcurl "$URL")" = hello-through-proxy ] || fail "mihomo via Cloudflare-WS (local)"
[ "$(python3 tests/udp_probe.py $MIX "$DEST:28053")" = OK ] || fail "mihomo UDP via Cloudflare-WS"
ok "mihomo   -> Cloudflare-WS path (TCP + UDP)"
kill $mh; wait $mh 2>/dev/null || true

# Tailscale Funnel node: same WebSocket inbound, different public name
python3 - "$CTL_OUT/clients/bob/sing-box.json" "$T/bob-ts.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1])); c["outbounds"][0]["default"]="Tailscale-Funnel"
o=[o for o in c["outbounds"] if o["tag"]=="Tailscale-Funnel"][0]
assert o["server"]=="homebox.tail1234.ts.net" and o["tls"]["server_name"]==o["server"] and o["transport"]["headers"]["Host"]==o["server"]
o.update(server="127.0.0.1", server_port=28090); o.pop("tls")
json.dump(c,open(sys.argv[2],"w"))
PY
run_sb "$T/bob-ts.json"
[ "$(pcurl "$URL")" = hello-through-proxy ] || fail "sing-box via Tailscale-Funnel (local)"
grep -q "https://homebox.tail1234.ts.net:8443/$(tok alice)/clash.yaml" <(./ctl show alice 2>/dev/null) || fail "Funnel subscription URL missing"
ok "Tailscale-Funnel node + subscription URL (WebSocket path verified locally)"
kill $sb; wait $sb 2>/dev/null || true

# Cloudflare-only mode (CGNAT): profiles contain only the Cloudflare node
DIRECT_NODES=false ./ctl render --test >/dev/null
grep -q 'Home-REALITY' "$CTL_OUT/clients/alice/clash.yaml" && fail "DIRECT_NODES=false still lists direct nodes"
grep -q 'Cloudflare-WS' "$CTL_OUT/clients/alice/clash.yaml" || fail "Cloudflare node missing in CF-only mode"
grep -q 'Tailscale-Funnel' "$CTL_OUT/clients/alice/clash.yaml" || fail "Funnel node missing in tunnel-only mode"
"$MIHOMO" -t -f "$CTL_OUT/clients/alice/clash.yaml" -d "$T/mihomo" >/dev/null 2>&1 || fail "CF-only clash.yaml invalid"
"$SINGBOX" check -c "$CTL_OUT/clients/alice/sing-box.json" || fail "CF-only sing-box.json invalid"
ok "DIRECT_NODES=false renders valid Cloudflare-only profiles"
./ctl render --test >/dev/null

sbconf bob Home-REALITY "$T/bad.json" baduuid; run_sb "$T/bad.json"
if pcurl "$URL" 6 >/dev/null; then fail "unknown UUID was accepted"; fi
ok "unknown user rejected"; kill $sb; wait $sb 2>/dev/null || true

cn=$(openssl s_client -connect 127.0.0.1:24443 -servername localhost </dev/null 2>/dev/null | openssl x509 -noout -subject 2>/dev/null || true)
echo "$cn" | grep -q "target.example.com" || fail "REALITY probe did not see target cert ($cn)"
ok "active probe sees the impersonated site's certificate"

# control: with the server down nothing may get through (proves we tested the real path)
sbconf alice Home-REALITY "$T/alice.json"; run_sb "$T/alice.json"; stop_server
if pcurl "$URL" 6 >/dev/null; then fail "traffic bypassed the server"; fi
ok "control: nothing gets through with the server down"
kill $sb; wait $sb 2>/dev/null || true

# ------------------------------------------------------------------- revocation
./ctl user rm bob >/dev/null; ./ctl render --test >/dev/null; start_server
run_sb "$T/bob-Home-REALITY.json"
if pcurl "$URL" 6 >/dev/null; then fail "removed user bob still connects"; fi
kill $sb; wait $sb 2>/dev/null || true
run_sb "$T/alice.json"
[ "$(pcurl "$URL")" = hello-through-proxy ] || fail "alice broken after removing bob"
[ -d "$CTL_OUT/sub/$BOBTOK" ] && fail "removed user's subscription still published"
ok "removed user loses access + subscription, others unaffected"
kill $sb; wait $sb 2>/dev/null || true

# ------------------------------------------------------------- LAN protection
sed -i 's/^ALLOW_LAN_ACCESS=.*/ALLOW_LAN_ACCESS=false/' "$CTL_CONFIG"
./ctl render --test >/dev/null; stop_server; start_server
python3 - "$CTL_OUT/server/config.json" "$DEST" <<'PY' || fail "own address $DEST missing from the server's reject rules"
import json,sys
rules=json.load(open(sys.argv[1]))["route"]["rules"]
assert any(sys.argv[2]+"/32" in r.get("ip_cidr",[]) and r.get("action")=="reject" for r in rules)
PY
run_sb "$T/alice.json"
if pcurl "$URL" 6 >/dev/null; then fail "proxy reached this host's own address $DEST"; fi
ok "ALLOW_LAN_ACCESS=false: host's own address refused (TCP)"
kill $sb; wait $sb 2>/dev/null || true
bg "$MIHOMO" -f "$CTL_OUT/clients/alice/clash.yaml" -d "$T/mihomo" >"$T/mihomo2.log" 2>&1; mh=$!; sleep 2
for node in Home-REALITY Home-Hysteria2; do
  curl -sf --noproxy '*' -H "Authorization: Bearer $SECRET" -X PUT "$CTRL/proxies/Proxy" -d "{\"name\":\"$node\"}" || fail "select"
  [ "$(python3 tests/udp_probe.py $MIX "$DEST:28053")" = FAIL ] || fail "UDP to own address allowed via $node"
done
ok "ALLOW_LAN_ACCESS=false: host's own address refused (UDP)"
# Known limitation (documented): a UDP session is routed by its first destination only.
# Record current behaviour so a sing-box change in either direction is noticed.
python3 - "$CTL_OUT/server/config.json" "$T/udp-reuse.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1])); c["route"]={"rules":[{"ip_cidr":["127.0.0.0/8"],"action":"reject"}],"final":"direct"}
json.dump(c,open(sys.argv[2],"w"))
PY
stop_server; "$SINGBOX" run -c "$T/udp-reuse.json" >>"$T/server.log" 2>&1 & srv=$!; pids+=($srv); sleep 1.5
curl -sf --noproxy '*' -H "Authorization: Bearer $SECRET" -X PUT "$CTRL/proxies/Proxy" -d '{"name":"Home-REALITY"}' >/dev/null
for _ in 1 2 3; do pcurl "$URL" 5 >/dev/null && break; sleep 1; done
res=$(python3 tests/udp_probe.py $MIX "$DEST:28053" "127.0.0.1:28053" | tr '\n' ' ')
echo "info: UDP session reuse to a blocked address: $([ "$res" = "OK OK " ] && echo "possible (known limitation)" || echo "blocked ($res)")"
kill $mh; wait $mh 2>/dev/null || true

echo "ALL $pass CHECKS PASSED"
