#!/usr/bin/env bash
# End-to-end test: real sing-box server + real mihomo and sing-box clients on localhost.
# Pushes HTTP traffic through every protocol and checks it arrives.
# usage: SINGBOX=/path/sing-box MIHOMO=/path/mihomo tests/e2e.sh
set -euo pipefail
cd "$(dirname "$0")/.."
SINGBOX=${SINGBOX:-sing-box}; MIHOMO=${MIHOMO:-mihomo}
T=$PWD/tests/.tmp/e2e; rm -rf "$T"; mkdir -p "$T"
export CTL_CONFIG=$T/config.env CTL_STATE=$T/state CTL_OUT=$T/out
pids=(); cleanup() { kill "${pids[@]}" 2>/dev/null || true; wait 2>/dev/null || true; }; trap cleanup EXIT
fail() { echo "FAIL: $*"; for f in "$T"/*.log; do echo "--- $f"; tail -20 "$f"; done; exit 1; }

# fake "REALITY target": a local TLS 1.3 + h2 server standing in for www.microsoft.com
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -keyout "$T/t.key" -out "$T/t.crt" -subj /CN=localhost 2>/dev/null
openssl s_server -accept 127.0.0.1:28443 -cert "$T/t.crt" -key "$T/t.key" -tls1_3 -alpn h2 -www -quiet >"$T/target.log" 2>&1 & pids+=($!)
# destination web server
mkdir -p "$T/www"; echo "hello-through-proxy" > "$T/www/index.html"
python3 -m http.server 28080 --bind 0.0.0.0 -d "$T/www" >"$T/www.log" 2>&1 & pids+=($!)

cat > "$CTL_CONFIG" <<CFG
SERVER_ADDRESS=127.0.0.1
USERS=alice,bob
REALITY_PORT=24443
REALITY_SNI=localhost
REALITY_HANDSHAKE_PORT=28443
HY2_PORT=24443
HY2_OBFS=${HY2_OBFS:-false}
HY2_MASQUERADE=
ALLOW_LAN_ACCESS=true
CLIENT_MIXED_PORT=27890
LOG_LEVEL=info
CFG
./ctl init >/dev/null
./ctl render --test >/dev/null
"$SINGBOX" check -c "$CTL_OUT/server/config.json" || fail "server config invalid"
"$SINGBOX" run -c "$CTL_OUT/server/config.json" >"$T/server.log" 2>&1 & pids+=($!); srv=$!
sleep 1.5

# Clients send loopback traffic DIRECT, so use a non-loopback address as the destination.
DEST=${DEST_IP:-$( (ip -4 route get 1.1.1.1 2>/dev/null || true) | sed -n 's/.* src \([0-9.]*\).*/\1/p')}
[ -n "$DEST" ] || DEST=$(hostname -I | awk '{print $1}')
URL=http://$DEST:28080/
pass=0
# --- mihomo client: switch the selector to each node in turn
"$MIHOMO" -f "$CTL_OUT/clients/alice/clash.yaml" -d "$T/mihomo" >"$T/mihomo.log" 2>&1 & pids+=($!)
sleep 2
for node in Home-REALITY Home-Hysteria2; do
  curl -sf -X PUT 127.0.0.1:9090/proxies/Proxy -d "{\"name\":\"$node\"}" || fail "select $node"
  out=$(curl -sf --max-time 10 -x socks5h://127.0.0.1:27890 "$URL") || fail "mihomo via $node"
  [ "$out" = hello-through-proxy ] || fail "mihomo via $node: bad body"
  echo "ok  mihomo   -> $node"; pass=$((pass+1))
done
kill "${pids[-1]}"; unset 'pids[-1]'; sleep 0.5

# --- sing-box client (bob): selector via clash api is not enabled, so render one per node
for node in Home-REALITY Home-Hysteria2; do
  python3 - "$CTL_OUT/clients/bob/sing-box.json" "$node" "$T/sb-$node.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1])); c["outbounds"][0]["default"]=sys.argv[2]
json.dump(c,open(sys.argv[3],"w"))
PY
  "$SINGBOX" run -c "$T/sb-$node.json" >"$T/sbclient-$node.log" 2>&1 & pids+=($!)
  sleep 1.5
  out=$(curl -sf --max-time 10 -x socks5h://127.0.0.1:27890 "$URL") || fail "sing-box via $node"
  [ "$out" = hello-through-proxy ] || fail "sing-box via $node: bad body"
  echo "ok  sing-box -> $node"; pass=$((pass+1))
  kill "${pids[-1]}"; unset 'pids[-1]'; sleep 0.5
done

# --- negative: wrong REALITY key must NOT get through (server falls back to the target site)
python3 - "$CTL_OUT/clients/bob/sing-box.json" "$T/sb-bad.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
for o in c["outbounds"]:
    if o["tag"]=="Home-REALITY": o["uuid"]="00000000-0000-4000-8000-000000000000"
c["outbounds"][0]["default"]="Home-REALITY"
json.dump(c,open(sys.argv[2],"w"))
PY
"$SINGBOX" run -c "$T/sb-bad.json" >"$T/sbclient-bad.log" 2>&1 & pids+=($!)
sleep 1.5
if curl -sf --max-time 6 -x socks5h://127.0.0.1:27890 "$URL" >/dev/null; then fail "unknown UUID was accepted"; fi
echo "ok  unknown user rejected"; pass=$((pass+1))

# --- control: stop the server; the good client must now fail
kill "${pids[-1]}"; unset 'pids[-1]'
"$SINGBOX" run -c "$T/sb-Home-REALITY.json" >"$T/sbclient-ctl.log" 2>&1 & pids+=($!)
kill $srv; sleep 1.5
if curl -sf --max-time 6 -x socks5h://127.0.0.1:27890 "$URL" >/dev/null; then fail "traffic bypassed the server"; fi
echo "ok  control: nothing gets through with the server down"; pass=$((pass+1))
"$SINGBOX" run -c "$CTL_OUT/server/config.json" >>"$T/server.log" 2>&1 & pids+=($!); sleep 1.5

# --- probe: a plain TLS client hitting the REALITY port must see the target's certificate
cn=$(openssl s_client -connect 127.0.0.1:24443 -servername localhost </dev/null 2>/dev/null | openssl x509 -noout -subject 2>/dev/null || true)
echo "$cn" | grep -q "CN *= *localhost" || fail "REALITY probe did not see target cert ($cn)"
echo "ok  active probe sees the impersonated site's certificate"; pass=$((pass+1))
echo "ALL $pass CHECKS PASSED"
