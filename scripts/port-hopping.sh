#!/bin/sh
# Redirect a UDP port range to the Hysteria2 port (server side of port hopping).
# usage: port-hopping.sh on|off FIRST:LAST HY2_PORT
set -eu
action=$1; range=$2; target=$3
comment="homeproxy-hy2-hop"
for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  # always remove our old rules first (idempotent)
  while "$ipt" -t nat -S PREROUTING 2>/dev/null | grep -q "$comment"; do
    rule=$("$ipt" -t nat -S PREROUTING | grep "$comment" | head -n1 | sed 's/^-A /-D /')
    eval "$ipt -t nat $rule"
  done
  if [ "$action" = on ]; then
    "$ipt" -t nat -A PREROUTING -p udp --dport "$range" \
      -m comment --comment "$comment" -j REDIRECT --to-ports "$target"
  fi
done
echo "port hopping $action ($range -> $target)"
# Note: iptables rules are not persistent across reboots. Run ./ctl up after boot,
# or install iptables-persistent / add `./ctl restart` to a systemd unit / cron @reboot.
