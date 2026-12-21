#!/bin/sh
# Server side of Hysteria2 port hopping: redirect a UDP port range to the Hysteria2 port.
# Rules live in their own nat chain so we never touch anyone else's rules.
#   port-hopping.sh on FIRST:LAST HY2_PORT
#   port-hopping.sh off
set -u
CHAIN=HOMEPROXY-HY2
action=${1:-}
case "$action" in
  on)
    range=${2:-}; target=${3:-}
    echo "$range" | grep -Eq '^[0-9]{1,5}:[0-9]{1,5}$' || { echo "bad range: $range" >&2; exit 2; }
    echo "$target" | grep -Eq '^[0-9]{1,5}$' || { echo "bad port: $target" >&2; exit 2; } ;;
  off) ;;
  *) echo "usage: $0 on FIRST:LAST PORT | off" >&2; exit 2 ;;
esac

apply() { # $1 = iptables | ip6tables
  ipt=$1
  command -v "$ipt" >/dev/null 2>&1 || return 0
  "$ipt" -t nat -L >/dev/null 2>&1 || { echo "warning: $ipt nat table unavailable" >&2; return 0; }
  jump="PREROUTING -p udp -m addrtype --dst-type LOCAL -j $CHAIN"
  # tear down (idempotent), including rules left by older versions of this script
  while "$ipt" -t nat -S PREROUTING 2>/dev/null | grep -q -- '--comment homeproxy-hy2-hop'; do
    set -- $("$ipt" -t nat -S PREROUTING | grep -- '--comment homeproxy-hy2-hop' | head -n1 | sed 's/^-A //')
    "$ipt" -t nat -D "$@" || break
  done
  while "$ipt" -t nat -C $jump 2>/dev/null; do "$ipt" -t nat -D $jump; done
  "$ipt" -t nat -F "$CHAIN" 2>/dev/null && "$ipt" -t nat -X "$CHAIN" 2>/dev/null
  [ "$action" = on ] || return 0
  "$ipt" -t nat -N "$CHAIN" &&
  "$ipt" -t nat -A "$CHAIN" -p udp --dport "$range" -j REDIRECT --to-ports "$target" &&
  "$ipt" -t nat -A $jump || return 1
}

rc=0
apply iptables || rc=1
apply ip6tables || echo "warning: IPv6 port hopping not applied" >&2
[ $rc -eq 0 ] && echo "port hopping $action${range:+ ($range -> $target)}"
exit $rc
