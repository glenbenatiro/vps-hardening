#!/bin/sh
# docker-user-firewall.sh - default-deny for published Docker ports.
#
# Docker publishes ports through its own firewall rules, and UFW never sees that traffic.
# This script closes every published port on the public interface, except the ones you list.
# It puts its rules in its own chain (DU-INBOUND) and adds one jump from DOCKER-USER, the
# chain Docker reserves for the server owner. See HARDENING.md section 10.12.
#
# Usage:  docker-user-firewall.sh on | off | status
#
# Settings (set them in /etc/default/docker-user-firewall, or as environment variables):
#   WAN        public network interface. Default: the interface of the default route.
#   TCP_PORTS  published TCP ports open to the internet, comma separated. Default: 80,443
#   UDP_PORTS  published UDP ports open to the internet, comma separated. Default: none
#
# Ports published on 127.0.0.1, traffic between containers, and traffic on other interfaces
# (for example a VPN interface) are not touched.

set -eu

if [ -r /etc/default/docker-user-firewall ]; then
  # shellcheck disable=SC1091
  . /etc/default/docker-user-firewall
fi

SUB="DU-INBOUND"
TAG="du-inbound"
W="-w 10"   # wait up to 10 seconds for the firewall lock. Docker holds it while it starts.
TCP_PORTS="${TCP_PORTS-80,443}"
UDP_PORTS="${UDP_PORTS-}"
WAN="${WAN:-$(ip -o -4 route show to default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')}"

usage() { echo "Usage: $0 on | off | status" >&2; exit 2; }

need_root() {
  if [ "$(id -u)" -ne 0 ]; then echo "Run this as root." >&2; exit 1; fi
}

need_wan() {
  if [ -z "$WAN" ]; then
    echo "Could not find the public interface. Set WAN in /etc/default/docker-user-firewall." >&2
    exit 1
  fi
}

has_docker_user() { "$1" $W -S DOCKER-USER >/dev/null 2>&1; }

# add_ports <iptables|ip6tables> <tcp|udp> <comma list>
# One rule per port. --ctorigdstport is the port the client connected to (the published port).
# --dport would be the container port, because Docker has already rewritten the destination.
add_ports() {
  _ipt="$1"; _proto="$2"; _list="$3"
  [ -n "$_list" ] || return 0
  for _p in $(echo "$_list" | tr ',' ' '); do
    "$_ipt" $W -A "$SUB" -i "$WAN" -p "$_proto" -m conntrack --ctstate NEW \
      --ctorigdstport "$_p" -m comment --comment "$TAG" -j RETURN
  done
}

apply() {
  IPT="$1"
  "$IPT" $W -N "$SUB" 2>/dev/null || true
  "$IPT" $W -F "$SUB"
  # Replies to connections that containers started, and related ICMP errors.
  "$IPT" $W -A "$SUB" -i "$WAN" -m conntrack --ctstate ESTABLISHED,RELATED \
    -m comment --comment "$TAG" -j RETURN
  if [ "$IPT" = ip6tables ]; then
    "$IPT" $W -A "$SUB" -i "$WAN" -p icmpv6 -m comment --comment "$TAG" -j RETURN
  fi
  add_ports "$IPT" tcp "$TCP_PORTS"
  add_ports "$IPT" udp "$UDP_PORTS"
  # Everything else that arrives on the public interface for a container is dropped.
  "$IPT" $W -A "$SUB" -i "$WAN" -m comment --comment "$TAG" -j DROP
  "$IPT" $W -C DOCKER-USER -m comment --comment "$TAG" -j "$SUB" 2>/dev/null \
    || "$IPT" $W -I DOCKER-USER 1 -m comment --comment "$TAG" -j "$SUB"
  # Check that the rules are really there. If not, exit with an error so the service fails.
  "$IPT" $W -C "$SUB" -i "$WAN" -m comment --comment "$TAG" -j DROP
  "$IPT" $W -C DOCKER-USER -m comment --comment "$TAG" -j "$SUB"
}

remove() {
  IPT="$1"
  has_docker_user "$IPT" || return 0
  while "$IPT" $W -C DOCKER-USER -m comment --comment "$TAG" -j "$SUB" 2>/dev/null; do
    "$IPT" $W -D DOCKER-USER -m comment --comment "$TAG" -j "$SUB"
  done
  "$IPT" $W -F "$SUB" 2>/dev/null || true
  "$IPT" $W -X "$SUB" 2>/dev/null || true
}

status() {
  IPT="$1"
  if ! has_docker_user "$IPT"; then echo "$IPT: no DOCKER-USER chain"; return 1; fi
  if "$IPT" $W -C DOCKER-USER -m comment --comment "$TAG" -j "$SUB" 2>/dev/null \
     && "$IPT" $W -C "$SUB" -i "$WAN" -m comment --comment "$TAG" -j DROP 2>/dev/null; then
    echo "$IPT: active on $WAN"
    "$IPT" $W -S "$SUB" | sed 's/^/  /'
    return 0
  fi
  echo "$IPT: NOT active"
  return 1
}

[ $# -eq 1 ] || usage
case "$1" in
  on)
    need_root; need_wan
    # IPv4 is required. If Docker has not created DOCKER-USER, fail so the problem is visible.
    if ! has_docker_user iptables; then
      echo "iptables has no DOCKER-USER chain. Is Docker running? Nothing was installed." >&2
      exit 1
    fi
    apply iptables
    # IPv6 is installed when Docker manages ip6tables. See the IPv6 note in section 10.12.
    if command -v ip6tables >/dev/null 2>&1 && has_docker_user ip6tables; then
      apply ip6tables
    else
      echo "Note: ip6tables has no DOCKER-USER chain. No IPv6 rules were installed." >&2
    fi
    ;;
  off)
    need_root
    remove iptables
    if command -v ip6tables >/dev/null 2>&1; then remove ip6tables; fi
    ;;
  status)
    need_root; need_wan
    rc=0
    status iptables || rc=1
    if command -v ip6tables >/dev/null 2>&1 && has_docker_user ip6tables; then
      status ip6tables || rc=1
    fi
    exit "$rc"
    ;;
  *) usage ;;
esac
