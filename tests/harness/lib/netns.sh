#!/usr/bin/env bash
#
# netns.sh up <topology.json> | down | exec <cmd...>
#
# The harness network: ONE namespace ("sipharness") with no link to the host
# or the internet at all. It has only:
#   lo   127.0.0.1/::1 (rtpengine stub, DNS stub, HTTPS API stub)
#   hk0  a dummy interface holding, as /32s, Kamailio's production listen IPs and
#        every peer IP from the topology (carriers, PBXs, synthetic addresses for
#        peer hostnames, the 198.18.255.1 stub). Traffic between local addresses
#        goes over lo, so source IPs are exactly the production ones.
#   default routes (v4 and v6) point at hk0: a dummy device discards everything
#        it is asked to transmit, so a packet to any other address is a silent
#        black hole (a dead peer), never egress.
# An nftables table inside the namespace additionally drops any output that is
# not on lo or hk0 and any input not on lo - belt and braces, nothing can leave.
# The host's own nftables ruleset is not touched.
set -euo pipefail
NS=sipharness
cmd=${1:-}; shift || true

case $cmd in
up)
    topo=${1:?topology.json}
    ip netns del $NS 2>/dev/null || true
    ip netns add $NS
    ip -n $NS link set lo up
    ip -n $NS link add hk0 type dummy
    ip -n $NS link set hk0 up
    python3 -I - "$topo" <<'EOF' | ip -n $NS -batch -
import json, sys
t = json.load(open(sys.argv[1]))
k = t["kamailio"]
seen = set()
def add(a, v6=False):
    if a in seen: return
    seen.add(a)
    print(f"addr add {a}/{'128' if v6 else '32'} dev hk0" + (" nodad" if v6 else ""))
for a in k["ipv4"]: add(a)
for a in k["ipv6"]: add(a, True)
for e in t["endpoints"]: add(e["ip"])
add(t["stub_ip"])
EOF
    ip -n $NS route add default dev hk0
    ip -n $NS -6 route add default dev hk0 2>/dev/null || true
    ip netns exec $NS nft -f - <<'EOF'
table inet harness {
    chain output {
        type filter hook output priority 0; policy drop;
        oifname "lo" accept
        oifname "hk0" counter accept comment "black hole: dummy discards"
    }
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
    }
    chain forward {
        type filter hook forward priority 0; policy drop;
    }
}
EOF
    ip netns exec $NS sysctl -qw net.ipv4.ip_forward=0 net.ipv4.ip_nonlocal_bind=0
    # per-namespace resolv.conf/hosts (ip netns exec bind-mounts /etc/netns/$NS/*)
    install -d /etc/netns/$NS
    printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1\n' > /etc/netns/$NS/resolv.conf
    # getaddrinfo() must not reach the host's systemd-resolved through
    # nss-resolve (it would bypass the namespace and look names up on the
    # internet): only /etc/hosts and the in-namespace DNS stub
    sed -E 's/^hosts:.*/hosts:          files dns/' /etc/nsswitch.conf > /etc/netns/$NS/nsswitch.conf
    python3 -I - "$topo" > /etc/netns/$NS/hosts <<'EOF'
import json, sys
t = json.load(open(sys.argv[1]))
k = t["kamailio"]
me = k["internal_ip"] or (k["ipv4"] or ["127.0.0.1"])[0]
print("127.0.0.1 localhost")
print("::1 ip6-localhost ip6-loopback")
print(f"{me} local.cluster " + " ".join(k["fqdns"]))
EOF
    ;;
down)
    ip netns del $NS 2>/dev/null || true
    rm -rf /etc/netns/$NS
    ;;
exec)
    exec ip netns exec $NS "$@"
    ;;
*)
    sed -n '2,20p' "$0"; exit 2 ;;
esac
