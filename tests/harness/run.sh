#!/usr/bin/env bash
#
# run.sh <config-dir> <db-name> <label> [--only REGEX] [-M pkg] [-m shm]
#
# One full harness run on the lab host:
#   1. lab DB <db-name>: fresh copy of its pristine datadir, user from the
#      config's DBURL (labdb.sh); local env /root/harness/local/<db-name>.env
#      is created on first use (py/discover.py), or set HARNESS_ENV=<file>
#   2. topology from the config + DB (py/topology.py), network namespace up
#      (lib/netns.sh: no route out, black-hole default route, nft drop)
#   3. stubs (DNS, HTTPS/LNP/x5u/API, rtpengine ng, HEP) and tcpdump in the ns
#   4. Kamailio with <config-dir>/kamailio.cfg, unmodified (lib/kam.sh)
#   5. scenarios (py/runner.py), then teardown, then transcripts (py/transcript.py)
# Results: /root/harness/out/<label>/ (root-only):
#   transcripts/<scenario>.txt  canonical transcript (compare.sh diffs these)
#   scenarios.json              per-scenario status and checks
#   sip.pcap, kamailio.log, stubs/*.jsonl, exec.log, db/*.json, scenarios/*.log
set -euo pipefail
H=$(cd "$(dirname "$0")" && pwd)
cfgdir=$(cd "${1:?usage: run.sh <config-dir> <db-name> <label>}" && pwd)
db=${2:?db name}; label=${3:?label}; shift 3
ONLY=""; KARGS=(-M 64 -m 512)
while (( $# )); do
    case $1 in
        --only) ONLY=$2; shift 2 ;;
        -M|-m) KARGS+=("$1" "$2"); shift 2 ;;
        *) echo "unknown arg $1" >&2; exit 2 ;;
    esac
done
[[ $label =~ ^[A-Za-z0-9._-]+$ ]] || { echo "label: letters, digits, ._- only" >&2; exit 2; }
NS=sipharness
RUN=/run/sipharness
OUT=$H/out/$label
umask 077
rm -rf "$OUT"; mkdir -p "$OUT"
install -d -m 711 $RUN; install -d -m 700 $RUN/ctl
: > $RUN/ctl/exec.log; chmod 666 $RUN/ctl/exec.log
log() { echo "[run $(date +%H:%M:%S)] $*"; }

cleanup() {
    set +e
    "$H/lib/kam.sh" stop
    [[ -f $RUN/runner.pid ]] && kill "$(cat $RUN/runner.pid)" 2>/dev/null
    [[ -f $RUN/stubs.pid ]] && kill "$(cat $RUN/stubs.pid)" 2>/dev/null
    [[ -f $RUN/b2bua.pid ]] && kill "$(cat $RUN/b2bua.pid)" 2>/dev/null
    if [[ -f $RUN/tcpdump.pid ]]; then kill -INT "$(cat $RUN/tcpdump.pid)" 2>/dev/null; sleep 1; fi
    rm -f $RUN/runner.pid $RUN/stubs.pid $RUN/tcpdump.pid $RUN/b2bua.pid
    "$H/lib/netns.sh" down
    "$H/labdb.sh" stop
}
trap cleanup EXIT

log "config $cfgdir, db $db, label $label"
"$H/lib/pki.sh" >/dev/null
python3 -I "$H/py/dburl.py" check "$cfgdir/kamailio.cfg" | sed 's/^/[run] dburl /'
"$H/labdb.sh" start "$db"
"$H/labdb.sh" ensure-user "$cfgdir"
ENVF=${HARNESS_ENV:-$H/local/$db.env}
install -d -m 700 "$H/local"
python3 -I "$H/py/discover.py" "$ENVF"
cp "$ENVF" "$OUT/local.env"

python3 -I "$H/py/topology.py" "$cfgdir/kamailio.cfg" "$OUT/topology.json"
# add the scenario peers that are not in this DB's tables (so they can be bound)
python3 -I - "$OUT/topology.json" "$H/scenarios/scenarios.py" <<'EOF'
import json, sys, importlib.util
t = json.load(open(sys.argv[1]))
spec = importlib.util.spec_from_file_location("s", sys.argv[2]); m = importlib.util.module_from_spec(spec)
sys.path.insert(0, sys.argv[2].rsplit("/", 2)[0] + "/py"); spec.loader.exec_module(m)
t["extra"] = m.extra_endpoints(t)
t["endpoints_all"] = t["endpoints"] + t["extra"]
json.dump(t, open(sys.argv[1], "w"), indent=1)
EOF
python3 -I - "$OUT/topology.json" > $RUN/topology-ns.json <<'EOF'
import json, sys
t = json.load(open(sys.argv[1])); t["endpoints"] = t["endpoints_all"]; print(json.dumps(t))
EOF
"$H/lib/netns.sh" up $RUN/topology-ns.json
KAM_IP=$(python3 -I -c 'import json,sys; k=json.load(open(sys.argv[1]))["kamailio"]; print(k["external_ip"] or k["ipv4"][0])' "$OUT/topology.json")

log "capture + stubs"
setsid ip netns exec $NS tcpdump -i any -s 0 -U -w "$OUT/sip.pcap" 'udp or tcp' </dev/null >"$OUT/tcpdump.log" 2>&1 &
echo $! > $RUN/tcpdump.pid
setsid ip netns exec $NS python3 -I "$H/py/stubs.py" --topology "$OUT/topology.json" --out "$OUT" \
    --rtpe-ip "$KAM_IP" </dev/null >"$OUT/stubs.log" 2>&1 &
echo $! > $RUN/stubs.pid
for _ in $(seq 1 40); do grep -q "stubs ready" "$OUT/stubs.log" 2>/dev/null && break; sleep 0.25; done
grep -q "stubs ready" "$OUT/stubs.log" || { cat "$OUT/stubs.log"; exit 1; }

log "kamailio ${KARGS[*]}"
"$H/lib/kam.sh" start "$cfgdir" "$OUT/kamailio.log" "${KARGS[@]}"
# until the launcher has exec'd kamailio (setsid -> ip netns -> unshare -> sh) the
# pid is still in the host's mount namespace, where kamcmd would reach a host
# Kamailio's /run/kamailio/kamailio_ctl (sbc3 runs one) and pass this check early
for _ in $(seq 1 40); do
    [[ "$(ps -o comm= -p "$(cat $RUN/kamailio.pid)" 2>/dev/null)" == kamailio ]] && break
    sleep 0.25
done
for _ in $(seq 1 120); do
    [[ "$(ps -o comm= -p "$(cat $RUN/kamailio.pid)" 2>/dev/null)" == kamailio ]] &&
        "$H/lib/kam.sh" rpc core.uptime >/dev/null 2>&1 && break
    kill -0 "$(cat $RUN/kamailio.pid)" 2>/dev/null || { "$H/bin/scrub" < "$OUT/kamailio.log" | tail -30; exit 1; }
    sleep 0.5
done
"$H/lib/kam.sh" rpc core.uptime >/dev/null 2>&1 || { log "kamailio did not come up"; exit 1; }
sleep 3
# the FAS guard B2BUA (scripts/fas_b2bua.py from the config's repo, copied to py/), if present
if [[ -f $H/py/fas_b2bua.py ]]; then
    log "fas_b2bua"
    setsid ip netns exec $NS env FAS_B2BUA_KAMCMD="$H/lib/kam.sh rpc" \
        FAS_B2BUA_RTPENGINE=127.0.0.1:7722 FAS_B2BUA_RINGBACK="$OUT/fas_ringback.wav" python3 -I "$H/py/fas_b2bua.py" \
        </dev/null >"$OUT/fas_b2bua.log" 2>&1 &
    echo $! > $RUN/b2bua.pid
    sleep 1.5
fi

log "scenarios"
set +e
ip netns exec $NS python3 -I "$H/py/runner.py" --topology "$OUT/topology.json" --cfg "$cfgdir/kamailio.cfg" \
    --env "$ENVF" --out "$OUT" ${ONLY:+--only "$ONLY"} 2>&1 | tee "$OUT/runner.log"
set -e

"$H/lib/kam.sh" stop
cp $RUN/ctl/exec.log "$OUT/exec.log"
cleanup
trap - EXIT
# Kamailio logs never leave root-only dirs, but mask credentials anyway;
# a runaway log (>200 MB) is cut to its first 200 MB
if (( $(stat -c %s "$OUT/kamailio.log") > 200000000 )); then
    log "WARNING: kamailio.log is $(du -h "$OUT/kamailio.log" | cut -f1), keeping the first 200 MB"
    head -c 200000000 "$OUT/kamailio.log" > "$OUT/kamailio.log.tmp" && mv "$OUT/kamailio.log.tmp" "$OUT/kamailio.log"
fi
"$H/bin/scrub" < "$OUT/kamailio.log" > "$OUT/kamailio.log.tmp" && mv "$OUT/kamailio.log.tmp" "$OUT/kamailio.log"
python3 -I "$H/py/transcript.py" "$OUT"
python3 -I - "$OUT/scenarios.json" <<'EOF'
import json, sys
s = json.load(open(sys.argv[1]))
for r in s:
    c = "PASS" if r["pass"] else ("FAIL" if r["pass"] is False else "-")
    print(f"  {r['name']:40s} {r['role']:5s} {c:5s} {r['status']}")
EOF
log "done: $OUT"
