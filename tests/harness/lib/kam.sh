#!/usr/bin/env bash
#
# kam.sh start <config-dir> <log-file> [kamailio args] | stop | rpc <cmd...> | pid
#
# Starts Kamailio inside the harness network namespace AND a private mount
# namespace in which (only for that process tree):
#   /etc/kamailio                  <- staged copy of <config-dir> (tls.cfg etc.)
#   /etc/dsiprouter                <- lab tree from lib/pki.sh (+ kamailio_local.cfg
#                                     from <config-dir> if present)
#   /run/mysqld                    <- the lab MariaDB socket dir (labdb.sh)
#   /run/kamailio, /tmp            <- fresh tmpfs
#   /var/cache/kamailio/stirshaken <- empty per-run cert cache
#   /usr/local/bin                 <- exec stubs for the scripts the config calls
#   /etc/ssl/certs/ca-certificates.crt <- system bundle + lab CA
# The production config files themselves are used unmodified.
set -euo pipefail
NS=sipharness
RUN=/run/sipharness
HERE=$(cd "$(dirname "$0")/.." && pwd)
PIDF=$RUN/kamailio.pid
cmd=${1:-}; shift || true

case $cmd in
start)
    cfgdir=$(cd "${1:?config dir}" && pwd); log=${2:?log file}; shift 2
    rm -rf $RUN/etc-kamailio $RUN/etc-dsiprouter $RUN/stir-cache $RUN/bin
    install -d -m 755 $RUN/etc-kamailio $RUN/stir-cache $RUN/bin
    cp -a "$cfgdir"/. $RUN/etc-kamailio/
    cp -a /var/lib/sipharness/etc-dsiprouter $RUN/etc-dsiprouter
    if [[ -f $cfgdir/kamailio_local.cfg ]]; then
        cp "$cfgdir/kamailio_local.cfg" $RUN/etc-dsiprouter/kamailio/kamailio_local.cfg
    fi
    # one stub per /usr/local/bin script the config execs
    for s in $(grep -ohE '/usr/local/bin/[A-Za-z0-9._-]+' "$cfgdir"/*.cfg | sort -u); do
        ln -sf "$HERE/stubs/bin/exec-stub" "$RUN/bin/$(basename "$s")"
    done
    install -d /run/mysqld /run/kamailio /var/cache/kamailio/stirshaken
    setsid ip netns exec $NS unshare -m --propagation private sh -c '
        set -e
        mount --bind '"$RUN"'/etc-kamailio /etc/kamailio
        mount --bind '"$RUN"'/etc-dsiprouter /etc/dsiprouter
        mount --bind '"$RUN"'/mysqld /run/mysqld
        mount -t tmpfs -o mode=755 tmpfs /run/kamailio
        mount --bind '"$RUN"'/stir-cache /var/cache/kamailio/stirshaken
        mount --bind '"$RUN"'/bin /usr/local/bin
        mount --bind /var/lib/sipharness/pki/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt
        mount -t tmpfs -o mode=1777 tmpfs /tmp
        # second guard against nss-resolve: hide the host resolver socket
        [ -S /run/systemd/resolve/io.systemd.Resolve ] && mount --bind /dev/null /run/systemd/resolve/io.systemd.Resolve || true
        cd /etc/kamailio
        exec kamailio -DD -E -f /etc/kamailio/kamailio.cfg "$@"
    ' kam "$@" </dev/null >"$log" 2>&1 &
    echo $! > $PIDF
    ;;
stop)
    if [[ -f $PIDF ]]; then
        pid=$(cat $PIDF)
        kill -TERM "$pid" 2>/dev/null || true
        for _ in $(seq 1 40); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
        kill -KILL "$pid" 2>/dev/null || true
        rm -f $PIDF
    fi
    ;;
pid)
    cat $PIDF
    ;;
rpc)
    pid=$(cat $PIDF)
    exec nsenter -t "$pid" -m -n kamcmd -s unix:/run/kamailio/kamailio_ctl "$@"
    ;;
*)
    sed -n '2,16p' "$0"; exit 2 ;;
esac
