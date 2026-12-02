#!/usr/bin/env bash
#
# labdb.sh - lab MariaDB instances for the SIP regression harness.
#
# One instance per source host ("lcr", "sbc", ...). Each holds a database
# named "kamailio" with that host's schema + routing data, so the host's own
# kamailio.cfg works unchanged. Only one instance runs at a time, socket
# only (--skip-networking): nothing listens on any IP.
#
#   labdb.sh build <name>          load /var/lib/sipharness/src/<name>/*.sql.gz
#                                  (from tools/fetch-db.sh) into a pristine datadir
#   labdb.sh build-merged <name> <base> <sql>...  <base>'s datadir + SQL applied
#                                  (e.g. merged.sql from routing_merge.py over lcr)
#   labdb.sh start <name>          fresh working copy of the pristine datadir, start
#   labdb.sh stop                  stop the running instance
#   labdb.sh ensure-user <cfgdir>  create/align the DB user from <cfgdir>/kamailio.cfg's
#                                  DBURL (never printed)
#   labdb.sh sql [args]            mariadb client as root on the running instance
#   labdb.sh status
#
# Layout:
#   /var/lib/sipharness/src/<name>/       dumps (root-only)
#   /var/lib/sipharness/db/<name>/        pristine datadir (never modified by runs)
#   /var/lib/sipharness/work/datadir      per-run working copy
#   /run/sipharness/mysqld/mysqld.sock    socket; bind-mounted to /run/mysqld in
#                                         kamailio's mount namespace by run.sh
set -euo pipefail

BASE=/var/lib/sipharness
RUNDIR=/run/sipharness/mysqld
SOCK=$RUNDIR/mysqld.sock
PIDF=$RUNDIR/mysqld.pid
HERE=$(cd "$(dirname "$0")" && pwd)

die() { echo "labdb: $*" >&2; exit 1; }

mysqld_opts() {
    # small footprint for a 1 vCPU / 2 GB box
    echo --no-defaults --user=mysql --datadir="$1" --socket="$2" --pid-file="$3" \
        --skip-networking --skip-log-bin --skip-name-resolve \
        --innodb-buffer-pool-size=256M --innodb-log-file-size=128M \
        --innodb-flush-log-at-trx-commit=2 --performance-schema=OFF \
        --max-connections=60 --key-buffer-size=8M \
        --character-set-server=utf8mb4 --collation-server=utf8mb4_general_ci \
        --log-error="$(dirname "$2")/mysqld.err" --event-scheduler=OFF --default-time-zone=+00:00
}

wait_sock() {
    local s=$1
    for _ in $(seq 1 120); do
        timeout 5 mariadb-admin --connect-timeout=3 --socket="$s" -uroot ping >/dev/null 2>&1 && return 0
        sleep 0.5
    done
    return 1
}

start_on() {  # datadir socket pidfile
    install -d -m 711 "$(dirname "$(dirname "$2")")"; install -d -o mysql -g mysql -m 750 "$(dirname "$2")"
    # shellcheck disable=SC2046
    setsid mariadbd $(mysqld_opts "$1" "$2" "$3") </dev/null >/dev/null 2>&1 &
    wait_sock "$2" || { tail -20 "$(dirname "$2")/mysqld.err" >&2; die "mariadbd did not start on $1"; }
}

stop_on() {  # socket pidfile
    local pid=""
    [[ -f $2 ]] && pid=$(cat "$2" 2>/dev/null)
    if [[ -S $1 ]]; then
        timeout 20 mariadb-admin --connect-timeout=3 --socket="$1" -uroot shutdown >/dev/null 2>&1 || true
    fi
    if [[ -n $pid ]]; then
        for _ in $(seq 1 60); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
        kill -0 "$pid" 2>/dev/null && { kill -TERM "$pid"; sleep 5; kill -KILL "$pid" 2>/dev/null; }
    fi
    rm -f "$1" "$2"
}

cmd=${1:-}; shift || true
case $cmd in
build)
    name=${1:?name}
    src=$BASE/src/$name
    [[ -f $src/schema.sql.gz && -f $src/data.sql.gz ]] || die "no dumps in $src (run tools/fetch-db.sh)"
    tmp=$BASE/db/.build-$name
    rm -rf "$tmp"; install -d -o mysql -g mysql -m 750 "$tmp"
    mariadb-install-db --no-defaults --user=mysql --datadir="$tmp/data" \
        --auth-root-authentication-method=socket --skip-test-db >/dev/null
    start_on "$tmp/data" "$tmp/s.sock" "$tmp/p.pid"
    M="mariadb --socket=$tmp/s.sock -uroot"
    $M -e "CREATE DATABASE kamailio"
    echo "[labdb] schema"
    # triggers are created after the data so loading rows does not fire them;
    # DEFINER clauses are stripped (the production definer accounts do not exist here)
    zcat "$src/schema.sql.gz" > "$tmp/schema.sql"
    python3 -I "$HERE/py/splitsql.py" "$tmp/schema.sql" "$tmp/schema-notrig.sql" "$tmp/triggers.sql"
    $M kamailio < "$tmp/schema-notrig.sql"
    echo "[labdb] data ($(wc -l < "$src/tables.txt") tables)"
    zcat "$src/data.sql.gz" | sed -E '/^(LOCK|UNLOCK) TABLES/d' | $M kamailio
    $M kamailio < "$tmp/triggers.sql"
    rm -f "$tmp"/*.sql
    if [[ -f $src/quality.sql.gz ]]; then
        zcat "$src/quality.sql.gz" | $M kamailio
        # quality flags are routing state; their callee numbers/call ids are not needed
        $M kamailio -e "UPDATE dsip_lcr_carrier_quality SET phone_number='', call_id=''"
    fi
    $M -N kamailio -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='kamailio'" | sed 's/^/[labdb] tables: /'
    stop_on "$tmp/s.sock" "$tmp/p.pid"
    rm -rf "$BASE/db/$name"; mv "$tmp/data" "$BASE/db/$name"; rm -rf "$tmp"
    chown -R mysql:mysql "$BASE/db/$name"; chmod 750 "$BASE/db/$name"
    echo "[labdb] pristine datadir: $BASE/db/$name"
    ;;
build-merged)
    # <name> <base-db> <sql-file>...: pristine copy of <base-db> (its schema and
    # every table the SQL does not touch) with the SQL files applied on top,
    # e.g. routing_merge.py's merged.sql over the lcr DB
    name=${1:?name}; base=${2:?base db}; shift 2
    (( $# )) || die "no SQL files"
    [[ -d $BASE/db/$base ]] || die "no lab db '$base'"
    tmp=$BASE/db/.build-$name
    rm -rf "$tmp"; install -d -o mysql -g mysql -m 750 "$tmp"
    cp -a "$BASE/db/$base" "$tmp/data"
    start_on "$tmp/data" "$tmp/s.sock" "$tmp/p.pid"
    for f in "$@"; do
        echo "[labdb] applying $(basename "$f")"
        mariadb --socket="$tmp/s.sock" -uroot kamailio < "$f"
    done
    stop_on "$tmp/s.sock" "$tmp/p.pid"
    rm -rf "$BASE/db/$name"; mv "$tmp/data" "$BASE/db/$name"; rm -rf "$tmp"
    chown -R mysql:mysql "$BASE/db/$name"; chmod 750 "$BASE/db/$name"
    echo "[labdb] pristine datadir: $BASE/db/$name (base $base)"
    ;;
start)
    name=${1:?name}
    [[ -d $BASE/db/$name ]] || die "no lab db '$name' (labdb.sh build $name)"
    stop_on "$SOCK" "$PIDF"
    rm -rf "$BASE/work/datadir"
    install -d -m 711 "$BASE/work"
    cp -a "$BASE/db/$name" "$BASE/work/datadir"
    start_on "$BASE/work/datadir" "$SOCK" "$PIDF"
    echo "$name" > "$RUNDIR/name"
    ;;
stop)
    stop_on "$SOCK" "$PIDF"
    ;;
ensure-user)
    cfgdir=${1:?config dir}
    [[ -S $SOCK ]] || die "lab db not running"
    # the helper prints SQL to stdout only, straight into the client; never echoed
    python3 -I "$HERE/py/dburl.py" sql "$cfgdir/kamailio.cfg" | mariadb --socket="$SOCK" -uroot
    ;;
sql)
    exec mariadb --socket="$SOCK" -uroot "$@"
    ;;
status)
    if [[ -S $SOCK ]] && mariadb-admin --socket="$SOCK" -uroot ping >/dev/null 2>&1; then
        echo "running: $(cat "$RUNDIR/name" 2>/dev/null)"
    else
        echo "stopped"
    fi
    ;;
*)
    sed -n '2,25p' "$0"; exit 2 ;;
esac
