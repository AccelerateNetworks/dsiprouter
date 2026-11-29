#!/usr/bin/env bash
#
# Bring this host's kamailio DB up to the fork's full schema.
#
# Each host only had the tables of the features it runs (LCR and call
# records on one, OCN fraud and AI screening on the other). This creates
# whatever is missing, never drops or rewrites anything, and is safe to run
# again. dsiprouter.sh runs it after an upgrade's migrate.sh; run it by hand
# with:   dsiprouter schema [-node <name>] [-dryrun]
#
#   1. fork_schema.sql: missing tables, columns, indexes, views, functions
#   2. dsip_node on acc, cdrs and missed_calls: which host handled the call
#   3. widen the few columns whose type differs between hosts (never shrink)
#
# Everything runs with sql_log_bin=0: schema is applied on each host by this
# script, never replicated (dsip_node's default is this host's own name).
# Column adds are ALGORITHM=INSTANT and indexes are built online; a statement
# that cannot get its table lock within LOCK_WAIT seconds fails instead of
# blocking Kamailio's writes behind it. Rerun later if that happens.
#
# DB access: the ROOT_DB_* environment (set by dsiprouter.sh), else the root
# credentials in the dsiprouter settings, else the local client defaults
# (e.g. root over the unix socket).

set -o pipefail

SCHEMA_DIR=$(dirname "$(readlink -f "$0")")
PROJECT_DIR=${NEW_PROJECT_DIR:-${DSIP_PROJECT_DIR:-$(readlink -f "${SCHEMA_DIR}/../..")}}
DSIP_SYSTEM_CONFIG_DIR=${DSIP_SYSTEM_CONFIG_DIR:-/etc/dsiprouter}
LOCK_WAIT=${LOCK_WAIT:-5}
NODE=''
DRYRUN=0

# columns whose type differs between hosts, only ever widened:
#   table|column|column definition|length (0 for TEXT)
WIDEN=(
    "missed_calls|sip_reason|VARCHAR(255) NOT NULL DEFAULT ''|255"
    "dsip_stirshaken_fetches|fetch_ua|TEXT DEFAULT NULL|0"
)
# widening may copy the table: done here only below this many rows
WIDEN_MAX_ROWS=${WIDEN_MAX_ROWS:-100000}
NODE_TABLES=(acc cdrs missed_calls)

printerr() { printf '\033[0;31m%s\033[0m\n' "$*" >&2; }
printwarn() { printf '\033[0;33m%s\033[0m\n' "$*" >&2; }
printdbg() { printf '\033[0;32m%s\033[0m\n' "$*"; }

usage() {
    echo "usage: $0 [-node <name>] [-dryrun]"
    echo "  -node    name stored in dsip_node for calls this host handles (default: short hostname)"
    echo "  -dryrun  print the SQL instead of running it"
}

while (( $# > 0 )); do
    case "$1" in
        -node|--node) NODE="$2"; shift 2 ;;
        --node=*) NODE="${1#*=}"; shift ;;
        -dryrun|--dry-run) DRYRUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 1 ;;
    esac
done

NODE=${NODE:-$(hostname -s)}
if ! [[ "$NODE" =~ ^[a-z0-9][a-z0-9.-]{0,63}$ ]]; then
    printerr "invalid node name: $NODE (lowercase letters, digits, dots and dashes)"
    exit 1
fi

# DB credentials: environment, else dsiprouter settings, else client defaults
if [[ -z "$ROOT_DB_USER" && -f "${DSIP_SYSTEM_CONFIG_DIR}/gui/settings.py" && -f "${PROJECT_DIR}/dsiprouter/dsip_lib.sh" ]]; then
    # shellcheck disable=SC1091
    . "${PROJECT_DIR}/dsiprouter/dsip_lib.sh"
    CONF="${DSIP_SYSTEM_CONFIG_DIR}/gui/settings.py"
    ROOT_DB_USER=$(getConfigAttrib 'ROOT_DB_USER' "$CONF")
    ROOT_DB_PASS=$(decryptConfigAttrib 'ROOT_DB_PASS' "$CONF")
    ROOT_DB_HOST=$(getConfigAttrib 'ROOT_DB_HOST' "$CONF")
    ROOT_DB_PORT=$(getConfigAttrib 'ROOT_DB_PORT' "$CONF")
    KAM_DB_NAME=${KAM_DB_NAME:-$(getConfigAttrib 'KAM_DB_NAME' "$CONF")}
fi
KAM_DB_NAME=${KAM_DB_NAME:-kamailio}

# the password goes in a defaults file on a pipe, not on the command line (ps)
db() {
    mysql --defaults-extra-file=<(
        echo '[client]'
        [[ -n "$ROOT_DB_USER" ]] && echo "user=${ROOT_DB_USER}"
        [[ -n "$ROOT_DB_PASS" ]] && echo "password=${ROOT_DB_PASS}"
        [[ -n "$ROOT_DB_HOST" ]] && echo "host=${ROOT_DB_HOST}"
        [[ -n "$ROOT_DB_PORT" ]] && echo "port=${ROOT_DB_PORT}"
    ) --database="$KAM_DB_NAME" "$@"
}
sql_str() { printf "'%s'" "${1//\'/\'\'}"; }
query() { db -N -B -e "$1"; }

if (( DRYRUN == 0 )); then
    if ! query 'SELECT 1' >/dev/null; then
        printerr "can not connect to the ${KAM_DB_NAME} database"
        exit 1
    fi
    if ! query "SELECT @@version" | grep -qi mariadb; then
        printerr 'this script needs MariaDB (IF NOT EXISTS on columns, indexes and functions)'
        exit 1
    fi
fi

# ---------------------------------------------------------------- build the SQL
SQL=$(
    echo "SET SESSION sql_log_bin = 0;"
    # IF NOT EXISTS skips are notes; warnings and errors still show
    echo "SET SESSION sql_notes = 0;"
    echo "SET SESSION lock_wait_timeout = ${LOCK_WAIT};"
    echo "SET SESSION innodb_lock_wait_timeout = ${LOCK_WAIT};"
    cat "${SCHEMA_DIR}/fork_schema.sql"
    echo
    echo "-- dsip_node: the host that handled the call. Rows written here get"
    echo "-- this host's name; existing rows were all written here too. A row"
    echo "-- replicated from another host keeps that host's name (row-based)."
    for T in "${NODE_TABLES[@]}"; do
        echo "ALTER TABLE \`${T}\` ADD COLUMN IF NOT EXISTS \`dsip_node\` VARCHAR(64) NOT NULL DEFAULT $(sql_str "$NODE")" \
             "COMMENT 'host that handled the call (resources/schema/apply.sh)', ALGORITHM=INSTANT;"
    done
    echo "ALTER TABLE \`cdrs\` ADD INDEX IF NOT EXISTS \`dsip_node_start\` (\`dsip_node\`, \`call_start_time\`), ALGORITHM=INPLACE, LOCK=NONE;"
)

if (( DRYRUN == 1 )); then
    echo "$SQL"
    for W in "${WIDEN[@]}"; do
        IFS='|' read -r T C TYPE WANT <<<"$W"
        echo "-- widen ${T}.${C} if narrower: ALTER TABLE \`${T}\` MODIFY \`${C}\` ${TYPE};"
    done
    exit 0
fi

printdbg "applying the fork schema to ${KAM_DB_NAME} (node ${NODE})"
if ! db --show-warnings <<<"$SQL"; then
    printerr 'fork schema not fully applied; it is safe to run again (dsiprouter schema)'
    exit 1
fi

# ---------------------------------------------------------- widen, never shrink
for W in "${WIDEN[@]}"; do
    IFS='|' read -r T C TYPE WANT <<<"$W"
    CUR=$(query "SELECT DATA_TYPE, IFNULL(CHARACTER_MAXIMUM_LENGTH, 0) FROM information_schema.columns
                 WHERE table_schema = DATABASE() AND table_name = $(sql_str "$T") AND column_name = $(sql_str "$C")")
    [[ -z "$CUR" ]] && continue
    read -r CUR_TYPE CUR_LEN <<<"$CUR"
    # TEXT holds more than any VARCHAR here; a wider VARCHAR is left alone
    if [[ "$CUR_TYPE" == *text ]] || { (( WANT > 0 )) && (( CUR_LEN >= WANT )); }; then
        continue
    fi
    ROWS=$(query "SELECT COUNT(*) FROM \`${T}\`")
    if (( ROWS > WIDEN_MAX_ROWS )); then
        printwarn "${T}.${C} is ${CUR_TYPE}(${CUR_LEN}), narrower than on other hosts; ${T} has ${ROWS} rows,"
        printwarn "widen it in a quiet window: ALTER TABLE ${T} MODIFY ${C} ${TYPE};"
        continue
    fi
    printdbg "widening ${T}.${C} (${CUR_TYPE}(${CUR_LEN}) -> ${TYPE})"
    if ! db -e "SET SESSION sql_log_bin = 0; SET SESSION lock_wait_timeout = ${LOCK_WAIT};
                ALTER TABLE \`${T}\` MODIFY \`${C}\` ${TYPE};"; then
        printerr "could not widen ${T}.${C}; it is safe to run again"
        exit 1
    fi
done

# ------------------------------------------------- dsip_node default check
for T in "${NODE_TABLES[@]}"; do
    CUR=$(query "SELECT COLUMN_DEFAULT FROM information_schema.columns
                 WHERE table_schema = DATABASE() AND table_name = $(sql_str "$T") AND column_name = 'dsip_node'")
    if [[ "$CUR" != "'${NODE}'" ]]; then
        printwarn "${T}.dsip_node defaults to ${CUR}, not '${NODE}' (DB copied from another host?)."
        printwarn "If this host is ${NODE}: ALTER TABLE ${T} ALTER dsip_node SET DEFAULT '${NODE}';"
    fi
done

printdbg 'fork schema applied'
exit 0
