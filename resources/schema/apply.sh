#!/usr/bin/env bash
#
# Bring this host's kamailio DB up to the fork's full schema.
#
# Each host only had the tables of the features it runs (LCR and call
# records on one, OCN fraud and AI screening on the other). This creates
# whatever is missing, never drops or rewrites a table or a row, and is safe
# to run again. The one object it replaces is the kamailio_cdrs procedure. dsiprouter.sh runs it after an upgrade's migrate.sh; run it by hand
# with:   dsiprouter schema [-node <name>] [-dryrun]
#
#   1. fork_schema.sql: missing tables, columns, views, functions, indexes
#   2. dsip_node on acc, cdrs and missed_calls: which host handled the call
#   3. widen the few columns whose type differs between hosts (never shrink)
#   4. an index on the time column of the call-record tables that
#      scripts/peer_records.py copies by time (it pages by that column)
#   5. kamailio_cdrs.sql: the procedure that turns acc rows into cdrs rows
#      (DROP/CREATE PROCEDURE only); it reads the fork's acc/cdrs columns,
#      so it is loaded here, after they exist, and not by the cdr module
#
# Everything runs with sql_log_bin=0: schema is applied on each host by this
# script, never replicated (dsip_node's default is this host's own name).
# Column adds are ALGORITHM=INSTANT and indexes are built online, but every
# ALTER still needs a moment of exclusive metadata lock (index builds: at the
# start and at the end), and while it waits for one, queries on that table
# queue behind it, Kamailio's acc inserts included. lock_wait_timeout bounds
# that wait to LOCK_WAIT seconds: the ALTER then fails (an unfinished index
# build is rolled back) and the script stops; run it again in a quieter
# moment. The mysql client stops at the first error, so a failed run leaves
# the statements before it applied and the rest for the next run.
#
# DB access: ROOT_DB_* / KAM_DB_NAME from the environment (set by
# dsiprouter.sh), then the dsiprouter settings for anything unset, then the
# local client defaults (e.g. root over the unix socket).

set -o pipefail

SCHEMA_DIR=$(dirname "$(readlink -f "$0")")
PROJECT_DIR=${NEW_PROJECT_DIR:-${DSIP_PROJECT_DIR:-$(readlink -f "${SCHEMA_DIR}/../..")}}
DSIP_SYSTEM_CONFIG_DIR=${DSIP_SYSTEM_CONFIG_DIR:-/etc/dsiprouter}
LOCK_WAIT=${LOCK_WAIT:-5}
# widening may copy the table: done here only below this many rows
WIDEN_MAX_ROWS=${WIDEN_MAX_ROWS:-100000}
NODE=''
DRYRUN=0

# columns whose type differs between hosts, only ever widened:
#   table|column|column definition|length (0 for TEXT)
WIDEN=(
    "missed_calls|sip_reason|VARCHAR(255) NOT NULL DEFAULT ''|255"
    "dsip_stirshaken_fetches|fetch_ua|TEXT DEFAULT NULL|0"
    # Kamailio's stock acc (a fresh install) has 128; the fork writes longer reasons
    "acc|sip_reason|VARCHAR(255) NOT NULL DEFAULT ''|255"
)
NODE_TABLES=(acc cdrs missed_calls)
# updated-in-place tables scripts/peer_records.py copies by time column
# (TABLES entries with no id column there); the index keeps each run from
# scanning and sorting the table, on this host and on the receiving one.
#   table|time column
TS_INDEXES=(
    "dsip_decline_log|updated_at"
    "dsip_call_recordings|matched_at"
    "dsip_media_ip_quality|updated_at"
    "dsip_stirshaken_verification|fetch_at"
    "ai_screening_call_details|updated_at"
    "ocn_flagged_calls|flagged_at"
)

usage() {
    echo "usage: $0 [-node <name>] [-dryrun]"
    echo "  -node    name stored in dsip_node for calls this host handles (default: short hostname)"
    echo "  -dryrun  print the SQL instead of running it"
}

while (( $# > 0 )); do
    case "$1" in
        -node|--node)
            if (( $# < 2 )) || [[ -z "$2" ]]; then
                usage >&2
                exit 1
            fi
            NODE="$2"
            shift 2
            ;;
        --node=*)
            NODE="${1#*=}"
            [[ -z "$NODE" ]] && { usage >&2; exit 1; }
            shift
            ;;
        -dryrun|--dry-run) DRYRUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 1 ;;
    esac
done

# stderr printers (dsip_lib.sh, sourced below, has stdout ones)
err() { printf '\033[0;31m%s\033[0m\n' "$*" >&2; }
warn() { printf '\033[0;33m%s\033[0m\n' "$*" >&2; }
info() { printf '\033[0;32m%s\033[0m\n' "$*" >&2; }

# no leading zeros (bash reads them as octal); MariaDB refuses a 0 lock wait
if ! [[ "$LOCK_WAIT" =~ ^[1-9][0-9]{0,7}$ && "$WIDEN_MAX_ROWS" =~ ^(0|[1-9][0-9]{0,11})$ ]]; then
    err 'LOCK_WAIT must be a whole number of seconds from 1, WIDEN_MAX_ROWS a whole number'
    exit 1
fi
SESSION="SET SESSION sql_log_bin = 0; SET SESSION lock_wait_timeout = ${LOCK_WAIT}; SET SESSION innodb_lock_wait_timeout = ${LOCK_WAIT};"
NODE=${NODE:-$(hostname -s | tr '[:upper:]' '[:lower:]')}
if ! [[ "$NODE" =~ ^[a-z0-9][a-z0-9.-]{0,63}$ ]]; then
    err "invalid node name: $NODE (lowercase letters, digits, dots and dashes)"
    exit 1
fi
for F in fork_schema.sql kamailio_cdrs.sql; do
    if ! [[ -r "${SCHEMA_DIR}/${F}" ]]; then
        err "can not read ${SCHEMA_DIR}/${F}"
        exit 1
    fi
done

sql_str() { printf "'%s'" "${1//\'/\'\'}"; }

# ---------------------------------------------------------------- build the SQL
SQL=$(
    echo "${SESSION}"
    # IF NOT EXISTS skips are notes; warnings and errors still show
    echo "SET SESSION sql_notes = 0;"
    cat "${SCHEMA_DIR}/fork_schema.sql" || exit 1
    echo
    echo "-- dsip_node: the host that handled the call. Rows written here get"
    echo "-- this host's name; existing rows were all written here too. A row"
    echo "-- replicated from another host keeps that host's name (row-based)."
    for T in "${NODE_TABLES[@]}"; do
        echo "ALTER TABLE \`${T}\` ADD COLUMN IF NOT EXISTS \`dsip_node\` VARCHAR(64) NOT NULL DEFAULT $(sql_str "$NODE")" \
             "COMMENT 'host that handled the call (resources/schema/apply.sh)', ALGORITHM=INSTANT;"
    done
    echo "ALTER TABLE \`cdrs\` ADD INDEX IF NOT EXISTS \`dsip_node_start\` (\`dsip_node\`, \`call_start_time\`), ALGORITHM=INPLACE, LOCK=NONE;"
    for W in "${TS_INDEXES[@]}"; do
        IFS='|' read -r T C <<<"$W"
        echo "ALTER TABLE \`${T}\` ADD INDEX IF NOT EXISTS \`dsip_peer_ts\` (\`${C}\`), ALGORITHM=INPLACE, LOCK=NONE;"
    done
    echo
    cat "${SCHEMA_DIR}/kamailio_cdrs.sql" || exit 1
) || { err 'failed building the SQL'; exit 1; }

if (( DRYRUN == 1 )); then
    echo "$SQL"
    for W in "${WIDEN[@]}"; do
        IFS='|' read -r T C TYPE _ <<<"$W"
        echo "-- widen ${T}.${C} if narrower: ${SESSION} ALTER TABLE \`${T}\` MODIFY \`${C}\` ${TYPE};"
    done
    exit 0
fi

# ------------------------------------------------------------- DB credentials
if [[ -f "${DSIP_SYSTEM_CONFIG_DIR}/gui/settings.py" && -f "${PROJECT_DIR}/dsiprouter/dsip_lib.sh" ]] &&
   [[ -z "$ROOT_DB_USER" || -z "$KAM_DB_NAME" ]]; then
    # shellcheck disable=SC1091
    . "${PROJECT_DIR}/dsiprouter/dsip_lib.sh"
    CONF="${DSIP_SYSTEM_CONFIG_DIR}/gui/settings.py"
    # only what the environment did not set
    if [[ -z "$ROOT_DB_USER" ]]; then
        ROOT_DB_USER=$(getConfigAttrib 'ROOT_DB_USER' "$CONF")
        ROOT_DB_PASS=${ROOT_DB_PASS:-$(decryptConfigAttrib 'ROOT_DB_PASS' "$CONF")}
    fi
    ROOT_DB_HOST=${ROOT_DB_HOST:-$(getConfigAttrib 'ROOT_DB_HOST' "$CONF")}
    ROOT_DB_PORT=${ROOT_DB_PORT:-$(getConfigAttrib 'ROOT_DB_PORT' "$CONF")}
    KAM_DB_NAME=${KAM_DB_NAME:-$(getConfigAttrib 'KAM_DB_NAME' "$CONF")}
fi
KAM_DB_NAME=${KAM_DB_NAME:-kamailio}

# settings.py is writable by the dsiprouter user and this runs as root: a
# line break in a value would add options of its own to the defaults file
# below (option files are read line by line)
for V in "$ROOT_DB_USER" "$ROOT_DB_PASS" "$ROOT_DB_HOST" "$ROOT_DB_PORT" "$KAM_DB_NAME"; do
    if [[ "$V" == *[$'\n\r']* ]]; then
        err 'a DB connection setting holds a line break; refusing to use it'
        exit 1
    fi
done
if [[ -n "$ROOT_DB_PORT" ]] && ! [[ "$ROOT_DB_PORT" =~ ^[1-9][0-9]{0,4}$ ]]; then
    err "invalid ROOT_DB_PORT: ${ROOT_DB_PORT}"
    exit 1
fi

# an option-file value, quoted: # starts a comment, \ and " are escapes
opt_val() {
    local V=${1//\\/\\\\}
    printf '"%s"' "${V//\"/\\\"}"
}
# the password goes in a defaults file on a pipe, not on the command line (ps).
# --local-infile=0: the server named in settings.py can not make this root
# client send it a local file
db() {
    mysql --defaults-extra-file=<(
        echo '[client]'
        [[ -n "$ROOT_DB_USER" ]] && echo "user=$(opt_val "$ROOT_DB_USER")"
        [[ -n "$ROOT_DB_PASS" ]] && echo "password=$(opt_val "$ROOT_DB_PASS")"
        [[ -n "$ROOT_DB_HOST" ]] && echo "host=$(opt_val "$ROOT_DB_HOST")"
        [[ -n "$ROOT_DB_PORT" ]] && echo "port=$(opt_val "$ROOT_DB_PORT")"
    ) --local-infile=0 --database="$KAM_DB_NAME" "$@"
}
query() { db -N -B -e "$1"; }

if ! VERSION=$(query 'SELECT @@version'); then
    err "can not connect to the ${KAM_DB_NAME} database"
    exit 1
fi
if [[ "$VERSION" != *MariaDB* ]]; then
    err 'this script needs MariaDB (IF NOT EXISTS on columns, indexes and functions)'
    exit 1
fi

info "applying the fork schema to ${KAM_DB_NAME} (node ${NODE})"
if ! db --show-warnings <<<"$SQL"; then
    err 'fork schema not fully applied; it is safe to run again (dsiprouter schema)'
    exit 1
fi

# ---------------------------------------------------------- widen, never shrink
for W in "${WIDEN[@]}"; do
    IFS='|' read -r T C TYPE WANT <<<"$W"
    if ! CUR=$(query "SELECT DATA_TYPE, IFNULL(CHARACTER_MAXIMUM_LENGTH, 0) FROM information_schema.columns
                      WHERE table_schema = DATABASE() AND table_name = $(sql_str "$T") AND column_name = $(sql_str "$C")"); then
        err "could not read the type of ${T}.${C}"
        exit 1
    fi
    [[ -z "$CUR" ]] && continue
    read -r CUR_TYPE CUR_LEN <<<"$CUR"
    # what the DB server sent goes into arithmetic below: numbers only
    if ! [[ "$CUR_TYPE" =~ ^[a-z]+$ && "$CUR_LEN" =~ ^[0-9]{1,12}$ ]]; then
        err "unexpected type for ${T}.${C} from the DB server"
        exit 1
    fi
    # TEXT holds more than any VARCHAR here (TINYTEXT does not); a wider
    # VARCHAR is left alone
    if [[ "$CUR_TYPE" =~ ^(text|mediumtext|longtext)$ ]] || { (( WANT > 0 )) && (( 10#$CUR_LEN >= WANT )); }; then
        continue
    fi
    # bounded: stops counting past the limit instead of scanning a big table
    if ! ROWS=$(query "SELECT COUNT(*) FROM (SELECT 1 FROM \`${T}\` LIMIT $((WIDEN_MAX_ROWS + 1))) AS t") ||
       ! [[ "$ROWS" =~ ^[0-9]{1,12}$ ]]; then
        err "could not count the rows of ${T}"
        exit 1
    fi
    if (( 10#$ROWS > WIDEN_MAX_ROWS )); then
        warn "${T}.${C} is ${CUR_TYPE}(${CUR_LEN}), narrower than on other hosts; ${T} has more than ${WIDEN_MAX_ROWS} rows."
        warn "Widen it in a quiet window (it may copy the table): ${SESSION} ALTER TABLE \`${T}\` MODIFY \`${C}\` ${TYPE};"
        continue
    fi
    info "widening ${T}.${C} (${CUR_TYPE}(${CUR_LEN}) -> ${TYPE})"
    if ! db -e "${SESSION} ALTER TABLE \`${T}\` MODIFY \`${C}\` ${TYPE};"; then
        err "could not widen ${T}.${C}; it is safe to run again"
        exit 1
    fi
done

# ------------------------------------------------- dsip_node default check
for T in "${NODE_TABLES[@]}"; do
    if ! CUR=$(query "SELECT COLUMN_DEFAULT FROM information_schema.columns
                      WHERE table_schema = DATABASE() AND table_name = $(sql_str "$T") AND column_name = 'dsip_node'"); then
        err "could not read ${T}.dsip_node"
        exit 1
    fi
    if [[ "$CUR" != "'${NODE}'" ]]; then
        warn "${T}.dsip_node defaults to ${CUR}, not '${NODE}' (DB copied from another host?)."
        warn "If this host is ${NODE}: ${SESSION} ALTER TABLE \`${T}\` ALTER \`dsip_node\` SET DEFAULT '${NODE}';"
    fi
done

info 'fork schema applied'
exit 0
