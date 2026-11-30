#!/usr/bin/env bash
#
# Row-change audit for this host's kamailio DB (see audit_sql.py).
#
#   1. schema dsip_audit with row_changes (written by the triggers) and
#      gui_requests (written by the GUI, gui/util/audit.py)
#   2. the application account (KAM_DB_USER) gets SELECT on dsip_audit.*
#      and INSERT on dsip_audit.gui_requests only: it has ALL on kamailio.*,
#      so the audit tables live outside kamailio, where it can't change or
#      delete them, nor add rows to row_changes
#   3. AFTER INSERT/UPDATE/DELETE triggers audit_<table>_<ins|upd|del> on the
#      audited tables this host has, built from their current columns
#
# Run it as root, and again after every schema change (dsiprouter schema,
# an upgrade): a trigger built before a column was added doesn't log it.
# Re-running replaces the triggers (CREATE OR REPLACE, no gap) and drops
# audit triggers of tables no longer audited; rows are never touched.
#
#   apply.sh [-node <name>] [-dryrun]   create / refresh
#   apply.sh -remove [-dryrun]          drop the audit triggers (data stays)
#
# The triggers run as their definer: the DB account this script connects
# with (root@localhost over the unix socket on a default install). That
# account must keep INSERT on dsip_audit.row_changes; if it is dropped the
# triggers skip the audit row (they never fail the original write).
#
# Everything runs with sql_log_bin=0, like resources/schema/apply.sh: each
# host builds its own audit, nothing here is replicated. Trigger rows are
# written to the binlog with the change that fired them (binlog_format=ROW):
# a receiver whose replicate_do_table filters list only kamailio tables
# ignores them, and triggers don't fire for replicated row events
# (slave_run_triggers_for_rbr=NO), so each host audits its own writes.
#
# CREATE/DROP TRIGGER need a moment of exclusive metadata lock on the table;
# lock_wait_timeout bounds the wait to LOCK_WAIT seconds, then the statement
# fails and the script stops: run it again in a quieter moment.
#
# DB access: ROOT_DB_* from the environment only, else the local client
# defaults (root over the unix socket). KAM_DB_NAME / KAM_DB_USER from the
# environment, then the dsiprouter settings.

set -o pipefail

AUDIT_DIR=$(dirname "$(readlink -f "$0")")
PROJECT_DIR=${NEW_PROJECT_DIR:-${DSIP_PROJECT_DIR:-$(readlink -f "${AUDIT_DIR}/../..")}}
DSIP_SYSTEM_CONFIG_DIR=${DSIP_SYSTEM_CONFIG_DIR:-/etc/dsiprouter}
LOCK_WAIT=${LOCK_WAIT:-5}
NODE=''
DRYRUN=0
REMOVE=0

usage() {
    echo "usage: $0 [-node <name>] [-dryrun] [-remove]"
    echo "  -node    name stored in dsip_node of the audit rows (default: short hostname)"
    echo "  -dryrun  print the SQL instead of running it (still reads the table definitions)"
    echo "  -remove  drop the audit triggers; the audit tables and their rows stay"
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
        -remove|--remove) REMOVE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 1 ;;
    esac
done

err() { printf '\033[0;31m%s\033[0m\n' "$*" >&2; }
warn() { printf '\033[0;33m%s\033[0m\n' "$*" >&2; }
info() { printf '\033[0;32m%s\033[0m\n' "$*" >&2; }

if ! [[ "$LOCK_WAIT" =~ ^[1-9][0-9]{0,7}$ ]]; then
    err 'LOCK_WAIT must be a whole number of seconds from 1'
    exit 1
fi
SESSION="SET SESSION sql_log_bin = 0; SET SESSION lock_wait_timeout = ${LOCK_WAIT}; SET SESSION innodb_lock_wait_timeout = ${LOCK_WAIT};"
NODE=${NODE:-$(hostname -s | tr '[:upper:]' '[:lower:]')}
if ! [[ "$NODE" =~ ^[a-z0-9][a-z0-9.-]{0,63}$ ]]; then
    err "invalid node name: $NODE (lowercase letters, digits, dots and dashes)"
    exit 1
fi
if ! command -v python3 >/dev/null; then
    err 'python3 is needed to build the audit SQL'
    exit 1
fi
# -I: no PYTHON* variables, no user site, not the script's directory on sys.path
gen() { python3 -I "${AUDIT_DIR}/audit_sql.py" "$@"; }

# ------------------------------------------------------------- DB credentials
if [[ -f "${DSIP_SYSTEM_CONFIG_DIR}/gui/settings.py" && -f "${PROJECT_DIR}/dsiprouter/dsip_lib.sh" ]] &&
   [[ -z "$ROOT_DB_USER" || -z "$KAM_DB_NAME" || -z "$KAM_DB_USER" ]]; then
    # shellcheck disable=SC1091
    . "${PROJECT_DIR}/dsiprouter/dsip_lib.sh"
    CONF="${DSIP_SYSTEM_CONFIG_DIR}/gui/settings.py"
    # Only the names come from settings.py. The DB root login never does:
    # the dsiprouter user can rewrite that file, and pointing ROOT_DB_HOST at
    # its own server would collect the root password on the next run. Root
    # connects over the local socket unless the environment says otherwise.
    KAM_DB_NAME=${KAM_DB_NAME:-$(getConfigAttrib 'KAM_DB_NAME' "$CONF")}
    KAM_DB_USER=${KAM_DB_USER:-$(getConfigAttrib 'KAM_DB_USER' "$CONF")}
fi
KAM_DB_NAME=${KAM_DB_NAME:-kamailio}
KAM_DB_USER=${KAM_DB_USER:-kamailio}

# settings.py is writable by the dsiprouter user and this runs as root: a
# line break in a value would add options of its own to the defaults file
for V in "$ROOT_DB_USER" "$ROOT_DB_PASS" "$ROOT_DB_HOST" "$ROOT_DB_PORT" "$KAM_DB_NAME" "$KAM_DB_USER"; do
    if [[ "$V" == *[$'\n\r']* ]]; then
        err 'a DB connection setting holds a line break; refusing to use it'
        exit 1
    fi
done
if [[ -n "$ROOT_DB_PORT" ]] && ! [[ "$ROOT_DB_PORT" =~ ^[1-9][0-9]{0,4}$ ]]; then
    err "invalid ROOT_DB_PORT: ${ROOT_DB_PORT}"
    exit 1
fi
# both go into SQL below
if ! [[ "$KAM_DB_USER" =~ ^[A-Za-z0-9_.-]{1,80}$ && "$KAM_DB_NAME" =~ ^[A-Za-z0-9_]{1,64}$ ]]; then
    err 'KAM_DB_USER or KAM_DB_NAME has unexpected characters'
    exit 1
fi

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
    err 'this script needs MariaDB (CREATE OR REPLACE TRIGGER, JSON_OBJECT)'
    exit 1
fi

TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT

# audit triggers already in this DB (validated by audit_sql.py)
if ! query "$(gen stale-query)" >"${TMP}/existing"; then
    err 'could not list the existing audit triggers'
    exit 1
fi

# ------------------------------------------------------------------- -remove
if (( REMOVE == 1 )); then
    if ! SQL=$(gen remove <"${TMP}/existing"); then
        err 'unexpected trigger names from the DB server; nothing removed'
        exit 1
    fi
    if (( DRYRUN == 1 )); then
        printf '%s\n%s' "$SESSION" "$SQL"
        exit 0
    fi
    info "removing the audit triggers from ${KAM_DB_NAME} (dsip_audit and its rows stay)"
    if ! db --show-warnings <<<"${SESSION}"$'\n'"SET SESSION sql_notes = 0;"$'\n'"${SQL}"; then
        err 'not all audit triggers removed; it is safe to run again'
        exit 1
    fi
    info 'audit triggers removed'
    exit 0
fi

# ---------------------------------------------------------------- build the SQL
if ! query "$(gen columns-query)" >"${TMP}/columns"; then
    err 'could not read the audited tables from information_schema'
    exit 1
fi
if ! query "SELECT user, host FROM mysql.user WHERE user = '${KAM_DB_USER}'" >"${TMP}/accounts"; then
    err 'could not read the application accounts from mysql.user'
    exit 1
fi
SQL=$(
    echo "${SESSION}"
    echo "SET SESSION sql_notes = 0;"
    gen schema --node "$NODE" || exit 1
    gen grants --user "$KAM_DB_USER" <"${TMP}/accounts" || exit 1
    gen triggers --stale "${TMP}/existing" <"${TMP}/columns" || exit 1
) || { err 'failed building the SQL (see the line above)'; exit 1; }

if (( DRYRUN == 1 )); then
    echo "$SQL"
    exit 0
fi

info "applying the row-change audit to ${KAM_DB_NAME} (node ${NODE})"
if ! db --show-warnings <<<"$SQL"; then
    err 'audit not fully applied; it is safe to run again'
    exit 1
fi

# The application account holds ALL on the kamailio DB, which includes
# TRIGGER: it could drop these triggers and stop the audit unseen. Nothing
# in the GUI creates or drops triggers (upstream's dr_* triggers are created
# by the installer as root).
while IFS=$'\t' read -r U H; do
    [[ "$U" == "$KAM_DB_USER" && "$H" =~ ^[A-Za-z0-9_.:%-]{1,255}$ ]] || continue
    # no such grant (account without a DB-level grant) is fine
    db -e "${SESSION} REVOKE TRIGGER ON \`${KAM_DB_NAME}\`.* FROM '${U}'@'${H}'" 2>/dev/null || true
done <"${TMP}/accounts"
STILL=$(query "SELECT GRANTEE FROM information_schema.SCHEMA_PRIVILEGES
               WHERE GRANTEE LIKE '''${KAM_DB_USER//_/\\_}''@%' AND TABLE_SCHEMA = '${KAM_DB_NAME}' AND PRIVILEGE_TYPE = 'TRIGGER'
               UNION SELECT GRANTEE FROM information_schema.USER_PRIVILEGES
               WHERE GRANTEE LIKE '''${KAM_DB_USER//_/\\_}''@%' AND PRIVILEGE_TYPE = 'TRIGGER'")
if [[ -n "$STILL" ]]; then
    err "the application account can still drop the audit triggers (TRIGGER held by: ${STILL//$'\n'/ });"
    err "revoke it by hand. Note: dsiprouter install and upgrade grant ALL again, so re-run this script after them."
    exit 1
fi

# ------------------------------------------------------------------- checks
WANT=$(gen triggers <"${TMP}/columns" | grep -c '^CREATE OR REPLACE ')
if ! HAVE=$(query "SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE()
                   AND TRIGGER_NAME LIKE 'audit\\_%'") || [[ "$HAVE" != "$WANT" ]]; then
    warn "expected ${WANT} audit triggers in ${KAM_DB_NAME}, found ${HAVE:-none}"
fi
# anything beyond SELECT on dsip_audit (and INSERT on gui_requests) lets the
# application account rewrite or forge the audit: on dsip_audit itself, on
# row_changes, or on every DB (*.*)
EXTRA=$(query "SELECT DISTINCT CONCAT(GRANTEE, ' ', PRIVILEGE_TYPE, ' ON ', TABLE_SCHEMA, '.*')
               FROM information_schema.SCHEMA_PRIVILEGES
               WHERE GRANTEE LIKE '''${KAM_DB_USER//_/\\_}''@%' AND TABLE_SCHEMA IN ('dsip_audit', 'dsip\\_audit')
                 AND PRIVILEGE_TYPE <> 'SELECT'
               UNION
               SELECT DISTINCT CONCAT(GRANTEE, ' ', PRIVILEGE_TYPE, ' ON ', TABLE_SCHEMA, '.', TABLE_NAME)
               FROM information_schema.TABLE_PRIVILEGES
               WHERE GRANTEE LIKE '''${KAM_DB_USER//_/\\_}''@%' AND TABLE_SCHEMA = 'dsip_audit'
                 AND NOT (TABLE_NAME = 'gui_requests' AND PRIVILEGE_TYPE = 'INSERT')
               UNION
               SELECT DISTINCT CONCAT(GRANTEE, ' ', PRIVILEGE_TYPE, ' ON ', TABLE_SCHEMA, '.*')
               FROM information_schema.SCHEMA_PRIVILEGES
               WHERE GRANTEE LIKE '''${KAM_DB_USER//_/\\_}''@%' AND TABLE_SCHEMA = '${KAM_DB_NAME}'
                 AND PRIVILEGE_TYPE = 'TRIGGER'
               UNION
               SELECT DISTINCT CONCAT(GRANTEE, ' ', PRIVILEGE_TYPE, ' ON *.*')
               FROM information_schema.USER_PRIVILEGES
               WHERE GRANTEE LIKE '''${KAM_DB_USER//_/\\_}''@%' AND PRIVILEGE_TYPE <> 'USAGE'")
if [[ -n "$EXTRA" ]]; then
    warn "the application account can change the audit tables; revoke these grants:"
    warn "$EXTRA"
fi
for T in row_changes gui_requests; do
    CUR=$(query "SELECT COLUMN_DEFAULT FROM information_schema.columns
                 WHERE table_schema = 'dsip_audit' AND table_name = '${T}' AND column_name = 'dsip_node'")
    if [[ "$CUR" != "'${NODE}'" ]]; then
        warn "dsip_audit.${T}.dsip_node defaults to ${CUR}, not '${NODE}' (DB copied from another host?)."
        warn "If this host is ${NODE}: ${SESSION} ALTER TABLE dsip_audit.${T} ALTER dsip_node SET DEFAULT '${NODE}';"
    fi
done

info "row-change audit applied (${WANT} triggers on the audited tables); restart the GUI to log its requests to dsip_audit.gui_requests"
exit 0
