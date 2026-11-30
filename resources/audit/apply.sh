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
#   apply.sh [-node <name>] [-dbname <db>] [-dbuser <account>] [-dryrun]   create / refresh
#   apply.sh -remove [-dryrun]          drop the audit triggers (data stays)
#
# Known gap: the application account can still DROP or CREATE a table in the
# kamailio DB, which removes that table's triggers, and the server_audit
# plugin excludes that account (mariadb-server-audit.cnf), so it is not
# logged. Re-running this script restores the triggers; its trigger-count
# check at the end reports when some are missing.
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
# defaults (root over the unix socket). The database and the application
# account are 'kamailio' unless root's environment (KAM_DB_NAME,
# KAM_DB_USER) or -dbname / -dbuser say otherwise: settings.py is writable
# by the dsiprouter user and is not read here.

set -o pipefail

AUDIT_DIR=$(dirname "$(readlink -f "$0")")
LOCK_WAIT=${LOCK_WAIT:-5}
NODE=''
DRYRUN=0
REMOVE=0

usage() {
    echo "usage: $0 [-node <name>] [-dbname <db>] [-dbuser <account>] [-dryrun] [-remove]"
    echo "  -node    name stored in dsip_node of the audit rows (default: short hostname)"
    echo "  -dbname  the kamailio database (default: \$KAM_DB_NAME, else kamailio)"
    echo "  -dbuser  the application DB account (default: \$KAM_DB_USER, else kamailio)"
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
        -dbname|--dbname|-dbuser|--dbuser)
            if (( $# < 2 )) || [[ -z "$2" ]]; then
                usage >&2
                exit 1
            fi
            case "$1" in
                *dbname) KAM_DB_NAME="$2" ;;
                *) KAM_DB_USER="$2" ;;
            esac
            shift 2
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
KAM_DB_NAME=${KAM_DB_NAME:-kamailio}
KAM_DB_USER=${KAM_DB_USER:-kamailio}

# a line break in a value would add options of its own to the defaults file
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
# utf8mb4: the triggers keep the character_set_client / collation_connection
# they are created with.
# --local-infile=0: the server named in settings.py can not make this root
# client send it a local file
db() {
    mysql --defaults-extra-file=<(
        echo '[client]'
        [[ -n "$ROOT_DB_USER" ]] && echo "user=$(opt_val "$ROOT_DB_USER")"
        [[ -n "$ROOT_DB_PASS" ]] && echo "password=$(opt_val "$ROOT_DB_PASS")"
        [[ -n "$ROOT_DB_HOST" ]] && echo "host=$(opt_val "$ROOT_DB_HOST")"
        [[ -n "$ROOT_DB_PORT" ]] && echo "port=$(opt_val "$ROOT_DB_PORT")"
    ) --local-infile=0 --default-character-set=utf8mb4 --database="$KAM_DB_NAME" "$@"
}
query() { db -N -B -e "$1"; }

if ! VERSION=$(query 'SELECT @@version'); then
    err "can not connect to the ${KAM_DB_NAME} database (does it exist? is root's access set up?)"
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
if ! query "SELECT user, host FROM mysql.user WHERE user = '${KAM_DB_USER}' AND is_role = 'N'" >"${TMP}/accounts"; then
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

WANT=$(grep -c '^CREATE OR REPLACE ' <<<"$SQL")
if (( WANT == 0 )); then
    err "none of the audited tables exists in ${KAM_DB_NAME}: wrong database?"
    exit 1
fi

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
# by the installer as root). Grants are matched the way MariaDB does: a
# schema grant applies when the DB name is LIKE its pattern (wildcard and
# escaped-underscore grants), so every matching one is revoked.
GRANTEE_SQL="'''${KAM_DB_USER//_/\\_}''@%'"
trigger_grants() {
    query "SELECT 'schema', GRANTEE, TABLE_SCHEMA, '' FROM information_schema.SCHEMA_PRIVILEGES
           WHERE GRANTEE LIKE ${GRANTEE_SQL} AND PRIVILEGE_TYPE = 'TRIGGER' AND '${KAM_DB_NAME}' LIKE TABLE_SCHEMA
           UNION ALL SELECT 'table', GRANTEE, TABLE_SCHEMA, TABLE_NAME FROM information_schema.TABLE_PRIVILEGES
           WHERE GRANTEE LIKE ${GRANTEE_SQL} AND PRIVILEGE_TYPE = 'TRIGGER' AND TABLE_SCHEMA = '${KAM_DB_NAME}'
           UNION ALL SELECT 'global', GRANTEE, '*', '*' FROM information_schema.USER_PRIVILEGES
           WHERE GRANTEE LIKE ${GRANTEE_SQL} AND PRIVILEGE_TYPE = 'TRIGGER'"
}
if ! GRANTS=$(trigger_grants); then
    err 'could not read the TRIGGER grants of the application account'
    exit 1
fi
GRANTEE_RE="^'${KAM_DB_USER}'@'[A-Za-z0-9_.:%-]{1,255}'\$"
SCHEMA_RE='^[A-Za-z0-9_$%\-]{1,128}$'
TABLE_RE='^[A-Za-z0-9_$]{0,64}$'
while IFS=$'\t' read -r KIND G S T; do
    [[ -n "$KIND" && "$KIND" != global ]] || continue
    if ! [[ "$G" =~ $GRANTEE_RE && "$S" =~ $SCHEMA_RE && "$T" =~ $TABLE_RE ]]; then
        err "unexpected TRIGGER grant, revoke it by hand: ${KIND} ${G} ${S} ${T}"
        exit 1
    fi
    if [[ "$KIND" == table ]]; then
        TARGET="\`${S}\`.\`${T}\`"
    else
        TARGET="\`${S}\`.*"
    fi
    if ! db <<<"${SESSION} REVOKE TRIGGER ON ${TARGET} FROM ${G}"; then
        err "could not revoke TRIGGER on ${TARGET} from ${G}"
        exit 1
    fi
done <<<"$GRANTS"
if ! STILL=$(trigger_grants); then
    err 'could not re-read the TRIGGER grants of the application account'
    exit 1
fi
if [[ -n "$STILL" ]]; then
    err "the application account can still drop the audit triggers (TRIGGER held by: ${STILL//$'\n'/ });"
    err "revoke it by hand. Note: dsiprouter install and upgrade grant ALL again, so re-run this script after them."
    exit 1
fi
# a role granted to the account may carry TRIGGER too
if ! ROLES=$(query "SELECT DISTINCT Role FROM mysql.roles_mapping WHERE User = '${KAM_DB_USER}'"); then
    err 'could not read mysql.roles_mapping'
    exit 1
fi
if [[ -n "$ROLES" ]]; then
    warn "the application account has roles (${ROLES//$'\n'/ }): check that none grants TRIGGER or write access to dsip_audit"
fi

# ------------------------------------------------------------------- checks
if ! HAVE=$(query "SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE()
                   AND TRIGGER_NAME LIKE 'audit\\_%'"); then
    err 'could not count the audit triggers'
    exit 1
fi
if [[ "$HAVE" != "$WANT" ]]; then
    warn "expected ${WANT} audit triggers in ${KAM_DB_NAME}, found ${HAVE:-none}"
fi
# anything beyond SELECT on dsip_audit (and INSERT on gui_requests) lets the
# application account rewrite or forge the audit: on dsip_audit itself, on
# row_changes, or on every DB (*.*)
if ! EXTRA=$(query "SELECT DISTINCT CONCAT(GRANTEE, ' ', PRIVILEGE_TYPE, ' ON ', TABLE_SCHEMA, '.*')
               FROM information_schema.SCHEMA_PRIVILEGES
               WHERE GRANTEE LIKE ${GRANTEE_SQL} AND 'dsip_audit' LIKE TABLE_SCHEMA
                 AND PRIVILEGE_TYPE <> 'SELECT'
               UNION
               SELECT DISTINCT CONCAT(GRANTEE, ' ', PRIVILEGE_TYPE, ' ON ', TABLE_SCHEMA, '.', TABLE_NAME)
               FROM information_schema.TABLE_PRIVILEGES
               WHERE GRANTEE LIKE ${GRANTEE_SQL} AND TABLE_SCHEMA = 'dsip_audit'
                 AND NOT (TABLE_NAME = 'gui_requests' AND PRIVILEGE_TYPE = 'INSERT')
               UNION
               SELECT DISTINCT CONCAT(GRANTEE, ' ', PRIVILEGE_TYPE, ' ON *.*')
               FROM information_schema.USER_PRIVILEGES
               WHERE GRANTEE LIKE ${GRANTEE_SQL} AND PRIVILEGE_TYPE <> 'USAGE'"); then
    err 'could not read the application account grants on dsip_audit'
    exit 1
fi
if [[ -n "$EXTRA" ]]; then
    warn "the application account can change the audit tables; revoke these grants:"
    warn "$EXTRA"
fi
for T in row_changes gui_requests; do
    if ! CUR=$(query "SELECT COLUMN_DEFAULT FROM information_schema.columns
                      WHERE table_schema = 'dsip_audit' AND table_name = '${T}' AND column_name = 'dsip_node'"); then
        err "could not read dsip_audit.${T}"
        exit 1
    fi
    if [[ "$CUR" != "'${NODE}'" ]]; then
        warn "dsip_audit.${T}.dsip_node defaults to ${CUR}, not '${NODE}' (DB copied from another host?)."
        warn "If this host is ${NODE}: ${SESSION} ALTER TABLE dsip_audit.${T} ALTER dsip_node SET DEFAULT '${NODE}';"
    fi
done

info "row-change audit applied (${WANT} triggers on the audited tables); restart the GUI to log its requests to dsip_audit.gui_requests"
exit 0
