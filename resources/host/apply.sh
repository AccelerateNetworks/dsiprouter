#!/usr/bin/env bash
#
# Put the fork's host-level files in place: the files Kamailio, cron and
# systemd use from outside the project directory. Safe to run again; never
# removes anything.
#
#   resources/host/apply.sh [-cron <profile>[,<profile>...]] [-service <name>[,<name>...]] [-dryrun]
#   dsiprouter hostfiles [same options]
#
# Always:
#   - kamailio/scripts/* -> /usr/local/bin (0755 root:root): the exec_avp
#     helpers kamailio.cfg calls (live LRN dip, CNAM dip) and the spool
#     drainer the hourly `ocnfraud lrnbackfill` job runs
#   - /var/spool/dsiprouter/lrn (0770 dsiprouter:kamailio): lrn-lookup.sh,
#     running as kamailio, drops its answers there; lrn-cache-write.py,
#     running as dsiprouter, drains it
#   - /etc/dsiprouter/lrn-api-id (0640 root:kamailio): the LRN API id for
#     lrn-lookup.sh, which can not read settings.py. Written from
#     BULKVS_LRN_API_ID in settings.py when the file is missing or empty;
#     never printed
#   - /var/lib/dsiprouter (1775 root:dsiprouter): the GUI's cron jobs keep
#     lock and state files there; root's files in it stay root's
#
# -cron: add the crontab lines of resources/host/cron/<profile>.cron that
#   are missing. A line is skipped when its key (the "#key:" comment above
#   it) is already in that user's crontab, so a host whose line differs is
#   left alone. Lines with an @VAR@ placeholder take VAR from the
#   environment (letters, digits and . _ / @ : + , = - only) and are skipped
#   when it is unset: with a warning, or as an error when the line's key
#   comment is "#key!:" (a job every such host needs).
#   Profiles: see the header of each file in resources/host/cron.
#
# -service: install and enable a unit from resources/systemd:
#   nginx-404-ban   bans addresses that probe the GUI vhost for missing pages
#
# -dryrun: print what would change, change nothing.

set -o pipefail

HOST_DIR=$(dirname "$(readlink -f "$0")")
PROJECT_DIR=${DSIP_PROJECT_DIR:-$(readlink -f "${HOST_DIR}/../..")}
DSIP_SYSTEM_CONFIG_DIR=${DSIP_SYSTEM_CONFIG_DIR:-/etc/dsiprouter}
BIN_DIR=/usr/local/bin
SPOOL_DIR=/var/spool/dsiprouter/lrn
LIB_DIR=/var/lib/dsiprouter
LRN_ID_FILE=${DSIP_SYSTEM_CONFIG_DIR}/lrn-api-id
SETTINGS=${DSIP_SYSTEM_CONFIG_DIR}/gui/settings.py
DRYRUN=0
PROFILES=()
SERVICES=()

err() { printf '\033[0;31m%s\033[0m\n' "$*" >&2; }
warn() { printf '\033[0;33m%s\033[0m\n' "$*" >&2; }
info() { printf '\033[0;32m%s\033[0m\n' "$*" >&2; }

usage() {
    echo "usage: $0 [-cron <profile>[,<profile>...]] [-service <name>[,<name>...]] [-dryrun]"
    echo "  profiles: $(cd "${HOST_DIR}/cron" && ls *.cron 2>/dev/null | sed 's/\.cron$//' | tr '\n' ' ')"
}

while (( $# > 0 )); do
    case "$1" in
        -cron|--cron)
            (( $# >= 2 )) || { usage >&2; exit 1; }
            IFS=',' read -r -a TMP <<<"$2"
            PROFILES+=("${TMP[@]}")
            shift 2
            ;;
        -service|--service)
            (( $# >= 2 )) || { usage >&2; exit 1; }
            IFS=',' read -r -a TMP <<<"$2"
            SERVICES+=("${TMP[@]}")
            shift 2
            ;;
        -dryrun|--dry-run) DRYRUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 1 ;;
    esac
done

if (( DRYRUN == 0 )) && (( $(id -u) != 0 )); then
    err 'must be run as root (or with -dryrun)'
    exit 1
fi
for P in "${PROFILES[@]}"; do
    if ! [[ "$P" =~ ^[a-z0-9-]+$ && -r "${HOST_DIR}/cron/${P}.cron" ]]; then
        err "unknown cron profile: $P"
        usage >&2
        exit 1
    fi
done
for U in "${SERVICES[@]}"; do
    case "$U" in
        nginx-404-ban) ;;
        *) err "unknown service: $U"; usage >&2; exit 1 ;;
    esac
done

run() {
    if (( DRYRUN == 1 )); then
        echo "would run: $*"
    else
        "$@"
    fi
}

RC=0

# ------------------------------------------------- Kamailio exec helpers
for F in "${PROJECT_DIR}"/kamailio/scripts/*; do
    [[ -f "$F" ]] || continue
    DEST="${BIN_DIR}/$(basename "$F")"
    if ! cmp -s "$F" "$DEST" 2>/dev/null; then
        run install -m 0755 -o root -g root "$F" "$DEST" || RC=1
    fi
done

# ------------------------------------------------------ dirs and the LRN id
if getent group kamailio >/dev/null && getent passwd dsiprouter >/dev/null; then
    run install -d -m 0755 -o root -g root /var/spool/dsiprouter || RC=1
    run install -d -m 0770 -o dsiprouter -g kamailio "$SPOOL_DIR" || RC=1
    if [[ -d "$LIB_DIR" ]]; then
        run chown root:dsiprouter "$LIB_DIR" || RC=1
        run chmod 1775 "$LIB_DIR" || RC=1
    else
        run install -d -m 1775 -o root -g dsiprouter "$LIB_DIR" || RC=1
    fi

    if [[ ! -s "$LRN_ID_FILE" ]]; then
        LRN_ID=''
        if [[ -r "$SETTINGS" ]]; then
            LRN_ID=$(sed -n "s/^BULKVS_LRN_API_ID *= *['\"]\([^'\"]*\)['\"].*/\1/p" "$SETTINGS" | head -n1)
        fi
        if [[ -z "$LRN_ID" ]]; then
            warn "BULKVS_LRN_API_ID is not set in ${SETTINGS}: live LRN dips stay off until ${LRN_ID_FILE} holds the id"
        elif (( DRYRUN == 1 )); then
            echo "would write ${LRN_ID_FILE} (0640 root:kamailio) from BULKVS_LRN_API_ID"
        else
            TMPF=$(mktemp "${DSIP_SYSTEM_CONFIG_DIR}/.lrn-api-id.XXXXXX") || RC=1
            if [[ -n "$TMPF" ]]; then
                printf '%s\n' "$LRN_ID" >"$TMPF" &&
                chown root:kamailio "$TMPF" && chmod 0640 "$TMPF" &&
                mv -f "$TMPF" "$LRN_ID_FILE" || { rm -f "$TMPF"; RC=1; }
            fi
        fi
    fi
else
    warn 'kamailio group or dsiprouter user missing: spool dir, lib dir and LRN id skipped (run after the install)'
fi

# ---------------------------------------------------------------- crontabs
# add_cron_line <user> <key> <line>
declare -A DRY_ADDED=()
add_cron_line() {
    local USER_NAME="$1" KEY="$2" LINE="$3" CUR
    [[ -n "${DRY_ADDED["${USER_NAME}|${KEY}"]}" ]] && return 0
    if ! CUR=$(crontab -u "$USER_NAME" -l 2>/dev/null); then
        # no crontab yet, or (dry run as non-root) one we may not read
        CUR=''
        if (( DRYRUN == 1 )) && (( $(id -u) != 0 )); then
            echo "would add to crontab ${USER_NAME} unless it is already there (not readable without root): ${LINE}"
            DRY_ADDED["${USER_NAME}|${KEY}"]=1
            return 0
        fi
    fi
    if grep -qF -- "$KEY" <<<"$CUR"; then
        if ! grep -qxF -- "$LINE" <<<"$CUR"; then
            warn "crontab ${USER_NAME}: a line with ${KEY} is already there and differs, left as is"
        fi
        return 0
    fi
    if (( DRYRUN == 1 )); then
        echo "would add to crontab ${USER_NAME}: ${LINE}"
        DRY_ADDED["${USER_NAME}|${KEY}"]=1
        return 0
    fi
    { [[ -n "$CUR" ]] && printf '%s\n' "$CUR"; printf '%s\n' "$LINE"; } | crontab -u "$USER_NAME" - || return 1
    info "crontab ${USER_NAME}: added ${KEY}"
}

# substitute @VAR@ from the environment; returns 1 when one is unset, 2 when
# one holds a character that could change the crontab line
expand_line() {
    local LINE="$1" VAR VAL
    while [[ "$LINE" =~ @([A-Z][A-Z0-9_]*)@ ]]; do
        VAR=${BASH_REMATCH[1]}
        VAL=${!VAR}
        if [[ -z "$VAL" ]]; then
            echo "$VAR"
            return 1
        fi
        if ! [[ "$VAL" =~ ^[A-Za-z0-9._/@:+,=-]+$ ]]; then
            echo "$VAR"
            return 2
        fi
        LINE=${LINE//@${VAR}@/${VAL}}
    done
    printf '%s' "$LINE"
}

for P in "${PROFILES[@]}"; do
    CRON_USER=root
    KEY=''
    REQUIRED=0
    while IFS= read -r L || [[ -n "$L" ]]; do
        if [[ "$L" =~ ^#\ user:\ ([a-z_][a-z0-9_-]*)$ ]]; then
            CRON_USER=${BASH_REMATCH[1]}
            continue
        fi
        if [[ "$L" =~ ^#key(!?):\ (.+)$ ]]; then
            KEY=${BASH_REMATCH[2]}
            REQUIRED=0
            [[ -n "${BASH_REMATCH[1]}" ]] && REQUIRED=1
            continue
        fi
        [[ -z "$L" || "$L" == \#* ]] && continue
        if [[ -z "$KEY" ]]; then
            err "${P}.cron: line without a #key: comment above it: ${L}"
            RC=1
            continue
        fi
        if ! getent passwd "$CRON_USER" >/dev/null; then
            err "${P}.cron: no user ${CRON_USER}"
            RC=1
            KEY=''
            continue
        fi
        LINE=$(expand_line "$L")
        case $? in
            0)  add_cron_line "$CRON_USER" "$KEY" "$LINE" || RC=1 ;;
            1)  if (( REQUIRED == 1 )); then
                    err "${P}.cron: ${KEY} not installed: set ${LINE} (needed on every such host)"
                    RC=1
                else
                    warn "${P}.cron: ${KEY} skipped: set ${LINE} to install it"
                fi
                ;;
            *)  err "${P}.cron: ${KEY} not installed: ${LINE} holds a character not allowed in a crontab line"
                RC=1
                ;;
        esac
        KEY=''
    done <"${HOST_DIR}/cron/${P}.cron"
done

# ---------------------------------------------------------------- services
for U in "${SERVICES[@]}"; do
    case "$U" in
        nginx-404-ban)
            run install -m 0755 -o root -g root "${PROJECT_DIR}/scripts/nginx_404_ban.py" "${BIN_DIR}/nginx-404-ban.py" || RC=1
            run install -m 0644 -o root -g root "${PROJECT_DIR}/resources/systemd/nginx-404-ban.service" \
                /etc/systemd/system/nginx-404-ban.service || RC=1
            run systemctl daemon-reload || RC=1
            run systemctl enable --now nginx-404-ban.service || RC=1
            ;;
    esac
done

exit $RC
