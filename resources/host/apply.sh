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
#   - /var/log/dsiprouter/cron (0755 dsiprouter:dsiprouter): logs of the
#     dsiprouter user's cron jobs
#
# -cron: add the crontab lines of resources/host/cron/<profile>.cron that
#   are missing. A line is skipped when a job matching its key (the "#key:"
#   comment above it: the script's file name, then words the line must have,
#   "!word" for words it must not have) is in any crontab, /etc/crontab or
#   /etc/cron.d, so a host whose line differs is left alone. "#replaces: <key>"
#   names a job the line runs in place of another profile's line: that line
#   is then skipped, or this one refused while that one is installed. A
#   crontab that can not be read (other than "no crontab for") fails the run
#   and is never overwritten. Lines with an @VAR@ placeholder take VAR from the
#   environment (letters, digits and . _ / @ : + , = - only) and are skipped
#   when it is unset: with a warning, or as an error when the line's key
#   comment is "#key!:" (a job every such host needs).
#   Profiles: see the header of each file in resources/host/cron.
#
# -service: install and enable a unit from resources/systemd:
#   nginx-404-ban   bans addresses that probe the GUI vhost for missing pages;
#                   /etc/default/nginx-404-ban gets the GUI port (DSIP_PORT)
#                   when it does not exist yet
#
# -saved: also apply the cron profiles an earlier run on this host applied
#   (recorded in ${DSIP_SYSTEM_CONFIG_DIR}/host-cron-profiles), so an upgrade or
#   a reinstall that keeps /etc/dsiprouter puts the role's jobs back.
#
# -dryrun: print what would change, change nothing.

set -o pipefail

HOST_DIR=$(dirname "$(readlink -f "$0")")
PROJECT_DIR=${DSIP_PROJECT_DIR:-$(readlink -f "${HOST_DIR}/../..")}
DSIP_SYSTEM_CONFIG_DIR=${DSIP_SYSTEM_CONFIG_DIR:-/etc/dsiprouter}
BIN_DIR=/usr/local/bin
SPOOL_DIR=/var/spool/dsiprouter/lrn
LIB_DIR=/var/lib/dsiprouter
LOG_DIR=/var/log/dsiprouter
LRN_ID_FILE=${DSIP_SYSTEM_CONFIG_DIR}/lrn-api-id
SETTINGS=${DSIP_SYSTEM_CONFIG_DIR}/gui/settings.py
DRYRUN=0
PROFILES=()
SERVICES=()
SAVED=0
PROFILES_FILE=${DSIP_SYSTEM_CONFIG_DIR}/host-cron-profiles

err() { printf '\033[0;31m%s\033[0m\n' "$*" >&2; }
warn() { printf '\033[0;33m%s\033[0m\n' "$*" >&2; }
info() { printf '\033[0;32m%s\033[0m\n' "$*" >&2; }

usage() {
    echo "usage: $0 [-cron <profile>[,<profile>...]] [-service <name>[,<name>...]] [-saved] [-dryrun]"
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
        -saved|--saved) SAVED=1; shift ;;
        -dryrun|--dry-run) DRYRUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 1 ;;
    esac
done

if (( DRYRUN == 0 )) && (( $(id -u) != 0 )); then
    err 'must be run as root (or with -dryrun)'
    exit 1
fi
if (( SAVED == 1 )) && [[ -r "$PROFILES_FILE" ]]; then
    while IFS= read -r P; do
        [[ -z "$P" ]] && continue
        # a profile recorded earlier that this version no longer has is dropped
        if [[ "$P" =~ ^[a-z0-9-]+$ && -r "${HOST_DIR}/cron/${P}.cron" ]]; then
            [[ " ${PROFILES[*]} " == *" $P "* ]] || PROFILES+=("$P")
        else
            warn "saved cron profile no longer exists: $P"
        fi
    done <"$PROFILES_FILE"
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
    # the dsiprouter user's cron jobs log there (resources/host/cron/*.cron)
    if [[ ! -d "$LOG_DIR" ]]; then
        run install -d -m 0755 -o root -g root "$LOG_DIR" || RC=1
    fi
    run install -d -m 0755 -o dsiprouter -g dsiprouter "${LOG_DIR}/cron" || RC=1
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
        elif ! [[ "$LRN_ID" =~ ^[A-Za-z0-9._-]+$ ]]; then
            # lrn-lookup.sh refuses such an id (it goes into curl's config)
            err "BULKVS_LRN_API_ID in ${SETTINGS} holds a character other than letters, digits and . _ -: ${LRN_ID_FILE} not written"
            RC=1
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
# Where an installed job can already be: every user's crontab, /etc/crontab
# and /etc/cron.d (overridable for tests)
CRON_SPOOL=${CRON_SPOOL:-$( [[ -d /var/spool/cron/crontabs ]] && echo /var/spool/cron/crontabs || echo /var/spool/cron )}
CRON_SYS_FILES=${CRON_SYS_FILES:-/etc/crontab /etc/cron.d/*}

# read_crontab <user>: that user's crontab on stdout; an absent crontab is
# empty, any other failure (crontab missing, permission, I/O) returns 1
read_crontab() {
    local OUT ERR ERRF RC
    ERRF=$(mktemp) || return 1
    OUT=$(LC_ALL=C crontab -u "$1" -l 2>"$ERRF")
    RC=$?
    ERR=$(<"$ERRF")
    rm -f "$ERRF"
    if (( RC != 0 )); then
        [[ "$ERR" == *"no crontab for"* ]] || return 1
        OUT=''
    fi
    [[ -n "$OUT" ]] && printf '%s\n' "$OUT"
    return 0
}

# key_matches <key> <cron line>: the key's first word is the script (or
# module) and must be a word of the line, alone or as the end of a path; each
# further word must be a word of the line, and a word starting with ! must not
in_words() {
    local W
    for W in "${WORDS[@]}"; do
        [[ "$W" == "$1" ]] && return 0
    done
    return 1
}
key_matches() {
    local -a KW WORDS
    local K W FOUND=0
    read -r -a KW <<<"$1"
    read -r -a WORDS <<<"$2"
    (( ${#KW[@]} > 0 )) || return 1
    for W in "${WORDS[@]}"; do
        if [[ "$W" == "${KW[0]}" || "$W" == */"${KW[0]}" ]]; then
            FOUND=1
            break
        fi
    done
    (( FOUND == 1 )) || return 1
    for K in "${KW[@]:1}"; do
        if [[ "$K" == '!'* ]]; then
            in_words "${K#!}" && return 1
        else
            in_words "$K" || return 1
        fi
    done
    return 0
}

# job lines (no comments, no VAR=value lines) of every crontab other than
# <user>'s and of the system cron files, as "<where><TAB><line>"
other_cron_lines() {
    local F
    for F in "$CRON_SPOOL"/* $CRON_SYS_FILES; do
        [[ -f "$F" && -r "$F" ]] || continue
        [[ "$F" == "$CRON_SPOOL/$1" ]] && continue
        grep -Ev '^[[:space:]]*(#|$|[A-Za-z_][A-Za-z0-9_]*=)' "$F" 2>/dev/null | sed "s|^|${F}\t|"
    done
}

# lines this run added (or, in a dry run, would add): another profile's line
# for the same job is then skipped quietly, the same in a dry run as in a real one
declare -a ADDED_LINES=()
added_this_run() {
    local L
    for L in "${ADDED_LINES[@]}"; do
        key_matches "$1" "$L" && return 0
    done
    return 1
}

# find_job <user> <key> <user's crontab>: prints where a job matching key is
# ("crontab <user>" or a file) and that line; returns 1 when there is none
find_job() {
    local USER_NAME="$1" KEY="$2" CUR="$3" L WHERE
    while IFS= read -r L; do
        [[ -z "$L" || "$L" =~ ^[[:space:]]*(#|[A-Za-z_][A-Za-z0-9_]*=) ]] && continue
        if key_matches "$KEY" "$L"; then
            printf 'crontab %s\t%s\n' "$USER_NAME" "$L"
            return 0
        fi
    done <<<"$CUR"
    while IFS=$'\t' read -r WHERE L; do
        [[ -n "$L" ]] || continue
        if key_matches "$KEY" "$L"; then
            printf '%s\t%s\n' "$WHERE" "$L"
            return 0
        fi
    done < <(other_cron_lines "$USER_NAME")
    return 1
}

# add_cron_line <user> <key> <line> [<replaced key>]
add_cron_line() {
    local USER_NAME="$1" KEY="$2" LINE="$3" REPLACES="$4" CUR FOUND WHERE
    if added_this_run "$KEY"; then
        info "${KEY}: already added by another profile of this run"
        return 0
    fi
    if ! CUR=$(read_crontab "$USER_NAME"); then
        if (( DRYRUN == 1 )) && (( $(id -u) != 0 )); then
            echo "would add to crontab ${USER_NAME} unless it is already there (not readable without root): ${LINE}"
            ADDED_LINES+=("$LINE")
            return 0
        fi
        err "crontab ${USER_NAME} could not be read; ${KEY} not installed"
        return 1
    fi
    if FOUND=$(find_job "$USER_NAME" "$KEY" "$CUR"); then
        WHERE=${FOUND%%$'\t'*}
        if [[ "$WHERE" == "crontab ${USER_NAME}" ]]; then
            if ! grep -qxF -- "$LINE" <<<"$CUR"; then
                warn "crontab ${USER_NAME}: a line with ${KEY} is already there and differs, left as is"
            fi
        else
            warn "${KEY} already runs from ${WHERE}; not added to crontab ${USER_NAME}"
        fi
        return 0
    fi
    # this line runs a job another profile also installs (ungated): adding it
    # next to that one would run the job twice
    if [[ -n "$REPLACES" ]] && FOUND=$(find_job "$USER_NAME" "$REPLACES" "$CUR"); then
        err "${KEY} not installed: it also runs ${REPLACES}, which ${FOUND%%$'\t'*} already runs."
        err "  remove that line (${FOUND#*$'\t'}), then run this again"
        return 1
    fi
    if (( DRYRUN == 1 )); then
        echo "would add to crontab ${USER_NAME}: ${LINE}"
        ADDED_LINES+=("$LINE")
        return 0
    fi
    { [[ -n "$CUR" ]] && printf '%s\n' "$CUR"; printf '%s\n' "$LINE"; } | crontab -u "$USER_NAME" - || return 1
    ADDED_LINES+=("$LINE")
    info "crontab ${USER_NAME}: added ${KEY}"
}

# substitute @VAR@ from the environment in one pass (a value is never
# searched again, so one that holds @VAR@ text can not loop); returns 1 when
# one is unset, 2 when one holds a character that could change the crontab line
expand_line() {
    local REST="$1" OUT='' VAR VAL M
    while [[ "$REST" =~ @([A-Z][A-Z0-9_]*)@ ]]; do
        M=${BASH_REMATCH[0]}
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
        OUT+="${REST%%"$M"*}${VAL}"
        REST=${REST#*"$M"}
    done
    printf '%s' "${OUT}${REST}"
}

# The order on the command line does not matter: profiles whose lines run a
# job in place of another profile's (#replaces:) go first, so that job's own
# line then finds them and is skipped.
PROFILE_ORDER=(fetch-sync-monitor fetch-sync common inbound outbound)
SORTED=()
for P in "${PROFILE_ORDER[@]}"; do
    for Q in "${PROFILES[@]}"; do
        [[ "$Q" == "$P" ]] && { SORTED+=("$P"); break; }
    done
done
for Q in "${PROFILES[@]}"; do
    [[ " ${PROFILE_ORDER[*]} ${SORTED[*]} " == *" $Q "* ]] || SORTED+=("$Q")
done

for P in "${SORTED[@]}"; do
    CRON_USER=root
    KEY=''
    REPLACES=''
    REQUIRED=0
    while IFS= read -r L || [[ -n "$L" ]]; do
        if [[ "$L" =~ ^#\ user:\ ([a-z_][a-z0-9_-]*)$ ]]; then
            CRON_USER=${BASH_REMATCH[1]}
            continue
        fi
        if [[ "$L" =~ ^#key(!?):\ (.+)$ ]]; then
            KEY=${BASH_REMATCH[2]}
            REPLACES=''
            REQUIRED=0
            [[ -n "${BASH_REMATCH[1]}" ]] && REQUIRED=1
            continue
        fi
        if [[ "$L" =~ ^#replaces:\ (.+)$ ]]; then
            REPLACES=${BASH_REMATCH[1]}
            continue
        fi
        [[ -z "$L" || "$L" == \#* ]] && continue
        if [[ -z "$KEY" ]]; then
            err "${P}.cron: line without a #key: comment above it: ${L}"
            RC=1
            continue
        fi
        if ! key_matches "$KEY" "$L"; then
            err "${P}.cron: ${KEY} does not match its own line"
            RC=1
            KEY=''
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
            0)  add_cron_line "$CRON_USER" "$KEY" "$LINE" "$REPLACES" || RC=1 ;;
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
        REPLACES=''
    done <"${HOST_DIR}/cron/${P}.cron"
done

# ---------------------------------------------------------------- services
for U in "${SERVICES[@]}"; do
    case "$U" in
        nginx-404-ban)
            # restart a running ban service only when its code, unit or port changed
            CHANGED=0
            cmp -s "${PROJECT_DIR}/scripts/nginx_404_ban.py" "${BIN_DIR}/nginx-404-ban.py" || CHANGED=1
            cmp -s "${PROJECT_DIR}/resources/systemd/nginx-404-ban.service" \
                /etc/systemd/system/nginx-404-ban.service || CHANGED=1
            run install -m 0755 -o root -g root "${PROJECT_DIR}/scripts/nginx_404_ban.py" "${BIN_DIR}/nginx-404-ban.py" || RC=1
            run install -m 0644 -o root -g root "${PROJECT_DIR}/resources/systemd/nginx-404-ban.service" \
                /etc/systemd/system/nginx-404-ban.service || RC=1
            # the GUI port the DROP rule covers: DSIP_PORT, unless set by hand already
            if [[ ! -e /etc/default/nginx-404-ban && -r "$SETTINGS" ]]; then
                GUI_PORT=$(sed -n "s/^DSIP_PORT *= *['\"]\{0,1\}\([0-9]\{1,5\}\)['\"]\{0,1\} *\(#.*\)\{0,1\}$/\1/p" "$SETTINGS" | head -n1)
                if [[ -n "$GUI_PORT" ]]; then
                    if (( DRYRUN == 1 )); then
                        echo "would write /etc/default/nginx-404-ban: NGINX_404_BAN_PORT=${GUI_PORT}"
                    else
                        printf 'NGINX_404_BAN_PORT=%s\n' "$GUI_PORT" >/etc/default/nginx-404-ban || RC=1
                        CHANGED=1
                    fi
                fi
            fi
            run systemctl daemon-reload || RC=1
            run systemctl enable --now nginx-404-ban.service || RC=1
            if (( CHANGED == 1 )); then
                run systemctl try-restart nginx-404-ban.service || RC=1
            fi
            ;;
    esac
done

# remember the profiles this host runs, for -saved
if (( DRYRUN == 0 && ${#PROFILES[@]} > 0 )) && [[ -d "$DSIP_SYSTEM_CONFIG_DIR" ]]; then
    TMPF=$(mktemp "${PROFILES_FILE}.XXXXXX") && {
        { [[ -r "$PROFILES_FILE" ]] && cat "$PROFILES_FILE"; printf '%s\n' "${PROFILES[@]}"; } |
            grep -E '^[a-z0-9-]+$' | sort -u >"$TMPF" &&
            chmod 0644 "$TMPF" && mv -f "$TMPF" "$PROFILES_FILE"
    } || { rm -f "$TMPF"; warn "could not record cron profiles in $PROFILES_FILE"; RC=1; }
fi

exit $RC
