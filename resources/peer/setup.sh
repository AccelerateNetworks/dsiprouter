#!/usr/bin/env bash
#
# Set up the call-record copy between two hosts (scripts/peer_records.py).
# Run as root on each host. Nothing here needs a password: the OS user
# `dsippeer` logs in to MariaDB through the unix socket, and the peer reaches
# it only with one SSH key whose only command is the export.
#
#   setup.sh init                         user, SSH key, DB grants, kamailio_peer
#                                         (safe to re-run; re-run after
#                                         `dsiprouter schema` adds a table)
#   setup.sh authorize <peer-ip> <pubkey-file>
#                                         let the peer's dsippeer key run the export
#   setup.sh pin <peer-host> <host-pubkey-file>
#                                         trust the peer's SSH host key
#   setup.sh cron <peer-host>             pull every 15 minutes (log: journal,
#                                         tag dsip-peer-records)
#   setup.sh remove                       undo all of the above (keeps kamailio_peer)
#
# Order: init on both hosts, then authorize and pin on each host with the
# other host's files, then cron.

set -euo pipefail

PROJECT=${DSIP_PROJECT_DIR:-/opt/dsiprouter}
PY="$PROJECT/venv/bin/python"
SCRIPT="$PROJECT/scripts/peer_records.py"
USR=dsippeer
HOME_DIR=/var/lib/dsippeer
SETTINGS=${DSIP_SETTINGS:-/etc/dsiprouter/gui/settings.py}

die() { echo "setup.sh: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "run as root"

sql() { mysql --init-command='SET SESSION sql_log_bin = 0' -sN "$@"; }

tables() { "$PY" -c "import importlib.util as u; s = u.spec_from_file_location('p', '$SCRIPT'); m = u.module_from_spec(s); s.loader.exec_module(m); print('\n'.join(m.TABLES))"; }

app_db_user() {
    local u
    u=$(sed -nE "s/^KAM_DB_USER *= *'([A-Za-z0-9_]+)'.*/\1/p" "$SETTINGS" | head -1)
    echo "${u:-kamailio}"
}

cmd_init() {
    if ! getent passwd "$USR" >/dev/null; then
        useradd --system --home-dir "$HOME_DIR" --create-home --shell /bin/sh "$USR"
    fi
    passwd -l "$USR" >/dev/null
    install -d -o "$USR" -g "$USR" -m 700 "$HOME_DIR/.ssh"
    if [[ ! -f "$HOME_DIR/.ssh/id_ed25519" ]]; then
        runuser -u "$USR" -- ssh-keygen -q -t ed25519 -N '' -C "$USR@$(hostname -s)" -f "$HOME_DIR/.ssh/id_ed25519"
    fi
    local app t grants=""
    app=$(app_db_user)
    for t in $(tables); do
        [[ $t =~ ^[A-Za-z0-9_]+$ ]] || die "bad table name"
        if [[ -n $(sql -e "SELECT 1 FROM information_schema.tables WHERE table_schema='kamailio' AND table_name='$t'") ]]; then
            grants+="GRANT SELECT ON kamailio.\`$t\` TO '$USR'@'localhost';"
        else
            echo "kamailio.$t missing (run dsiprouter schema first); not granted" >&2
        fi
    done
    sql <<SQL
CREATE USER IF NOT EXISTS '$USR'@'localhost' IDENTIFIED VIA unix_socket;
CREATE DATABASE IF NOT EXISTS kamailio_peer;
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE ON kamailio_peer.* TO '$USR'@'localhost';
$grants
GRANT SELECT ON kamailio_peer.* TO '$app'@'localhost';
SQL
    echo "public key for the peer's 'authorize' step:"
    cat "$HOME_DIR/.ssh/id_ed25519.pub"
}

cmd_authorize() {
    local ip=${1:-} file=${2:-} key
    [[ $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || $ip =~ ^[0-9a-fA-F:]+$ ]] || die "peer ip: IPv4 or IPv6 address"
    [[ -r $file ]] || die "pubkey file not readable"
    key=$(head -1 "$file")
    [[ $key =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+( [^\"]*)?$ ]] || die "expected one ssh-ed25519 public key"
    printf 'from="%s",restrict,command="%s %s export" %s\n' "$ip" "$PY" "$SCRIPT" "$key" > "$HOME_DIR/.ssh/authorized_keys.new"
    chown "$USR:$USR" "$HOME_DIR/.ssh/authorized_keys.new"; chmod 600 "$HOME_DIR/.ssh/authorized_keys.new"
    mv -f "$HOME_DIR/.ssh/authorized_keys.new" "$HOME_DIR/.ssh/authorized_keys"
}

cmd_pin() {
    local host=${1:-} file=${2:-} key
    [[ $host =~ ^[A-Za-z0-9.-]+$ ]] || die "peer host name"
    [[ -r $file ]] || die "host key file not readable"
    key=$(awk '{print $1" "$2; exit}' "$file")
    [[ $key =~ ^ssh-(ed25519|rsa)\ [A-Za-z0-9+/=]+$ ]] || die "expected an SSH host public key"
    printf '%s %s\n' "$host" "$key" > "$HOME_DIR/.ssh/known_hosts.new"
    chown "$USR:$USR" "$HOME_DIR/.ssh/known_hosts.new"; chmod 600 "$HOME_DIR/.ssh/known_hosts.new"
    mv -f "$HOME_DIR/.ssh/known_hosts.new" "$HOME_DIR/.ssh/known_hosts"
}

cmd_cron() {
    local host=${1:-}
    [[ $host =~ ^[A-Za-z0-9.-]+$ ]] || die "peer host name"
    printf '*/15 * * * * %s %s pull %s@%s 2>&1 | logger -t dsip-peer-records\n' "$PY" "$SCRIPT" "$USR" "$host" \
        | crontab -u "$USR" -
    crontab -l -u "$USR"
}

cmd_remove() {
    crontab -r -u "$USR" 2>/dev/null || true
    rm -f "$HOME_DIR/.ssh/authorized_keys"
    sql -e "DROP USER IF EXISTS '$USR'@'localhost'"
    echo "kamailio_peer kept; drop it by hand if no longer wanted"
}

case "${1:-}" in
    init) cmd_init ;;
    authorize) shift; cmd_authorize "$@" ;;
    pin) shift; cmd_pin "$@" ;;
    cron) shift; cmd_cron "$@" ;;
    remove) cmd_remove ;;
    *) sed -n '2,18p' "$0"; exit 2 ;;
esac
