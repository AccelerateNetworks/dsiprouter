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
    local u=''
    # first match only (sed quits; no head in the pipe), either quote style
    if [[ -r $SETTINGS ]]; then
        u=$(sed -nE "/^KAM_DB_USER *= *['\"]([A-Za-z0-9_]+)['\"].*/{s//\1/p;q}" "$SETTINGS")
    fi
    echo "${u:-kamailio}"
}

# The service user must not be able to change its own key restrictions, so
# its home and .ssh belong to root (group = the user, read only) and every
# file in .ssh is written by root. Only the private key and the lock file
# belong to the user. Safe to re-run: it also migrates an older layout.
ssh_dir_init() {
    local f
    [[ -L $HOME_DIR ]] && die "$HOME_DIR is a symlink"
    chown "root:$USR" "$HOME_DIR"; chmod 750 "$HOME_DIR"
    [[ -L $HOME_DIR/.ssh ]] && die "$HOME_DIR/.ssh is a symlink"
    install -d -o root -g "$USR" -m 750 "$HOME_DIR/.ssh"
    for f in authorized_keys known_hosts; do
        [[ -L $HOME_DIR/.ssh/$f ]] && rm -f "$HOME_DIR/.ssh/$f"
        if [[ -e $HOME_DIR/.ssh/$f ]]; then
            chown "root:$USR" "$HOME_DIR/.ssh/$f"; chmod 640 "$HOME_DIR/.ssh/$f"
        fi
    done
    rm -f "$HOME_DIR"/.ssh/*.new
    [[ -L $HOME_DIR/.ssh/id_ed25519 || -L $HOME_DIR/.ssh/id_ed25519.pub ]] && die "key file is a symlink"
    if [[ ! -f $HOME_DIR/.ssh/id_ed25519 ]]; then
        (umask 077; ssh-keygen -q -t ed25519 -N '' -C "$USR@$(hostname -s)" -f "$HOME_DIR/.ssh/id_ed25519")
    fi
    chown "$USR:$USR" "$HOME_DIR/.ssh/id_ed25519"; chmod 600 "$HOME_DIR/.ssh/id_ed25519"
    chown "root:$USR" "$HOME_DIR/.ssh/id_ed25519.pub"; chmod 644 "$HOME_DIR/.ssh/id_ed25519.pub"
    # peer_records.py pull locks this file; the user can't create it in a root-owned home
    [[ -L $HOME_DIR/.peer_records.lock ]] && rm -f "$HOME_DIR/.peer_records.lock"
    [[ -e $HOME_DIR/.peer_records.lock ]] || : > "$HOME_DIR/.peer_records.lock"
    chown "$USR:$USR" "$HOME_DIR/.peer_records.lock"; chmod 600 "$HOME_DIR/.peer_records.lock"
}

# write stdin to .ssh/<name>, owned by root, readable by the user (sshd and
# ssh read it as that user). The temp file is made by mktemp in a root-owned
# directory, so there is no symlink to follow.
put_ssh_file() {
    local name=$1 tmp
    [[ -d $HOME_DIR/.ssh && ! -L $HOME_DIR/.ssh && $(stat -c %U "$HOME_DIR/.ssh") == root ]] \
        || die "$HOME_DIR/.ssh is missing, a symlink or not root-owned: run init first"
    tmp=$(mktemp "$HOME_DIR/.ssh/.$name.XXXXXX") || die "cannot create a temp file"
    if ! { cat > "$tmp" && chown "root:$USR" "$tmp" && chmod 640 "$tmp" && mv -f "$tmp" "$HOME_DIR/.ssh/$name"; }; then
        rm -f "$tmp"
        die "could not write $HOME_DIR/.ssh/$name"
    fi
}

cmd_init() {
    if ! getent passwd "$USR" >/dev/null; then
        useradd --system --home-dir "$HOME_DIR" --create-home --shell /bin/sh "$USR"
    fi
    passwd -l "$USR" >/dev/null
    ssh_dir_init
    local app t h grants="" pdb='kamailio\_peer'
    app=$(app_db_user)
    [[ $app =~ ^[A-Za-z0-9_]+$ ]] || die "bad application DB user name"
    for t in $(tables); do
        [[ $t =~ ^[A-Za-z0-9_]+$ ]] || die "bad table name"
        if [[ -n $(sql -e "SELECT 1 FROM information_schema.tables WHERE table_schema='kamailio' AND table_name='$t'") ]]; then
            grants+="GRANT SELECT ON kamailio.\`$t\` TO '$USR'@'localhost';"
        else
            echo "kamailio.$t missing (run dsiprouter schema first); not granted" >&2
        fi
    done
    # the application account may read the copies from every host it has
    # (roles excluded); `_` is a wildcard in a database-level GRANT
    local hosts
    hosts=$(sql -e "SELECT host FROM mysql.user WHERE user='$app' AND is_role='N'")
    [[ -n $hosts ]] || hosts=localhost
    while IFS= read -r h; do
        if [[ $h =~ ^[A-Za-z0-9._%:/-]+$ ]]; then
            grants+="GRANT SELECT ON \`$pdb\`.* TO '$app'@'$h';"
        else
            echo "skipping odd host '$h' of '$app': no SELECT on kamailio_peer granted" >&2
        fi
    done <<<"$hosts"
    sql <<SQL
CREATE USER IF NOT EXISTS '$USR'@'localhost' IDENTIFIED VIA unix_socket;
CREATE DATABASE IF NOT EXISTS kamailio_peer;
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX ON \`$pdb\`.* TO '$USR'@'localhost';
$grants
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
    printf 'from="%s",restrict,command="%s %s export" %s\n' "$ip" "$PY" "$SCRIPT" "$key" | put_ssh_file authorized_keys
}

cmd_pin() {
    local host=${1:-} file=${2:-} key
    [[ $host =~ ^[A-Za-z0-9.-]+$ ]] || die "peer host name"
    [[ -r $file ]] || die "host key file not readable"
    key=$(awk '{print $1" "$2; exit}' "$file")
    [[ $key =~ ^ssh-(ed25519|rsa)\ [A-Za-z0-9+/=]+$ ]] || die "expected an SSH host public key"
    printf '%s %s\n' "$host" "$key" | put_ssh_file known_hosts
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
    *) sed -n '2,/^$/{/^$/!p}' "$0"; exit 2 ;;
esac
