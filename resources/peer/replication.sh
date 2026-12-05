#!/usr/bin/env bash
#
# One writer per table, row-based asynchronous replication between two hosts,
# carried over SSH (MariaDB stays on 127.0.0.1; no DB port is opened).
# Run as root. The tunnel uses its own OS user and key (`dsiprepl`), never
# the dsippeer export key: a key that may forward to MariaDB must not be the
# one the call-record copy uses.
#
# Staging (no restart, nothing changes until the window):
#   replication.sh stage <server-id> <writer-name-of-peer>
#       writes /etc/mysql/mariadb.conf.d/60-replication.cnf.staged
#       (MariaDB only reads *.cnf, so the staged file is inert)
#
# In the window, on each host:
#   1. replication.sh activate            rename the staged file to .cnf
#   2. systemctl restart mariadb          (Kamailio and the GUI reconnect)
#   3. replication.sh source-user
#        on the writer: replication user for the peer's tunnel; the password
#        goes to /root/dsip-repl.secret (root only), copy it to the peer
#   4. replication.sh tunnel-user                 on both hosts (prints the public key)
#        (also writes the sshd restriction block for dsiprepl; on hosts set up
#        earlier, run just that part: replication.sh tunnel-sshd)
#      replication.sh tunnel-allow <peer-ip> <pubkey-file>
#        on the writer: the receiver's dsiprepl key may only forward to
#        127.0.0.1:3306 (no shell, no command)
#      replication.sh tunnel-pin <peer-host> <host-pubkey-file>
#        on the receiver: trust the writer's SSH host key
#      replication.sh tunnel <peer-host>
#        on the receiver: dsip-repl-tunnel.service, local 127.0.0.1:3307 to
#        the peer's 127.0.0.1:3306
#      Note: through the tunnel the receiver can reach every MariaDB account
#      on the writer that accepts a password over TCP; keep those few.
#   5. replication.sh dump > seed.sql     on the writer (tables the peer receives).
#        The dump takes a brief global read lock; it refuses to run while a
#        query has been running for over 60 s. It also records the writer's
#        GTID domain.
#      replication.sh start <seed.sql> <secret-file>   on the receiver.
#        Seeding DROPS AND RECREATES the replicated tables on the receiver, so
#        run it inside the window, with nothing writing to them. The reload
#        also drops the audit triggers on those tables: re-run
#        resources/audit/apply.sh on the receiver afterwards (start reminds you).
#
# Check: replication.sh status. Stop: replication.sh stop (copies go stale;
# routing on both hosts is unaffected).

set -euo pipefail
die() { echo "replication.sh: $*" >&2; exit 1; }
[[ ${1:-} == --functions-only ]] || [[ $EUID -eq 0 ]] || die "run as root"

CNF_DIR=/etc/mysql/mariadb.conf.d
STAGED=$CNF_DIR/60-replication.cnf.staged
ACTIVE=$CNF_DIR/60-replication.cnf
NODE=$(hostname -s)
BINLOG_DIR=/var/log/mysql
SSHD_CONFIG=/etc/ssh/sshd_config
# paths can be pointed elsewhere only when sourced for tests
if [[ ${1:-} == --functions-only ]]; then
    CNF_DIR=${DSIP_CNF_DIR:-$CNF_DIR}; STAGED=$CNF_DIR/60-replication.cnf.staged; ACTIVE=$CNF_DIR/60-replication.cnf
    BINLOG_DIR=${DSIP_BINLOG_DIR:-$BINLOG_DIR}
    SSHD_CONFIG=${DSIP_SSHD_CONFIG:-$SSHD_CONFIG}
fi

# Table ownership: the writer of each table. Everything else stays per host.
# dsip_lcr_carrier_quality_archive is per host: both hosts archive their own
# quality flags into it, so replicated ids collide (see archiveStaleQualityFlags).
LCR_TABLES="dsip_lcr_carriers dsip_lcr_overrides dsip_lcr_carrier_exclusions dsip_lcr_ratedeck
 dsip_lcr_ratedeck_archive dsip_lcr_ratedeck_pending dsip_lcr_rateinfo dsip_lcr_ocn_rates
 dsip_lcr_ocn_routing dsip_lcr_settings dsip_lcr_carrier_quality
 dsip_npanxx_carrier dsip_media_ip_labels dsip_asn_overrides dsip_carrier_billing_terms
 dsip_carrier_reconciliation dsip_fas_email_contacts dsip_fas_email_templates
 dsip_stirshaken_route_profile dsip_complaint_users dsip_complaint_portal_links"
SBC_TABLES="ocn_registry ocn_blocklist ocn_caller_blocklist ocn_escalation dsip_tn_spam_list
 dsip_lrn_ocn_blocklist dsip_lrn_spid_blocklist dsip_ocn_cert_map rule67_allowlist
 ai_screening_settings route_filter_config route_caller_list unassigned_numbers"

owned_by() {
    case "$1" in
        lcr) echo $LCR_TABLES ;;
        sbc) echo $SBC_TABLES ;;
        *) die "unknown writer '$1' (lcr or sbc)" ;;
    esac
}

name_ok() { [[ $1 =~ ^[a-z][a-z0-9_]{0,31}$ ]]; }

# The gtid_slave_pos line mariadb-dump --gtid --master-data=2 writes (the
# writer's gtid_current_pos, which can hold several domains, or none yet).
# Prints the list (possibly empty); fails when the header line is missing.
seed_pos() {
    local line
    line=$(grep -m1 -E "^-- SET GLOBAL gtid_slave_pos='([0-9]+-[0-9]+-[0-9]+(,[0-9]+-[0-9]+-[0-9]+)*)?';\$" "$1") || return 1
    cut -d"'" -f2 <<<"$line"
}

# the comment line cmd_dump writes: the writer's own GTID domain
seed_domain() {
    sed -nE '/^-- dsip_writer_domain=([0-9]+)$/{s//\1/p;q}' "$1"
}

# gtid_merge <receiver's gtid_slave_pos> <seed position list> <writer domain>
# Prints the new gtid_slave_pos: the receiver's entries for other domains, plus
# only the writer's domain from the seed (other domains in the seed's list are
# the writer's view of third parties, not ours to take). If the seed has no
# entry for the writer's domain, that domain is left out: MariaDB then starts
# it at the beginning of the writer's binlog, which is exact when the writer
# had no events in that domain at dump time (cmd_dump says when that is so).
gtid_merge() {
    local cur=$1 seed=$2 dom=$3 mine others
    [[ $dom =~ ^[0-9]+$ ]] || return 1
    mine=$(tr ',' '\n' <<<"$seed" | awk -F- -v d="$dom" 'NF && $1 == d && !n++')
    others=$(tr ',' '\n' <<<"$cur" | awk -F- -v d="$dom" 'NF && $1 != d' | paste -sd, -)
    echo "$others${others:+${mine:+,}}$mine"
}

cmd_stage() {
    local id=${1:-} peer=${2:-} t
    [[ $id =~ ^[1-9][0-9]{0,3}$ ]] || die "server-id: 1..9999, different on every host"
    name_ok "$peer" || die "writer name"
    {
        echo "# staged $(date +%F) by resources/peer/replication.sh; inert until renamed to .cnf"
        echo "[mariadbd]"
        echo "server_id         = $id"
        echo "gtid_domain_id    = $id"
        echo "log_bin           = $BINLOG_DIR/mariadb-bin"
        echo "binlog_format     = ROW"
        echo "binlog_row_image  = FULL"
        echo "expire_logs_days  = 3"
        echo "log_slave_updates = OFF"
        if [[ $peer == lcr ]]; then
            echo "# this host also writes its own dsip_lcr_carrier_quality flags: a clash"
            echo "# with the writer's row (1062/1032) must not stop the routing tables"
            echo "slave_exec_mode   = IDEMPOTENT"
        fi
        echo "# receive only the tables the peer ($peer) writes"
        for t in $(owned_by "$peer"); do echo "$peer.replicate_do_table = kamailio.$t"; done
    } > "$STAGED.new"
    chmod 644 "$STAGED.new"; mv -f "$STAGED.new" "$STAGED"
    echo "staged $STAGED"
}

# The log_bin path of a config file: MariaDB takes the last of several
# settings, accepts log-bin as well, and ignores blanks around the line.
# Prints it; fails unless it is one absolute path with a file name and no
# control characters.
log_bin_path() {
    local v
    v=$(sed -nE 's/^[[:space:]]*log[_-]bin[[:space:]]*=[[:space:]]*(.*[^[:space:]])[[:space:]]*$/\1/p' "$1" | tail -n1)
    [[ -n $v && $v == /* && $v != */ && $v != *[[:cntrl:]]* ]] || return 1
    printf '%s\n' "$v"
}

cmd_activate() {
    [[ -f $STAGED ]] || die "nothing staged"
    # log_bin's directory must exist or MariaDB won't start (Debian doesn't
    # ship /var/log/mysql). Everything is checked before the rename, so a
    # refusal leaves the staged file in place.
    local path bindir
    path=$(log_bin_path "$STAGED") || die "no absolute log_bin path (one file path, no control characters) in $STAGED"
    bindir=${path%/*}; bindir=${bindir:-/}
    [[ -L $bindir ]] && die "log_bin directory $bindir is a symlink"
    if [[ -e $bindir ]]; then
        [[ -d $bindir ]] || die "log_bin directory $bindir is not a directory"
        # an existing directory (a datadir, say) is never chowned or chmodded
    else
        # mysql:mysql 0750: binlogs are created 0660, so a wider group would
        # make them group-writable
        install -d -o mysql -g mysql -m 0750 "$bindir"
    fi
    mv -f "$STAGED" "$ACTIVE"
    echo "now restart MariaDB in the window: systemctl restart mariadb"
}

# Hosts activated the old way have the binlog directory as mysql:adm 2750 and
# the binlogs group adm. Make them mysql:mysql (dir 0750, files 0640). MariaDB
# runs as mysql and keeps writing. Only the binlog files of the ACTIVE config
# are touched (not error.log or anything else in the directory), and only a
# directory owned by mysql. The directory is fixed when its group is adm or its
# mode is not 0750; the files are always checked, so an interrupted earlier run
# gets finished. Modes are 00750/00640: with GNU coreutils a plain 0750 keeps
# an existing setgid bit.
cmd_fix_binlog_dir() {
    local path bindir base f
    [[ -f $ACTIVE ]] || die "no active replication config ($ACTIVE)"
    path=$(log_bin_path "$ACTIVE") || die "no absolute log_bin path in $ACTIVE"
    bindir=${path%/*}; bindir=${bindir:-/}; base=${path##*/}
    [[ $base != . && $base != .. && $base != *[\*\?\[\]\\]* ]] || die "unusable log_bin base name '$base'"
    [[ -L $bindir ]] && die "$bindir is a symlink"
    [[ -d $bindir ]] || die "$bindir is not a directory"
    [[ $(stat -c %U "$bindir") == mysql ]] || die "$bindir is not owned by mysql: not touching it"
    # fix group adm, special bits, group write or any access for others; a
    # stricter mode (e.g. 0700) is left as it is
    if [[ $(stat -c %G "$bindir") == adm ]] || (( 8#$(stat -c %a "$bindir") & 8#7027 )); then
        chgrp mysql "$bindir" && chmod 00750 "$bindir" || die "cannot fix $bindir"
    fi
    for f in "$bindir/$base".*; do
        [[ -f $f && ! -L $f ]] || continue
        if [[ $(stat -c %G "$f") == adm ]] || (( 8#$(stat -c %a "$f") & 8#020 )); then
            chgrp mysql "$f" && chmod 00640 "$f" || die "cannot fix $f"
        fi
    done
    echo "$bindir and its binlogs are group mysql (0750 / 0640)"
}

# no early-closing reader in the pipe (pipefail + SIGPIPE)
secret() { head -c 48 /dev/urandom | base64 -w0 | tr -dc 'A-Za-z0-9' | cut -c1-32; }

cmd_source_user() {
    local pw tmp
    [[ $(mysql -sN -e 'SELECT @@log_bin') == 1 ]] || die "binary log is off: activate and restart first"
    pw=$(secret)
    # a new file, so an older one with looser permissions can't keep its mode
    umask 077
    tmp=$(mktemp /root/.dsip-repl.secret.XXXXXX)
    printf '%s\n' "$pw" > "$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" /root/dsip-repl.secret
    # the tunnel ends on 127.0.0.1 here, so the account is local-only
    mysql --init-command='SET SESSION sql_log_bin = 0' <<SQL
CREATE OR REPLACE USER 'dsip_repl'@'127.0.0.1' IDENTIFIED BY '$pw';
GRANT REPLICATION SLAVE ON *.* TO 'dsip_repl'@'127.0.0.1';
SQL
    echo "replication user created; copy /root/dsip-repl.secret to the receiver (root only)"
}

TUSR=dsiprepl
THOME=/var/lib/dsiprepl

# The tunnel user must not be able to change its own key restrictions
# (permitopen, forced command): its home and .ssh belong to root (group = the
# user, read only) and the files in .ssh are written by root; only the private
# key belongs to the user. Safe to re-run: it also migrates an older layout.
ssh_dir_init() {
    local f
    [[ -L $THOME ]] && die "$THOME is a symlink"
    chown "root:$TUSR" "$THOME"; chmod 750 "$THOME"
    [[ -L $THOME/.ssh ]] && die "$THOME/.ssh is a symlink"
    install -d -o root -g "$TUSR" -m 750 "$THOME/.ssh"
    for f in authorized_keys known_hosts; do
        [[ -L $THOME/.ssh/$f ]] && rm -f "$THOME/.ssh/$f"
        if [[ -e $THOME/.ssh/$f ]]; then
            chown "root:$TUSR" "$THOME/.ssh/$f"; chmod 640 "$THOME/.ssh/$f"
        fi
    done
    rm -f "$THOME"/.ssh/*.new
    [[ -L $THOME/.ssh/id_ed25519 || -L $THOME/.ssh/id_ed25519.pub ]] && die "key file is a symlink"
    if [[ ! -f $THOME/.ssh/id_ed25519 ]]; then
        (umask 077; ssh-keygen -q -t ed25519 -N '' -C "$TUSR@$NODE" -f "$THOME/.ssh/id_ed25519")
    fi
    chown "$TUSR:$TUSR" "$THOME/.ssh/id_ed25519"; chmod 600 "$THOME/.ssh/id_ed25519"
    chown "root:$TUSR" "$THOME/.ssh/id_ed25519.pub"; chmod 644 "$THOME/.ssh/id_ed25519.pub"
}

# write stdin to .ssh/<name>, owned by root, readable by the user. The temp
# file is made by mktemp in a root-owned directory: no symlink to follow.
put_ssh_file() {
    local name=$1 tmp
    [[ -d $THOME/.ssh && ! -L $THOME/.ssh && $(stat -c %U "$THOME/.ssh") == root ]] \
        || die "$THOME/.ssh is missing, a symlink or not root-owned: run tunnel-user first"
    tmp=$(mktemp "$THOME/.ssh/.$name.XXXXXX") || die "cannot create a temp file"
    if ! { cat > "$tmp" && chown "root:$TUSR" "$tmp" && chmod 640 "$tmp" && mv -f "$tmp" "$THOME/.ssh/$name"; }; then
        rm -f "$tmp"
        die "could not write $THOME/.ssh/$name"
    fi
}

# sshd restriction for the tunnel user. `port-forwarding` in authorized_keys
# also turns on Unix-socket forwarding, which permitopen/permitlisten do not
# limit, and the permitlisten port-1 trick depends on
# net.ipv4.ip_unprivileged_port_start. So sshd itself gets a Match User block
# (the key options stay as defense in depth).
#
# Where the block goes: appended to the END of /etc/ssh/sshd_config between
# BEGIN/END markers, not a drop-in in sshd_config.d. Debian's sshd_config
# Includes sshd_config.d at the top (line 12), before the global settings.
# Whether a Match in an included file stops at the end of that file or runs on
# into the main file's following lines depends on the OpenSSH version, and if
# it ran on, every global setting after the Include would apply to dsiprepl
# only (and silently not to anyone else). At the end of the main file nothing
# can follow the block, so that can't happen on any version. The check below
# (sshd -T for another user, compared with before) catches a leak anyway.
SSHD_BEGIN='# BEGIN dsiprepl (managed by replication.sh tunnel-sshd; keep this block last)'
SSHD_END='# END dsiprepl'

sshd_block() {
    cat <<BLOCK
$SSHD_BEGIN
Match User $TUSR
    AllowTcpForwarding local
    AllowStreamLocalForwarding no
    PermitOpen 127.0.0.1:3306
    PermitListen none
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    PermitUserRC no
    ForceCommand /bin/false
$SSHD_END
BLOCK
}

# The effective settings for one user, from the config file $2 (default: the
# live one), lowercased and sorted: OpenSSH 9.2 prints lowercase keys, 10+
# CamelCase. Fails when sshd -T fails (the callers refuse on that). laddr and
# lport are given so Match LocalAddress/LocalPort conditions still evaluate.
sshd_eff() {
    local out
    out=$(sshd -T -f "${2:-$SSHD_CONFIG}" -C "user=$1,host=x,addr=192.0.2.1,laddr=127.0.0.1,lport=22") || return 1
    tr '[:upper:]' '[:lower:]' <<<"$out" | sort
}

# Put the backup $1 back over the live file, every step checked. Returns 0
# only when the live file is the backup again and sshd accepts it.
sshd_restore() {
    local bak=$1 r="$SSHD_CONFIG.restore.$$"
    # a copy keeps the backup; if the disk is full, moving the backup itself
    # needs no new blocks
    if ! { cp -p "$bak" "$r" && mv -f "$r" "$SSHD_CONFIG"; }; then
        rm -f "$r"
        mv -f "$bak" "$SSHD_CONFIG" || return 1
        sshd -t -f "$SSHD_CONFIG" || return 1
        return 0
    fi
    cmp -s "$bak" "$SSHD_CONFIG" || return 1
    sshd -t -f "$SSHD_CONFIG" || return 1
}

SSHD_TMP=''
# Safe to call from every path: the candidate file never outlives the run.
sshd_cleanup() { [[ -z $SSHD_TMP ]] || rm -f "$SSHD_TMP"; SSHD_TMP=''; }

cmd_tunnel_sshd() {
    local bak='' before after eff nb ne lb le line
    [[ -f $SSHD_CONFIG && ! -L $SSHD_CONFIG ]] || die "$SSHD_CONFIG is missing or a symlink"
    # zero blocks, or exactly one with BEGIN before END and nothing but blank
    # lines and comments after it. Anything else (reversed, nested, a directive
    # an admin appended after END) would make the strip below delete or move
    # real configuration, so it is refused untouched.
    nb=$(grep -c -F -x -- "$SSHD_BEGIN" "$SSHD_CONFIG" || true)
    ne=$(grep -c -F -x -- "$SSHD_END" "$SSHD_CONFIG" || true)
    [[ $nb == "$ne" && $nb -le 1 ]] || die "dsiprepl markers in $SSHD_CONFIG are not one BEGIN and one END: fix by hand; nothing changed"
    if [[ $nb == 1 ]]; then
        lb=$(grep -n -F -x -- "$SSHD_BEGIN" "$SSHD_CONFIG" | cut -d: -f1)
        le=$(grep -n -F -x -- "$SSHD_END" "$SSHD_CONFIG" | cut -d: -f1)
        (( lb < le )) || die "dsiprepl END marker comes before BEGIN in $SSHD_CONFIG: fix by hand; nothing changed"
        line=$(tail -n +$((le + 1)) "$SSHD_CONFIG" | grep -v -E '^[[:space:]]*(#.*)?$' || true)
        [[ -z $line ]] || die "$SSHD_CONFIG has settings after the dsiprepl block (e.g. '${line%%$'\n'*}'): move them above it by hand; nothing changed"
    fi
    sshd -t -f "$SSHD_CONFIG" || die "the current sshd config is already invalid; nothing changed"
    before=$(sshd_eff root) || die "sshd -T fails for root on the current config; nothing changed"
    SSHD_TMP=$(mktemp "$SSHD_CONFIG.XXXXXX") || die "cannot create a temp file"
    trap sshd_cleanup EXIT
    {
        awk -v b="$SSHD_BEGIN" -v e="$SSHD_END" '$0 == b {skip=1} !skip {print} $0 == e {skip=0}' "$SSHD_CONFIG"
        sshd_block
    } > "$SSHD_TMP" || die "could not build the new sshd config"
    chmod --reference="$SSHD_CONFIG" "$SSHD_TMP" && chown --reference="$SSHD_CONFIG" "$SSHD_TMP" \
        || die "cannot copy the permissions of $SSHD_CONFIG to the new file"

    # everything is checked on the candidate; the live file is not touched
    # until all of it passes
    sshd -t -f "$SSHD_TMP" || die "sshd -t rejects the new config; $SSHD_CONFIG unchanged"
    eff=$(sshd_eff "$TUSR" "$SSHD_TMP") || die "sshd -T failed for $TUSR on the new config; $SSHD_CONFIG unchanged"
    local want
    for want in 'allowtcpforwarding local' 'allowstreamlocalforwarding no' 'permitopen 127.0.0.1:3306' \
                'permitlisten none' 'allowagentforwarding no' 'x11forwarding no' 'permittty no' \
                'permituserrc no' 'forcecommand /bin/false'; do
        grep -q -F -x -- "$want" <<<"$eff" || die "the restriction '$want' is not in effect for $TUSR (an earlier Match block may win); $SSHD_CONFIG unchanged:
$eff"
    done
    after=$(sshd_eff root "$SSHD_TMP") || die "sshd -T failed for root on the new config; $SSHD_CONFIG unchanged"
    [[ $after == "$before" ]] || die "the Match block would leak to other users; $SSHD_CONFIG unchanged. before:
$before
after:
$after"

    if cmp -s "$SSHD_TMP" "$SSHD_CONFIG"; then
        sshd_cleanup
        echo "sshd block already in place"
    else
        bak=$(mktemp "$SSHD_CONFIG.dsiprepl-bak.XXXXXX") || die "cannot create a backup file; $SSHD_CONFIG unchanged"
        cp -p "$SSHD_CONFIG" "$bak" || { rm -f "$bak"; die "cannot back up $SSHD_CONFIG; unchanged"; }
        mv -f "$SSHD_TMP" "$SSHD_CONFIG" || die "cannot replace $SSHD_CONFIG; unchanged (backup $bak)"
        SSHD_TMP=''
        if ! sshd -t -f "$SSHD_CONFIG"; then
            if sshd_restore "$bak"; then
                die "sshd -t rejected the live config after the replace; restored $SSHD_CONFIG from $bak"
            fi
            die "sshd -t rejected the live config after the replace AND THE RESTORE FAILED: $SSHD_CONFIG MAY BE BROKEN. Backup: $bak. Fix it by hand before sshd restarts or reloads"
        fi
    fi
    # always reload: an earlier run's reload may have failed, and a reload of
    # a valid config is harmless
    systemctl reload ssh || die "config is valid and in place, but 'systemctl reload ssh' failed"
    echo "sshd restrictions for $TUSR in place ($SSHD_CONFIG, previous copy ${bak:-unchanged})"
}

cmd_tunnel_user() {
    if ! getent passwd "$TUSR" >/dev/null; then
        useradd --system --home-dir "$THOME" --create-home --shell /usr/sbin/nologin "$TUSR"
    fi
    passwd -l "$TUSR" >/dev/null
    ssh_dir_init
    cmd_tunnel_sshd >&2
    cat "$THOME/.ssh/id_ed25519.pub"
}

cmd_tunnel_allow() {
    local ip=${1:-} file=${2:-} key
    [[ $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || $ip =~ ^[0-9a-fA-F:]+$ ]] || die "peer ip"
    [[ -r $file ]] || die "pubkey file not readable"
    key=$(head -1 "$file")
    [[ $key =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+( [^\"]*)?$ ]] || die "expected one ssh-ed25519 public key"
    getent passwd "$TUSR" >/dev/null || die "run tunnel-user first"
    # Defense in depth: the sshd Match block (tunnel-sshd) is the real limit.
    # "none" for permitlisten is sshd_config syntax only: in authorized_keys it
    # is a "bad key option" and sshd silently skips the whole line. Port 1 can't
    # be bound by this unprivileged user (unless ip_unprivileged_port_start
    # says otherwise), so -R is refused here as well.
    printf 'from="%s",restrict,port-forwarding,permitopen="127.0.0.1:3306",permitlisten="127.0.0.1:1",command="/bin/false" %s\n' "$ip" "$key" \
        | put_ssh_file authorized_keys
}

cmd_tunnel_pin() {
    local host=${1:-} file=${2:-} key
    [[ $host =~ ^[A-Za-z0-9.-]+$ ]] || die "peer host name"
    [[ -r $file ]] || die "host key file not readable"
    key=$(awk '{print $1" "$2; exit}' "$file")
    [[ $key =~ ^ssh-(ed25519|rsa)\ [A-Za-z0-9+/=]+$ ]] || die "expected an SSH host public key"
    getent passwd "$TUSR" >/dev/null || die "run tunnel-user first"
    printf '%s %s\n' "$host" "$key" | put_ssh_file known_hosts
}

cmd_tunnel() {
    local host=${1:-}
    [[ $host =~ ^[A-Za-z0-9.-]+$ ]] || die "peer host name"
    cat > /etc/systemd/system/dsip-repl-tunnel.service <<UNIT
[Unit]
Description=SSH tunnel to the replication source ($host)
After=network-online.target
Wants=network-online.target

[Service]
User=$TUSR
ExecStart=/usr/bin/ssh -N -o BatchMode=yes -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o IdentitiesOnly=yes -i $THOME/.ssh/id_ed25519 -L 127.0.0.1:3307:127.0.0.1:3306 -- $TUSR@$host
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --now dsip-repl-tunnel.service
}

# queries (not ours, not idle) running longer than $1 seconds: the dump's
# global read lock would wait behind them and block every writer meanwhile
long_queries() {
    mysql -sN -e "SELECT ID, TIME, LEFT(REPLACE(IFNULL(INFO, ''), '\n', ' '), 60) FROM information_schema.PROCESSLIST WHERE COMMAND IN ('Query', 'Execute') AND TIME > $1 AND ID <> CONNECTION_ID()"
}

cmd_dump() {
    local peer_receives dom busy
    peer_receives=$(owned_by "$NODE")
    [[ $(mysql -sN -e 'SELECT @@log_bin') == 1 ]] || die "binary log is off"
    dom=$(mysql -sN -e 'SELECT @@gtid_domain_id')
    [[ $dom =~ ^[0-9]+$ ]] || die "unexpected gtid_domain_id"
    busy=$(long_queries 60) || die "cannot read the process list"
    [[ -z $busy ]] || die "queries running over 60 s would hold up the dump's global read lock; wait or kill them:
$busy"
    if [[ ",$(mysql -sN -e 'SELECT @@gtid_binlog_pos')" != *",$dom-"* ]]; then
        echo "replication.sh: note: domain $dom has no binlogged transactions yet; the receiver will start it from the beginning of this binlog" >&2
    fi
    # the writer's own domain, for cmd_start (the dump's position can list several)
    echo "-- dsip_writer_domain=$dom"
    # recreate the tables on the receiver (column order must match the writer);
    # --single-transaction takes a brief global read lock (checked above)
    mariadb-dump --single-transaction --gtid --master-data=2 --skip-triggers kamailio $peer_receives
}

cmd_start() {
    local seed=${1:-} pwfile=${2:-} pos dom writer pw cur merged
    [[ -r $seed && -r $pwfile ]] || die "usage: start <seed.sql> <secret-file>"
    pw=$(head -1 "$pwfile")
    [[ $pw =~ ^[A-Za-z0-9]{16,64}$ ]] || die "unexpected secret format"
    writer=''
    if [[ -r $ACTIVE ]]; then
        writer=$(sed -nE '/^([a-z][a-z0-9_]*)\.replicate_do_table.*/{s//\1/p;q}' "$ACTIVE")
    fi
    name_ok "$writer" || die "no replication filters active ($ACTIVE)"
    # everything is checked and computed before the first change: the seed
    # load drops and recreates tables (and their audit triggers). An empty
    # position is valid (the writer had no transactions yet).
    pos=$(seed_pos "$seed") || die "no gtid position line in the seed (dump with: replication.sh dump)"
    dom=$(seed_domain "$seed")
    [[ -n $dom ]] || die "no writer domain in the seed (dump with: replication.sh dump)"
    [[ $(mysql -sN -e 'SELECT @@log_bin') == 1 ]] || die "binary log is off"
    gtid_merge "" "$pos" "$dom" >/dev/null || die "bad writer domain '$dom' in the seed"
    # stop first: nothing may apply rows to the tables the seed recreates.
    # The current position is read only once every replica has stopped, so
    # another source's domain can't move after it was read.
    mysql -e 'STOP ALL SLAVES'
    cur=$(mysql -sN -e 'SELECT @@gtid_slave_pos') || die "cannot read gtid_slave_pos (replicas are stopped)"
    merged=$(gtid_merge "$cur" "$pos" "$dom") || die "bad writer domain '$dom' in the seed (replicas are stopped)"
    mysql --init-command='SET SESSION sql_log_bin = 0' kamailio < "$seed"
    mysql <<SQL
SET GLOBAL gtid_slave_pos = '$merged';
CHANGE MASTER '$writer' TO MASTER_HOST='127.0.0.1', MASTER_PORT=3307, MASTER_USER='dsip_repl',
    MASTER_PASSWORD='$pw', MASTER_USE_GTID=slave_pos;
START ALL SLAVES;
SQL
    cmd_status
    echo "now re-run resources/audit/apply.sh on this host: loading the seed dropped the audit triggers on the replicated tables"
}

cmd_status() {
    mysql -e 'SHOW ALL SLAVES STATUS\G' | grep -E 'Connection_name|Slave_(IO|SQL)_Running:|Seconds_Behind_Master|Last_(IO|SQL)_Error:' || echo "no replica connections"
}

cmd_stop() { mysql -e 'STOP ALL SLAVES'; systemctl disable --now dsip-repl-tunnel.service 2>/dev/null || true; }

[[ ${1:-} == --functions-only ]] && { return 0 2>/dev/null || exit 0; }

case "${1:-}" in
    stage) shift; cmd_stage "$@" ;;
    activate) cmd_activate ;;
    source-user) cmd_source_user ;;
    tunnel-user) cmd_tunnel_user ;;
    tunnel-sshd) cmd_tunnel_sshd ;;
    fix-binlog-dir) cmd_fix_binlog_dir ;;
    tunnel-allow) shift; cmd_tunnel_allow "$@" ;;
    tunnel-pin) shift; cmd_tunnel_pin "$@" ;;
    tunnel) shift; cmd_tunnel "$@" ;;
    dump) cmd_dump ;;
    start) shift; cmd_start "$@" ;;
    status) cmd_status ;;
    stop) cmd_stop ;;
    *) sed -n '2,/^$/{/^$/!p}' "$0"; exit 2 ;;
esac
