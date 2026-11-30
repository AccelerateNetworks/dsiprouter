#!/usr/bin/env bash
#
# One writer per table, row-based asynchronous replication between two hosts,
# carried over SSH (MariaDB stays on 127.0.0.1; no DB port is opened).
# Run as root. Uses the `dsippeer` user and keys from resources/peer/setup.sh.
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
#   4. replication.sh tunnel <peer-host>
#        on the receiver: dsip-repl-tunnel.service, local 127.0.0.1:3307 to
#        the peer's 127.0.0.1:3306. On the writer, the receiver's key line in
#        ~dsippeer/.ssh/authorized_keys needs: port-forwarding,permitopen="127.0.0.1:3306"
#   5. replication.sh dump > seed.sql     on the writer (tables the peer receives)
#      replication.sh start <seed.sql> <secret-file>   on the receiver
#
# Check: replication.sh status. Stop: replication.sh stop (copies go stale;
# routing on both hosts is unaffected).

set -euo pipefail
die() { echo "replication.sh: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "run as root"

CNF_DIR=/etc/mysql/mariadb.conf.d
STAGED=$CNF_DIR/60-replication.cnf.staged
ACTIVE=$CNF_DIR/60-replication.cnf
NODE=$(hostname -s)

# Table ownership: the writer of each table. Everything else stays per host.
LCR_TABLES="dsip_lcr_carriers dsip_lcr_overrides dsip_lcr_carrier_exclusions dsip_lcr_ratedeck
 dsip_lcr_ratedeck_archive dsip_lcr_ratedeck_pending dsip_lcr_rateinfo dsip_lcr_ocn_rates
 dsip_lcr_ocn_routing dsip_lcr_settings dsip_lcr_carrier_quality dsip_lcr_carrier_quality_archive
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

cmd_stage() {
    local id=${1:-} peer=${2:-} t
    [[ $id =~ ^[1-9][0-9]{0,3}$ ]] || die "server-id: 1..9999, different on every host"
    name_ok "$peer" || die "writer name"
    {
        echo "# staged $(date +%F) by resources/peer/replication.sh; inert until renamed to .cnf"
        echo "[mariadbd]"
        echo "server_id         = $id"
        echo "gtid_domain_id    = $id"
        echo "log_bin           = /var/log/mysql/mariadb-bin"
        echo "binlog_format     = ROW"
        echo "binlog_row_image  = FULL"
        echo "expire_logs_days  = 3"
        echo "log_slave_updates = OFF"
        echo "# receive only the tables the peer ($peer) writes"
        for t in $(owned_by "$peer"); do echo "$peer.replicate_do_table = kamailio.$t"; done
    } > "$STAGED.new"
    chmod 644 "$STAGED.new"; mv -f "$STAGED.new" "$STAGED"
    echo "staged $STAGED"
}

cmd_activate() {
    [[ -f $STAGED ]] || die "nothing staged"
    mv -f "$STAGED" "$ACTIVE"
    echo "now restart MariaDB in the window: systemctl restart mariadb"
}

secret() { head -c 24 /dev/urandom | base64 | tr -d '/+=' | head -c 32; }

cmd_source_user() {
    local pw
    [[ $(mysql -sN -e 'SELECT @@log_bin') == 1 ]] || die "binary log is off: activate and restart first"
    pw=$(secret)
    umask 077
    printf '%s\n' "$pw" > /root/dsip-repl.secret
    # the tunnel ends on 127.0.0.1 here, so the account is local-only
    mysql --init-command='SET SESSION sql_log_bin = 0' <<SQL
CREATE OR REPLACE USER 'dsip_repl'@'127.0.0.1' IDENTIFIED BY '$pw';
GRANT REPLICATION SLAVE ON *.* TO 'dsip_repl'@'127.0.0.1';
SQL
    echo "replication user created; copy /root/dsip-repl.secret to the receiver (root only)"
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
User=dsippeer
ExecStart=/usr/bin/ssh -N -o BatchMode=yes -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -i /var/lib/dsippeer/.ssh/id_ed25519 -L 127.0.0.1:3307:127.0.0.1:3306 dsippeer@$host
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --now dsip-repl-tunnel.service
}

cmd_dump() {
    local peer_receives
    peer_receives=$(owned_by "$NODE")
    [[ $(mysql -sN -e 'SELECT @@log_bin') == 1 ]] || die "binary log is off"
    # recreate the tables on the receiver (column order must match the writer)
    mariadb-dump --single-transaction --gtid --master-data=2 --skip-triggers kamailio $peer_receives
}

cmd_start() {
    local seed=${1:-} pwfile=${2:-} pos writer
    [[ -r $seed && -r $pwfile ]] || die "usage: start <seed.sql> <secret-file>"
    pos=$(grep -m1 -oE "gtid_slave_pos='[0-9-]+(,[0-9-]+)*'" "$seed" | cut -d"'" -f2)
    [[ -n $pos ]] || die "no gtid position in the seed (dump with: replication.sh dump)"
    writer=$(sed -nE 's/^([a-z][a-z0-9_]*)\.replicate_do_table.*/\1/p' "$ACTIVE" | head -1)
    name_ok "$writer" || die "no replication filters active ($ACTIVE)"
    [[ $(mysql -sN -e 'SELECT @@log_bin') == 1 ]] || die "binary log is off"
    mysql --init-command='SET SESSION sql_log_bin = 0' kamailio < "$seed"
    local cur pw
    cur=$(mysql -sN -e 'SELECT @@gtid_slave_pos')
    # keep other domains' positions, replace the writer's domain
    local dom=${pos%%-*} merged
    merged=$(echo "$cur" | tr ',' '\n' | grep -vE "^$dom-" | grep -v '^$' | paste -sd, -)
    merged=${merged:+$merged,}$pos
    pw=$(head -1 "$pwfile")
    [[ $pw =~ ^[A-Za-z0-9]{16,64}$ ]] || die "unexpected secret format"
    mysql <<SQL
STOP ALL SLAVES;
SET GLOBAL gtid_slave_pos = '$merged';
CHANGE MASTER '$writer' TO MASTER_HOST='127.0.0.1', MASTER_PORT=3307, MASTER_USER='dsip_repl',
    MASTER_PASSWORD='$pw', MASTER_USE_GTID=slave_pos;
START ALL SLAVES;
SQL
    cmd_status
}

cmd_status() {
    mysql -e 'SHOW ALL SLAVES STATUS\G' | grep -E 'Connection_name|Slave_(IO|SQL)_Running:|Seconds_Behind_Master|Last_(IO|SQL)_Error:' || echo "no replica connections"
}

cmd_stop() { mysql -e 'STOP ALL SLAVES'; systemctl disable --now dsip-repl-tunnel.service 2>/dev/null || true; }

case "${1:-}" in
    stage) shift; cmd_stage "$@" ;;
    activate) cmd_activate ;;
    source-user) cmd_source_user ;;
    tunnel) shift; cmd_tunnel "$@" ;;
    dump) cmd_dump ;;
    start) shift; cmd_start "$@" ;;
    status) cmd_status ;;
    stop) cmd_stop ;;
    *) sed -n '2,30p' "$0"; exit 2 ;;
esac
