#!/usr/bin/env bash
#
# fetch-db.sh - copy one production host's Kamailio schema and routing data
# to the lab host, without landing anything on the workstation.
#
# Run from a workstation that can `ssh <prod>` and `ssh root@<lab>`:
#
#   tests/harness/tools/fetch-db.sh lcr lcr root@sbc3.callpipe.com
#   tests/harness/tools/fetch-db.sh sbc sbc root@sbc3.callpipe.com
#
# On the production host this only runs read-only commands:
#   mysqldump --single-transaction --skip-lock-tables (no table locks)
#   mysql -e 'SELECT ... FROM information_schema'
# under nice/ionice. Nothing is written, nothing is restarted.
#
# What is copied (streamed through ssh pipes, gzip'd, into the root-only
# /var/lib/sipharness/src/<name>/ on the lab host):
#   schema.sql.gz   mysqldump --no-data --routines --triggers kamailio
#   data.sql.gz     data of every BASE TABLE except the denylist below
#   quality.sql.gz  dsip_lcr_carrier_quality, enabled rows only; the lab
#                   loader blanks phone_number/call_id right after loading
#
# Denylist = call records, logs, caches holding call data, GUI users and
# contact data. Those tables are created empty from the schema.
set -euo pipefail

PROD=${1:?usage: fetch-db.sh <prod-ssh-host> <lab-db-name> <lab-ssh-host>}
NAME=${2:?lab db name}
LAB=${3:?lab ssh host, e.g. root@sbc3.callpipe.com}
DB=${DB:-kamailio}

DENY='^(acc|acc_cdrs|cdrs|missed_calls|dialog|dialog_vars|location|location_attrs|sip_trace|silo|presentity|active_watchers|watchers|pua|xcap|rls_presentity|rls_watchers|htable|topos_d|topos_t|carrier_call_media.*|.*_log|.*_log_.*|.*_cache|.*_archive|.*_backup.*|.*_event|.*_result|.*_details|dsip_stirshaken_fetches|dsip_stirshaken_verification|dsip_stirshaken_route_profile|dsip_call_recordings|ocn_dedup_cdrs_full|ocn_flagged_calls|ocn_escalation|dsip_complaint_.*|dsip_fas_email_.*|dsip_user|dsip_carrier_reconciliation|dsip_carrier_billing_terms|dsip_notification|dsip_ip_intel|dsip_lcr_ratedeck_pending|dsip_endpoint_lease|dsip_cdrinfo|dsip_lcr_carrier_quality)$'

DUMP="nice -n 19 ionice -c3 mysqldump --single-transaction --skip-lock-tables --no-tablespaces --quick --hex-blob"
DEST=/var/lib/sipharness/src/$NAME

ssh "$LAB" "install -d -m 700 $DEST"

echo "[fetch-db] $PROD -> $LAB:$DEST (schema)"
ssh "$PROD" "$DUMP --no-data --routines --triggers $DB" | gzip -c | ssh "$LAB" "cat > $DEST/schema.sql.gz"

tables=$(ssh "$PROD" "mysql -N -B -e \"SELECT table_name FROM information_schema.tables WHERE table_schema='$DB' AND table_type='BASE TABLE' ORDER BY table_name\"" \
    | grep -vE "$DENY" | tr '\n' ' ')
echo "[fetch-db] data tables: $(wc -w <<<"$tables")"
printf '%s\n' $tables | ssh "$LAB" "cat > $DEST/tables.txt"

echo "[fetch-db] data"
ssh "$PROD" "$DUMP --no-create-info --skip-triggers $DB $tables" | gzip -c | ssh "$LAB" "cat > $DEST/data.sql.gz"

echo "[fetch-db] dsip_lcr_carrier_quality (enabled rows)"
if ssh "$PROD" "mysql -N -B -e \"SELECT 1 FROM information_schema.tables WHERE table_schema='$DB' AND table_name='dsip_lcr_carrier_quality'\"" | grep -q 1; then
    ssh "$PROD" "$DUMP --no-create-info --skip-triggers --where='enabled=1' $DB dsip_lcr_carrier_quality" | gzip -c | ssh "$LAB" "cat > $DEST/quality.sql.gz"
fi
ssh "$LAB" "chmod 600 $DEST/*; ls -la $DEST"
echo "[fetch-db] done. On the lab host: /root/harness/labdb.sh build $NAME"
