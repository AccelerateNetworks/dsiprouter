#!/usr/bin/env bash
#
# Give the dSIPRouter GUI its own MariaDB account on THIS host only.
#
#   resources/systemd/create-gui-db-user.sh [--rotate] [account]   (default dsip_gui)
#
# - random password, written only to /etc/credstore/dsiprouter-gui-db-pass
#   (root:root 0600; systemd hands the service a copy, see
#   dsiprouter-gui-db-user.conf); never printed
# - CREATE USER / ALTER USER and GRANTs run with sql_log_bin=0: hosts that
#   replicate to each other each get their own password, nothing replicates
# - grants: a copy of the GUI's current account (KAM_DB_USER@localhost) on
#   this host, so nothing the GUI does changes
# - installs the dsiprouter.service drop-in; does NOT restart the GUI (a
#   restart pushes settings.py into the running Kamailio: compare
#   `kamcmd cfg.get` before and after)
# Re-running re-copies the grants (all of the account's grants are revoked
# first) and keeps the existing password; --rotate makes a new password,
# which the running GUI only picks up after `systemctl restart dsiprouter`.
# Rollback: rm /etc/systemd/system/dsiprouter.service.d/gui-db-user.conf;
# systemctl daemon-reload; systemctl restart dsiprouter;
# mysql -e "SET SESSION sql_log_bin=0; DROP USER '<account>'@'localhost'"
set -euo pipefail

ROTATE=0
if [[ ${1:-} == --rotate ]]; then ROTATE=1; shift; fi
ACCOUNT=${1:-dsip_gui}
SRC_ACCOUNT=${KAM_DB_USER:-kamailio}
CRED=/etc/credstore/dsiprouter-gui-db-pass
DROPIN_DIR=/etc/systemd/system/dsiprouter.service.d
HERE=$(cd "$(dirname "$0")" && pwd)

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 2; }
[[ $ACCOUNT =~ ^[a-z0-9_]{1,32}$ && $SRC_ACCOUNT =~ ^[a-z0-9_]{1,32}$ ]] || { echo "bad account name" >&2; exit 2; }
[[ $ACCOUNT != "$SRC_ACCOUNT" ]] || { echo "the GUI account must differ from $SRC_ACCOUNT" >&2; exit 2; }

# Grants of the source account, retargeted. Only object-level grants (ON
# `db`.* / `db`.`table`) are copied: global ON *.* lines (USAGE, PROCESS, ...)
# and PROXY lines are not, since on MariaDB they carry the source account's
# password hash (IDENTIFIED BY PASSWORD '*...' / IDENTIFIED VIA ...), which
# would replace this account's password. Any IDENTIFIED clause left on a kept
# line is cut out as well. Nothing here ever prints a hash: see redact().
# -r: raw output; batch mode otherwise doubles the backslash in `dsip\_audit`,
# and the re-applied grant would name a different database
redact() { perl -pe 's/ IDENTIFIED (?:BY|VIA|WITH)\b.*?(?= REQUIRE | WITH (?:GRANT|MAX_)|$)//'; }
OBJECT_GRANT="^GRANT .* ON \`[^\`]+\`\.(\*|\`[^\`]+\`) TO \`${SRC_ACCOUNT}\`@\`localhost\`"
ALL_GRANTS=$(mysql -N -B -r -e "SHOW GRANTS FOR '${SRC_ACCOUNT}'@'localhost'" | redact)
GRANTS=$(grep -E "$OBJECT_GRANT" <<<"$ALL_GRANTS" \
    | sed "s/ TO \`${SRC_ACCOUNT}\`@\`localhost\`/ TO \`${ACCOUNT}\`@\`localhost\`/" || true)
SKIPPED=$(grep -vE "$OBJECT_GRANT" <<<"$ALL_GRANTS" | grep -v '^GRANT USAGE ON \*\.\* TO' || true)
[[ -n $GRANTS ]] || { echo "no object-level grants found for ${SRC_ACCOUNT}@localhost" >&2; exit 1; }
if [[ -n $SKIPPED ]]; then
    echo "not copied (global or proxy grants; IDENTIFIED clauses removed from this listing):" >&2
    sed 's/^/  /' <<<"$SKIPPED" >&2
fi
if grep -v " TO \`${ACCOUNT}\`@\`localhost\`" <<<"$GRANTS" | grep -q . || grep -q ' IDENTIFIED ' <<<"$GRANTS"; then
    echo "unexpected grant line (shown without any IDENTIFIED clause), nothing applied:" >&2
    grep -v " TO \`${ACCOUNT}\`@\`localhost\`" <<<"$GRANTS" | redact >&2 || true
    exit 1
fi

umask 077
install -d -m 700 -o root -g root /etc/credstore
TMP=$(mktemp /etc/credstore/.gui-db-pass.XXXXXX)
trap 'rm -f "$TMP"' EXIT
if [[ $ROTATE == 0 && -s $CRED ]]; then
    cat "$CRED" >"$TMP"            # keep the password the running GUI uses
else
    openssl rand -hex 24 >"$TMP"   # hex: no quoting issues in SQL or URIs
fi

# password goes to mysql on stdin only (not argv, not the terminal)
{
    echo "SET SESSION sql_log_bin = 0;"
    echo "CREATE USER IF NOT EXISTS '${ACCOUNT}'@'localhost' IDENTIFIED BY '$(cat "$TMP")';"
    echo "REVOKE ALL PRIVILEGES, GRANT OPTION FROM '${ACCOUNT}'@'localhost';"
    sed 's/$/;/' <<<"$GRANTS"
    # last, so nothing replayed above can leave a different password in place
    echo "ALTER USER '${ACCOUNT}'@'localhost' IDENTIFIED BY '$(cat "$TMP")';"
} | mysql

chown root:root "$TMP"
chmod 600 "$TMP"
mv -f "$TMP" "$CRED"
trap - EXIT

install -d -m 755 "$DROPIN_DIR"
sed "s/^Environment=DSIP_GUI_DB_USER=.*/Environment=DSIP_GUI_DB_USER=${ACCOUNT}/" \
    "$HERE/dsiprouter-gui-db-user.conf" >"$DROPIN_DIR/gui-db-user.conf"
chmod 644 "$DROPIN_DIR/gui-db-user.conf"
systemctl daemon-reload

echo "account ${ACCOUNT}@localhost ready (object grants copied from ${SRC_ACCOUNT}@localhost); restart dsiprouter to use it"
if [[ $ROTATE == 1 ]]; then
    echo "WARNING: password rotated. The running GUI still holds the old one: its pooled DB" \
         "connections fail as they recycle (within 5 minutes). Restart dsiprouter now (and" \
         "compare kamcmd cfg.get before/after, see above)." >&2
fi
mysql -N -B -r -e "SHOW GRANTS FOR '${ACCOUNT}'@'localhost'" | grep -v '^GRANT USAGE ON \*\.\* TO' | redact
