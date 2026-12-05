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

# grants of the source account, retargeted; the USAGE line (password hash) is skipped.
# -r: raw output; batch mode otherwise doubles the backslash in `dsip\_audit`,
# and the re-applied grant would name a different database
GRANTS=$(mysql -N -B -r -e "SHOW GRANTS FOR '${SRC_ACCOUNT}'@'localhost'" \
    | grep -v '^GRANT USAGE ON \*\.\* TO' \
    | sed "s/ TO \`${SRC_ACCOUNT}\`@\`localhost\`/ TO \`${ACCOUNT}\`@\`localhost\`/")
[[ -n $GRANTS ]] || { echo "no grants found for ${SRC_ACCOUNT}@localhost" >&2; exit 1; }
if grep -v " TO \`${ACCOUNT}\`@\`localhost\`" <<<"$GRANTS" | grep -q .; then
    echo "unexpected grant line, not applied:" >&2
    grep -v " TO \`${ACCOUNT}\`@\`localhost\`" <<<"$GRANTS" >&2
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
    echo "ALTER USER '${ACCOUNT}'@'localhost' IDENTIFIED BY '$(cat "$TMP")';"
    echo "REVOKE ALL PRIVILEGES, GRANT OPTION FROM '${ACCOUNT}'@'localhost';"
    sed 's/$/;/' <<<"$GRANTS"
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

echo "account ${ACCOUNT}@localhost ready (grants copied from ${SRC_ACCOUNT}@localhost); restart dsiprouter to use it"
mysql -N -B -r -e "SHOW GRANTS FOR '${ACCOUNT}'@'localhost'" | grep -v '^GRANT USAGE'
