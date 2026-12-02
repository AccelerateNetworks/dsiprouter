#!/usr/bin/env bash

# Debug this script if in debug mode
(( $DEBUG == 1 )) && set -x

# Import dsip_lib utility / shared functions if not already
if [[ "$DSIP_LIB_IMPORTED" != "1" ]]; then
    . ${DSIP_PROJECT_DIR}/dsiprouter/dsip_lib.sh
fi

function install {
    # create mysql user and group, keeping an existing one: recreating it gives it a new uid and an installed
    # MariaDB can then no longer read its own datadir (aria_log_control: Permission denied)
    # sometimes locks aren't properly removed (this seems to happen often on VM's)
    rm -f /etc/passwd.lock /etc/shadow.lock /etc/group.lock /etc/gshadow.lock &>/dev/null
    if ! id mysql &>/dev/null; then
        groupdel mysql &>/dev/null
        useradd --system --user-group --shell /bin/false --comment "Mysql Database Server" mysql
    fi

    # install mysql packages
    # mariadb 11.x names its tools mariadb-*, the compat packages provide the mysql* names our scripts and kamdbctl use
    # (mysqlimport, mysqldump, mysqladmin, mysqld_safe, ...)
    apt-get install -y mariadb-server mariadb-client-compat mariadb-server-compat

    if (( $? != 0 )); then
        printerr 'Failed installing mariadb packages'
        return 1
    fi

    # MariaDB >= 11.5 defaults to the uca1400 collations, the 10.x servers (Debian 12) use utf8mb3_general_ci /
    # utf8mb4_general_ci: tables the installers create would mix both and comparisons between them fail
    # (ERROR 1267 Illegal mix of collations) and a node would not match its peers, keep the 10.x defaults
    mkdir -p /etc/mysql/mariadb.conf.d
    cat <<'EOF' >/etc/mysql/mariadb.conf.d/99-dsiprouter.cnf
# dSIPRouter: keep the MariaDB 10.x default collations
[mariadbd]
character_set_server = utf8mb4
collation_server = utf8mb4_general_ci
character_set_collations = utf8mb3=utf8mb3_general_ci,utf8mb4=utf8mb4_general_ci
EOF
    systemctl is-active -q mariadb && systemctl restart mariadb

    # if db is remote don't run local service
    reconfigureMysqlSystemdService

    # Make sure no extra configs present on fresh install
    rm -f ~/.my.cnf

    # ensure data directory exists
    mkdir -p /var/lib/mysql
    chown mysql:mysql /var/lib/mysql

    # TODO: selinux/apparmor permissions for mysql
    #       firewall rules (cluster install needs remote access)
    #       configure galera replication (cluster install)
    #       configure group replication (cluster install)

    # TODO: configure mysql to redirect error_log to syslog (as our other services do)
    #       https://mariadb.com/kb/en/systemd/#configuring-mariadb-to-write-the-error-log-to-syslog

    # TODO: configure logrotate to rotate syslog logs from mysql

    return 0
}

function uninstall {
    # Stop and disable services
    systemctl stop mariadb
    systemctl disable mariadb

    # Backup mysql / mariadb
    mv -f /var/lib/mysql /var/lib/mysql.bak.$(date +%Y%m%d_%H%M%S)

    # Uninstall mariadb packages
    apt-get -y remove --purge mariadb\*
    rm -rf /etc/my.cnf*; rm -f /etc/my.cnf*; rm -f ~/*my.cnf
    rm -f /etc/mysql/mariadb.conf.d/99-dsiprouter.cnf

    # TODO: remove selinux/apparmor rules

    # TODO: remove mysql firewall rules

    # TODO: remove mysql syslog config

    # TODO: remove mysql logrotate config

    return 0
}

case "$1" in
    uninstall|remove)
        uninstall
        ;;
    install)
        install
        ;;
    *)
        printerr "usage $0 [install | uninstall]"
        ;;
esac
