#!/usr/bin/env bash

# Debug this script if in debug mode
(( $DEBUG == 1 )) && set -x

# Import dsip_lib utility / shared functions if not already
if [[ "$DSIP_LIB_IMPORTED" != "1" ]]; then
    . ${DSIP_PROJECT_DIR}/dsiprouter/dsip_lib.sh
fi

# Replace a packaged Kamailio module with one built from the same source plus a patch of ours.
# usage: kamPatchedModule <module> <patch file> <require|if-applies|remove>
#   require     the patch must apply (or already be applied) to ${SRC_DIR}/kamailio, else fail
#   if-applies  build ours while the patch still applies; once the source has changed there
#               (upstream fixed it its own way) put the packaged module back
#   remove      put the packaged module back
# The packaged file is set aside with a local diversion to <module>.so.distrib, the form the
# routers run (made there by hand: dpkg-divert --local --rename --divert X.so.distrib --add X.so),
# so this is safe on a host that already has it. With the diversion in place a package upgrade or
# reinstall writes its file to .distrib and leaves ours alone; a new upstream version brings a new
# source tree, and the next run of the installer builds and installs the module again.
function kamPatchedModule() {
    local MOD="$1" PATCH="$2" MODE="$3"
    local SO="${KAM_MODULES_DIR}/${MOD}.so"
    local SRC="${SRC_DIR}/kamailio"
    local WANT=0 OWNER TRUENAME

    if [[ "$MODE" != "remove" ]]; then
        if ( cd ${SRC} && patch -p1 -R -s -f --dry-run <${PATCH} ) &>/dev/null; then
            # our patch is already in this tree (installer run again on the same source)
            WANT=1
        elif ( cd ${SRC} && patch -p1 -s -f --dry-run <${PATCH} ) &>/dev/null; then
            ( cd ${SRC} && patch -p1 -s <${PATCH} ) || return 1
            WANT=1
        elif [[ "$MODE" == "require" ]]; then
            printerr "$(basename ${PATCH}) does not apply to the kamailio source in ${SRC}"
            return 1
        else
            printwarn "$(basename ${PATCH}) no longer applies to this kamailio source, using the packaged ${MOD} module"
        fi
    fi

    # who diverted the packaged file, if anyone: LOCAL, a package name, or nothing
    OWNER=$(dpkg-divert --listpackage ${SO} 2>/dev/null)
    TRUENAME=$(dpkg-divert --truename ${SO} 2>/dev/null)

    if (( WANT == 1 )); then
        ( cd ${SRC}/src/modules/${MOD} && make -j $(nproc) ) || return 1
        if [[ -z "$OWNER" ]]; then
            if [[ ! -e ${SO} ]]; then
                printerr "${SO} is not installed, nothing to replace"
                return 1
            fi
            dpkg-divert --local --rename --divert ${SO}.distrib --add ${SO} || return 1
            TRUENAME="${SO}.distrib"
        fi
        # never overwrite the only copy of the packaged module
        if [[ ! -e ${TRUENAME} ]]; then
            printerr "${SO} is diverted to ${TRUENAME}, which is missing: reinstall the package that owns it"
            return 1
        fi
        install -m 644 ${SRC}/src/modules/${MOD}/${MOD}.so ${SO} || return 1
    elif [[ -n "$OWNER" ]]; then
        # ours goes only when the packaged file is there to take its place
        if [[ -e ${TRUENAME} ]]; then
            rm -f ${SO}
        fi
        if [[ "$OWNER" == "LOCAL" ]]; then
            dpkg-divert --local --rename --remove ${SO} || return 1
        else
            dpkg-divert --package ${OWNER} --rename --remove ${SO} || return 1
        fi
    fi
    return 0
}

function install() {
    local KAM_SOURCES_LIST="/etc/apt/sources.list.d/kamailio.list"
    local KAM_PREFS_CONF="/etc/apt/preferences.d/kamailio.pref"
    local NPROC=$(nproc)

    # Install Dependencies and remove any conflicting packages
    { dpkg -l ufw &>/dev/null && apt-get remove -y ufw || :; } &&
    apt-get install -y curl wget sed gawk vim perl uuid-dev libssl-dev logrotate rsyslog \
        libcurl4-openssl-dev libjansson-dev cmake firewalld build-essential certbot \
        pkg-config dh-autoreconf git libjwt-dev libevent-dev patch

    if (( $? != 0 )); then
        printerr 'Failed installing required packages'
        return 1
    fi

    # Configure OpenSSL to a default provider
    sed -i -e 's/# providers =/providers =/' -e 's/# \[provider_sect/\[provider_sect/' -e 's/# default =/default =/' -e 's/# \[default_sect/\[default_sect/' -e 's/# activate/activate/' /etc/ssl/openssl.cnf

    # create kamailio user and group
    mkdir -p /var/run/kamailio
    # sometimes locks aren't properly removed (this seems to happen often on VM's)
    rm -f /etc/passwd.lock /etc/shadow.lock /etc/group.lock /etc/gshadow.lock &>/dev/null
    userdel kamailio &>/dev/null; groupdel kamailio &>/dev/null
    useradd --system --user-group --shell /bin/false --comment "Kamailio SIP Proxy" kamailio
    chown -R kamailio:kamailio /var/run/kamailio

    # allow root to fix permissions before starting services (required to work with SELinux enabled)
    usermod -a -G kamailio root

    # Debian 13 ships Kamailio 6.0 in its own archive and the kamailio.org repo has no trixie
    # release, so the packages come from Debian; remove a kamailio.org repo a previous attempt left
    rm -f ${KAM_SOURCES_LIST} ${KAM_PREFS_CONF} /etc/apt/trusted.gpg.d/kamailiodebkey.gpg

    # Update repo sources cache
    apt-get update -y

    # Install Kamailio packages
    apt-get install -y kamailio kamailio-mysql-modules kamailio-extra-modules \
        kamailio-tls-modules kamailio-websocket-modules kamailio-presence-modules \
        kamailio-json-modules kamailio-sctp-modules || {
        printerr 'Failed installing kamailio packages'
        return 1
    }

    # the STIR/SHAKEN module is built from the source of the installed version (Debian does not package it),
    # e.g. 6.0.1-1+deb13u2 -> 6.0.1
    local KAM_SRC_VER=$(dpkg-query -W -f '${Version}' kamailio 2>/dev/null | sed -E 's/^[0-9]+://; s/-[^-]*$//')
    if [[ -z "$KAM_SRC_VER" ]]; then
        printerr 'Could not determine the installed kamailio version'
        return 1
    fi

    # get info about the kamailio install for later use in script
    KAM_MODULES_DIR=$(find /usr/lib{32,64,}/{i386*/*,i386*/kamailio/*,x86_64*/*,x86_64*/kamailio/*,*} -name drouting.so -printf '%h' -quit 2>/dev/null)

    # create kamailio defaults config
    cp -f ${DSIP_PROJECT_DIR}/kamailio/systemd/kamailio.conf /etc/default/kamailio.conf
    # create kamailio tmp files
    echo "d /run/kamailio 0750 kamailio kamailio" > /etc/tmpfiles.d/kamailio.conf

    # Configure Kamailio and Required Database Modules
    mkdir -p ${SYSTEM_KAMAILIO_CONFIG_DIR} ${BACKUPS_DIR}/kamailio
    mv -f ${SYSTEM_KAMAILIO_CONFIG_DIR}/kamctlrc ${BACKUPS_DIR}/kamailio/kamctlrc.$(date +%Y%m%d_%H%M%S)
    if [[ -z "${ROOT_DB_PASS-unset}" ]]; then
        local ROOTPW_SETTING="DBROOTPWSKIP=yes"
    else
        local ROOTPW_SETTING="DBROOTPW=\"${ROOT_DB_PASS}\""
    fi

    # TODO: we should set STORE_PLAINTEXT_PW to 0, this is not default but would need tested
    (cat << EOF
DBENGINE=MYSQL
DBHOST="${KAM_DB_HOST}"
DBPORT="${KAM_DB_PORT}"
DBNAME="${KAM_DB_NAME}"
DBROUSER="${KAM_DB_USER}"
DBROPW="${KAM_DB_PASS}"
DBRWUSER="${KAM_DB_USER}"
DBRWPW="${KAM_DB_PASS}"
DBROOTHOST="${ROOT_DB_HOST}"
DBROOTPORT="${ROOT_DB_PORT}"
DBROOTUSER="${ROOT_DB_USER}"
${ROOTPW_SETTING}
CHARSET=utf8
EXTRA_MODULES="imc cpl siptrace domainpolicy carrierroute drouting userblocklist htable purple uac pipelimit mtree sca mohqueue rtpproxy rtpengine secfilter"
INSTALL_EXTRA_TABLES=yes
INSTALL_PRESENCE_TABLES=yes
INSTALL_DBUID_TABLES=yes
#STORE_PLAINTEXT_PW=0
EOF
    ) > ${SYSTEM_KAMAILIO_CONFIG_DIR}/kamctlrc

    # in mariadb ver >= 10.6.1 --port= now defaults to transport=tcp
    # we want socket connections for root as default so apply our patch to kamdbctl
    # TODO: commit upstream (https://github.com/kamailio/kamailio.git)
    (
        cd /usr/lib/x86_64-linux-gnu/kamailio/kamctl &&
        patch -p3 -N <${DSIP_PROJECT_DIR}/kamailio/kamdbctl.patch
    )
    if (( $? > 1 )); then
        printerr 'Failed patching kamdbctl'
        return 1
    fi

    # Execute 'kamdbctl create' to create the Kamailio database schema
    kamdbctl create || {
        printerr 'Failed creating kamailio database'
        return 1
    }

    # Enable and start firewalld if not already running
    systemctl enable firewalld

    # Setup firewall rules
    firewall-cmd --zone=public --add-port=${KAM_SIP_PORT}/udp --permanent
    firewall-cmd --zone=public --add-port=${KAM_SIP_PORT}/tcp --permanent
    firewall-cmd --zone=public --add-port=${KAM_SIPS_PORT}/tcp --permanent
    firewall-cmd --zone=public --add-port=${KAM_WSS_PORT}/tcp --permanent
    firewall-cmd --zone=public --add-port=${KAM_DMQ_PORT}/udp --permanent
    firewall-cmd --zone=public --add-port=22/tcp --permanent
    firewall-cmd --reload

    systemctl start firewalld

    # Configure Kamailio systemd service
    mkdir -p /etc/systemd/system/kamailio.service.d/
    cp -f ${DSIP_PROJECT_DIR}/kamailio/systemd/kamailio-v2.service /etc/systemd/system/kamailio.service.d/00-dsiprouter.conf
    chmod 755 /etc/systemd/system/kamailio.service.d/
    chmod 644 /etc/systemd/system/kamailio.service.d/00-dsiprouter.conf
    systemctl daemon-reload
    systemctl enable kamailio

    # Configure rsyslog defaults
    if ! grep -q 'dSIPRouter rsyslog.conf' /etc/rsyslog.conf 2>/dev/null; then
        cp -f ${DSIP_PROJECT_DIR}/resources/syslog/rsyslog.conf /etc/rsyslog.conf
    fi

    # Setup kamailio Logging
    cp -f ${DSIP_PROJECT_DIR}/resources/syslog/kamailio.conf /etc/rsyslog.d/kamailio.conf
    touch /var/log/kamailio.log
    # rsyslog only applies $FileGroup to files it creates
    chown root:kamailio /var/log/kamailio.log
    chmod 640 /var/log/kamailio.log
    systemctl restart rsyslog

    # Setup logrotate
    cp -f ${DSIP_PROJECT_DIR}/resources/logrotate/kamailio /etc/logrotate.d/kamailio

    # Setup Kamailio to use the CA cert's that are shipped with the OS
    mkdir -p ${DSIP_SYSTEM_CONFIG_DIR}/certs/stirshaken
    ln -s /etc/ssl/certs/ca-certificates.crt ${DSIP_SSL_CA}
    updateCACertsDir

    # setup STIR/SHAKEN module for kamailio
    ## libjwt comes from Debian (libjwt-dev 1.17.x, installed above): libstirshaken needs libjwt 1.x,
    ## it decodes a PASSporT without a key to read x5u before fetching the cert, which libjwt 2.x rejects
    ## remove a libjwt source build an earlier install left in /usr/lib, it would shadow the Debian library
    if [[ -d ${SRC_DIR}/libjwt ]]; then
        ( cd ${SRC_DIR}/libjwt && make uninstall; ) &>/dev/null || true
        rm -rf ${SRC_DIR}/libjwt
        ldconfig
    fi

    ## compile and install libks
    ## full history of the tag (--single-branch, not --depth 1): its CMake needs the previous tag
    if [[ ! -d ${SRC_DIR}/libks ]]; then
        git clone --single-branch -c advice.detachedHead=false https://github.com/signalwire/libks -b v1.8.3 ${SRC_DIR}/libks
    fi
    (
        cd ${SRC_DIR}/libks &&
        cmake -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_BUILD_TYPE=Release . &&
        make -j $NPROC &&
        make -j $NPROC install
    ) || {
        printerr 'Failed to compile and install libks'
        return 1
    }

    ## compile and install libstirshaken
    ## pinned to the commit tested on Debian 13
    local LIBSTIRSHAKEN_COMMIT='cb6ede40b3ce12ab76e370186a14dc141839ef07'
    if [[ -d ${SRC_DIR}/libstirshaken ]] && [[ "$(git -C ${SRC_DIR}/libstirshaken rev-parse HEAD 2>/dev/null)" != "$LIBSTIRSHAKEN_COMMIT" ]]; then
        ( cd ${SRC_DIR}/libstirshaken && make uninstall; ) &>/dev/null || true
        rm -rf ${SRC_DIR}/libstirshaken
    fi
    if [[ ! -d ${SRC_DIR}/libstirshaken ]]; then
        git init -q ${SRC_DIR}/libstirshaken &&
        git -C ${SRC_DIR}/libstirshaken fetch -q --depth 1 https://github.com/signalwire/libstirshaken "$LIBSTIRSHAKEN_COMMIT" &&
        git -C ${SRC_DIR}/libstirshaken -c advice.detachedHead=false checkout -q FETCH_HEAD || {
            printerr 'Failed to download libstirshaken'
            rm -rf ${SRC_DIR}/libstirshaken
            return 1
        }
    fi
    (
        # TODO: commit updates to upstream to fix EVP_PKEY_cmp being deprecated
        cd ${SRC_DIR}/libstirshaken &&
        ./bootstrap.sh &&
        ./configure --prefix=/usr CFLAGS='-Wno-deprecated-declarations' LDFLAGS='-L/usr/lib' &&
        make -j $NPROC &&
        make -j $NPROC install &&
        ldconfig
    ) || {
        printerr 'Failed to compile and install libstirshaken'
        return 1
    }

    ## compile and install STIR/SHAKEN module
    ## the module must be built from the source of the installed kamailio version, not KAM_VERSION
    ## reuse repo if it exists and matches that version
    if [[ -d ${SRC_DIR}/kamailio ]]; then
        if [[ "$(getGitTagFromShallowRepo ${SRC_DIR}/kamailio)" != "${KAM_SRC_VER}" ]]; then
            rm -rf ${SRC_DIR}/kamailio
            git clone --depth 1 -c advice.detachedHead=false -b ${KAM_SRC_VER} https://github.com/kamailio/kamailio.git ${SRC_DIR}/kamailio
        fi
    else
        git clone --depth 1 -c advice.detachedHead=false -b ${KAM_SRC_VER} https://github.com/kamailio/kamailio.git ${SRC_DIR}/kamailio
    fi
    (
        cd ${SRC_DIR}/kamailio/src/modules/stirshaken &&
        make -j $NPROC
    ) &&
    cp -f ${SRC_DIR}/kamailio/src/modules/stirshaken/stirshaken.so ${KAM_MODULES_DIR}/ || {
        printerr 'Failed to compile and install STIR/SHAKEN module'
        return 1
    }

    ## dialog module: dlg_bye("all") can leave one leg of the call up
    ## the first leg's 200 may move the dialog to deleted before the BYE for the second leg is built,
    ## which is then never sent. Fixed upstream in 6.0.5; older packaged versions get the module
    ## rebuilt from the same source with dialog-bye-all.patch
    if dpkg --compare-versions "${KAM_SRC_VER}" lt 6.0.5; then
        kamPatchedModule dialog ${DSIP_PROJECT_DIR}/kamailio/dialog-bye-all.patch require
    else
        kamPatchedModule dialog ${DSIP_PROJECT_DIR}/kamailio/dialog-bye-all.patch remove
    fi || {
        printerr 'Failed to compile and install the patched dialog module'
        return 1
    }

    ## http_async_client module: a finished request leaves its socket event behind
    ## with the libcurl of Debian 13 the event then fires for whatever reuses that fd number and
    ## the worker logs "Cell for handler ... not found in table" without end (it filled a disk).
    ## Upstream has the fix on its branches but in no release up to 6.0.6 / 6.1.0, so there is no
    ## version to test for: ours is built for as long as the patch applies to the source
    kamPatchedModule http_async_client ${DSIP_PROJECT_DIR}/kamailio/http-async-stale-event.patch if-applies || {
        printerr 'Failed to compile and install the patched http_async_client module'
        return 1
    }

    # NOTE: the uac.patch the older releases apply is not needed, uac in kamailio >= 6.0 has reload_delta

    return 0
}

function uninstall() {
    # Stop and disable services
    systemctl stop kamailio
    systemctl disable kamailio

    # Backup kamailio configuration directory
    cp -rf ${SYSTEM_KAMAILIO_CONFIG_DIR}/. ${BACKUPS_DIR}/kamailio/
    rm -rf ${SYSTEM_KAMAILIO_CONFIG_DIR}

    # Uninstall Stirshaken Required Packages
    # libjwt is the Debian package (libjwt-dev), it is left installed like the other build dependencies
    ( cd ${SRC_DIR}/libks; make uninstall; exit $?; ) && rm -rf ${SRC_DIR}/libks
    ( cd ${SRC_DIR}/libstirshaken; make uninstall;exit $?; ) && rm -rf ${SRC_DIR}/libstirshaken
    rm -rf ${SRC_DIR}/kamailio

    # Remove our patched modules so the packages own their files again
    kamPatchedModule dialog "" remove
    kamPatchedModule http_async_client "" remove

    # Uninstall Kamailio modules
    apt-get -y remove --purge kamailio\*

    # Remove firewall rules that was created by us:
    firewall-cmd --zone=public --remove-port=${KAM_SIP_PORT}/udp --permanent
    firewall-cmd --zone=public --remove-port=${KAM_SIP_PORT}/tcp --permanent
    firewall-cmd --zone=public --remove-port=${KAM_SIPS_PORT}/tcp --permanent
    firewall-cmd --zone=public --remove-port=${KAM_WSS_PORT}/tcp --permanent
    firewall-cmd --zone=public --remove-port=${KAM_DMQ_PORT}/udp --permanent
    firewall-cmd --reload

    # Remove systemd service files
    rm -f /etc/systemd/system/kamailio.service.d/00-dsiprouter.conf
    rmdir --ignore-fail-on-non-empty /etc/systemd/system/kamailio.service.d/ 2>/dev/null
    systemctl daemon-reload

    # Remove kamailio Logging
    rm -f /etc/rsyslog.d/kamailio.conf

    # Remove logrotate settings
    rm -f /etc/logrotate.d/kamailio

    return 0
}

case "$1" in
    install)
        install && exit 0 || exit 1
        ;;
    uninstall)
        uninstall && exit 0 || exit 1
        ;;
    *)
        printerr "Usage: $0 [install | uninstall]"
        exit 1
        ;;
esac
