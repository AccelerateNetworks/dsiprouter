#!/usr/bin/env bash

# Debug this script if in debug mode
(( $DEBUG == 1 )) && set -x

# ENABLED=1 --> install, ENABLED=0 --> do nothing, ENABLED=-1 uninstall
ENABLED=1

# Import dsip_lib utility / shared functions if not already
if [[ "$DSIP_LIB_IMPORTED" != "1" ]]; then
    . ${DSIP_PROJECT_DIR}/dsiprouter/dsip_lib.sh
fi

function installSQL {
    # Creates acc/cdrs only when missing and adds the dSIPRouter columns a stock
    # acc lacks; never drops or rewrites them, so it is safe on a live host
    # (every `dsiprouter installmodules` runs it). kamailio_cdrs comes from
    # resources/schema/apply.sh, after the fork's columns exist.
    printdbg "Adding the tables and columns needed for CDR's within dSIPRouter (existing ones are kept)..."
    withRootDBConn --db="$KAM_DB_NAME" mysql -sN <${DSIP_PROJECT_DIR}/gui/modules/cdr/cdrs.sql
}

function install {
    installSQL
    enableKamailioConfigAttrib 'WITH_CDRS' ${DSIP_KAMAILIO_CONFIG_FILE}
    printdbg "CDR module installed"
}

function uninstall {
    disableKamailioConfigAttrib 'WITH_CDRS' ${DSIP_KAMAILIO_CONFIG_FILE}
    printdbg "CDR module uninstalled"
}

function main {
    if [[ ${ENABLED} -eq 1 ]]; then
        install && exit 0 || exit 1
    elif [[ ${ENABLED} -eq -1 ]]; then
        uninstall && exit 0 || exit 1
    else
        exit 0
    fi
}

main
