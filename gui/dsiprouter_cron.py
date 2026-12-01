#!/opt/dsiprouter/venv/bin/python
#
# summary:
#   dsiprouter cronjob interface script
# usage:
#   /opt/dsiprouter/gui/dsiprouter_cron.py <module> <command> [<args...>]
# supported modules:
#   api
#   cdr
#   fusionpbx
#   lcr
#   ocnfraud
# supported commands:
#   api         -   cleanleases
#               -   synclicenses
#   cdr         -   sendreport <gwgroupid>
#   fusionpbx   -   sync
#   lcr         -   archiveflags
#               -   activatepending
#   ocnfraud    -   ingestanddetect
#               -   checkdeadlines
#               -   refreshrmd
#               -   lrnbackfill
#               -   didreputation
#               -   didrepinbound
#

import sys


if __name__ == '__main__':
    args = sys.argv[1:]
    if len(args) < 2:
        sys.exit(1)
    mod = args.pop(0)
    cmd = args.pop(0)

    if mod == 'api':
        if cmd == 'cleanleases':
            from modules.api.cron_functions import cleanupLeases
            cleanupLeases()
            sys.exit(0)
        elif cmd == 'synclicenses':
            from modules.api.licensemanager.functions import syncLicensesToGlobalState
            syncLicensesToGlobalState()
            sys.exit(0)

    elif mod == 'cdr':
        if cmd == 'sendreport' and len(args) > 0:
            from modules.cdr.cron_functions import sendCdrReport
            gwgroupid = args[0]
            sendCdrReport(gwgroupid)
            sys.exit(0)

    elif mod == 'fusionpbx':
        if cmd == 'sync':
            from modules.fusionpbx.fusionpbx_sync_functions import run_sync
            import settings
            run_sync(settings)
            sys.exit(0)

    elif mod == 'lcr':
        if cmd == 'archiveflags':
            from modules.lcr.cron_functions import archiveStaleQualityFlags
            archiveStaleQualityFlags()
            sys.exit(0)
        elif cmd == 'activatepending':
            from modules.lcr.cron_functions import activatePendingRatedecks
            activatePendingRatedecks()
            sys.exit(0)

    elif mod == 'carrier_email':
        if cmd == 'processinbox':
            from modules.carrier_email.cron_functions import processInbox
            processInbox()
            sys.exit(0)
        elif cmd == 'reconcile' and len(args) > 0:
            from modules.carrier_email.cron_functions import reconcileCarrier
            reconcileCarrier(args[0])
            sys.exit(0)
        elif cmd == 'syncratedeck' and len(args) > 0 and args[0] == 'commio':
            from modules.carrier_email.cron_functions import syncCommioRatedeck
            syncCommioRatedeck()
            sys.exit(0)

    elif mod == 'ocnfraud':
        if cmd == 'ingestanddetect':
            from modules.ocnfraud.cron_functions import ingestAndDetect
            ingestAndDetect()
            sys.exit(0)
        elif cmd == 'checkdeadlines':
            from modules.ocnfraud.cron_functions import checkEscalationDeadlines
            checkEscalationDeadlines()
            sys.exit(0)
        elif cmd == 'refreshrmd':
            from modules.ocnfraud.cron_functions import refreshRmdCache
            refreshRmdCache()
            sys.exit(0)
        elif cmd == 'lrnbackfill':
            from modules.ocnfraud.cron_functions import backfillLrn
            backfillLrn()
            sys.exit(0)
        elif cmd == 'didreputation':
            from modules.ocnfraud.cron_functions import warmDidReputation
            warmDidReputation()
            sys.exit(0)
        elif cmd == 'didrepinbound':
            from modules.ocnfraud.cron_functions import warmInboundDidReputation
            warmInboundDidReputation()
            sys.exit(0)

    sys.exit(1)
