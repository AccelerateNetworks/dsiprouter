import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from shared import debugException


def processInbox():
    """Poll lcr@ IMAP inbox, route carrier emails to handlers, forward the rest."""
    try:
        from modules.carrier_email.functions import process_inbox
        process_inbox()
    except Exception as ex:
        debugException(ex)


def reconcileCarrier(carrier):
    """Pull last 7 days of CDRs from a carrier and compare to our records.

    carrier: 'bulkvs' | 'endstream' | 'idt' | 'commio'
    """
    try:
        if carrier == 'bulkvs':
            from modules.carrier_email.handlers.bulkvs import reconcile
            reconcile()
        elif carrier == 'endstream':
            from modules.carrier_email.handlers.endstream import reconcile
            reconcile()
        elif carrier == 'idt':
            from modules.carrier_email.handlers.idt import reconcile
            reconcile()
        elif carrier == 'commio':
            from modules.carrier_email.handlers.commio import reconcile
            reconcile()
        else:
            raise ValueError(f"Unknown carrier: {carrier}")
    except Exception as ex:
        debugException(ex)


def syncCommioRatedeck():
    """Fetch the Commio Prime ratedeck and update dsip_lcr_ratedeck if changed."""
    try:
        from modules.carrier_email.handlers.commio import sync_ratedeck
        sync_ratedeck()
    except Exception as ex:
        debugException(ex)
