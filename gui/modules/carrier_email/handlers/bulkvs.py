"""
BulkVS CDR reconciliation handler (API-driven, cron only).
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import base64

import requests

from shared import IO, debugException
from database import startSession, DummySession
import settings
from modules.carrier_email.handlers import (
    billed_minutes, date_range, get_our_cdrs, get_ratedeck_for_carrier,
    lookup_rate, store_reconciliation, send_discrepancy_alert,
)

CARRIER_NAME = 'BulkVS'

_AUTH_HEADER = 'Basic ' + base64.b64encode(
    f"{settings.BULKVS_API_USER}:{settings.BULKVS_API_TOKEN}".encode()
).decode()


def reconcile():
    """Pull BulkVS CDRs for the last N days and compare to our records."""
    start, end = date_range()

    try:
        resp = requests.get(
            f"{settings.BULKVS_API_URL}/voiceDetailRecords",
            headers={'Authorization': _AUTH_HEADER, 'Accept': 'application/json'},
            params={
                'startDate': start.strftime('%Y-%m-%d'),
                'endDate':   end.strftime('%Y-%m-%d'),
            },
            timeout=60,
        )
        resp.raise_for_status()
        raw = resp.content.strip()
        if not raw:
            IO.printinfo("[bulkvs] no CDR records returned for period")
            return
        data = resp.json()
    except Exception as ex:
        IO.printerr("[bulkvs] API request failed")
        debugException(ex)
        return

    # BulkVS returns a list of records or a dict with a 'data' key
    if isinstance(data, dict):
        records = data.get('data') or data.get('records') or data.get('cdrs') or []
    elif isinstance(data, list):
        records = data
    else:
        IO.printwarn(f"[bulkvs] unexpected API response type: {type(data)}")
        return

    if not records:
        IO.printinfo("[bulkvs] no CDR records returned for period")
        return

    IO.printinfo(f"[bulkvs] {len(records)} records from API")

    db = DummySession()
    try:
        db = startSession()
        rates = get_ratedeck_for_carrier(db, CARRIER_NAME)
        our_cdrs = get_our_cdrs(db, CARRIER_NAME, start, end)

        our_cost = 0.0
        carrier_cost = 0.0
        matched = 0
        unmatched = 0

        for rec in records:
            # Normalize field names — BulkVS API uses camelCase
            call_id  = str(rec.get('callId') or rec.get('call_id') or rec.get('id') or '').strip()
            duration = float(rec.get('duration') or rec.get('billableSeconds') or rec.get('seconds') or 0)
            charge   = float(rec.get('charge') or rec.get('cost') or rec.get('amount') or rec.get('billedAmount') or 0)
            dnis     = str(rec.get('dnis') or rec.get('calledNumber') or rec.get('to') or '').strip()
            ani      = str(rec.get('ani') or rec.get('callingNumber') or rec.get('from') or '').strip()

            carrier_cost += charge
            our_row = our_cdrs.get(call_id)
            if our_row:
                matched += 1
                rate = lookup_rate(rates, our_row.lrn or dnis, our_row.src_username or ani)
                our_cost += rate * billed_minutes(our_row.duration)
            else:
                unmatched += 1

        status, discrepancy = store_reconciliation(
            db, CARRIER_NAME, start, end,
            our_cost, carrier_cost, len(records),
            matched, unmatched
        )
        if status == 'flagged':
            send_discrepancy_alert(
                CARRIER_NAME, start, end,
                our_cost, carrier_cost, discrepancy,
                len(records), matched, unmatched
            )
        IO.printinfo(f"[bulkvs] reconcile: {len(records)} records, disc=${discrepancy:+.4f}, status={status}")
    except Exception as ex:
        debugException(ex)
        try: db.rollback()
        except Exception: pass
    finally:
        try: db.close()
        except Exception: pass
