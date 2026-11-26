"""
Endstream CDR reconciliation handler (web scrape, cron only).
Portal: https://portal.endstream.net/secure/Cdr.aspx — no JavaScript required.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import csv
import io
import re
from datetime import datetime, timezone

import requests
from requests.adapters import HTTPAdapter

from shared import IO, debugException
from database import startSession, DummySession
import settings
from modules.carrier_email.handlers import (
    billed_minutes, date_range, get_our_cdrs, get_ratedeck_for_carrier,
    lookup_rate, store_reconciliation, send_discrepancy_alert,
)

CARRIER_NAME = 'Endstream'
_BASE = settings.ENDSTREAM_CDR_URL


def _get_session():
    s = requests.Session()
    s.headers.update({'User-Agent': 'Mozilla/5.0'})
    adapter = HTTPAdapter(max_retries=2)
    s.mount('https://', adapter)
    return s


def _login(session):
    # GET /secure/ which redirects to /index.aspx — that page has the login form
    resp = session.get(f"{_BASE}/secure/", timeout=20, allow_redirects=True)
    resp.raise_for_status()
    login_url = resp.url  # the final redirect URL (e.g. /index.aspx)

    viewstate = re.search(r'id="__VIEWSTATE"\s+value="([^"]*)"', resp.text)
    eventval  = re.search(r'id="__EVENTVALIDATION"\s+value="([^"]*)"', resp.text)
    vsg       = re.search(r'id="__VIEWSTATEGENERATOR"\s+value="([^"]*)"', resp.text)

    # Field names found from actual portal inspection; image button needs .x/.y coords
    post = {
        '__VIEWSTATE':          viewstate.group(1) if viewstate else '',
        '__EVENTVALIDATION':    eventval.group(1) if eventval else '',
        '__VIEWSTATEGENERATOR': vsg.group(1) if vsg else '',
        'ctl00$ContentPlaceHolder1$CtlLoginBox1$txtUsername': settings.ENDSTREAM_USERNAME,
        'ctl00$ContentPlaceHolder1$CtlLoginBox1$txtPassword': settings.ENDSTREAM_PASSWORD,
        'ctl00$ContentPlaceHolder1$CtlLoginBox1$btnLogin.x': '10',
        'ctl00$ContentPlaceHolder1$CtlLoginBox1$btnLogin.y': '10',
    }
    resp = session.post(login_url, data=post, timeout=20)
    resp.raise_for_status()

    if 'logout' not in resp.text.lower() and 'signout' not in resp.text.lower():
        IO.printwarn("[endstream] login may have failed (no logout link found)")

    return resp


def _download_cdrs(session):
    cdr_url = f"{_BASE}/secure/Cdr.aspx"
    resp = session.get(cdr_url, timeout=20)
    resp.raise_for_status()

    viewstate = re.search(r'id="__VIEWSTATE"\s+value="([^"]*)"', resp.text)
    eventval  = re.search(r'id="__EVENTVALIDATION"\s+value="([^"]*)"', resp.text)
    vsg       = re.search(r'id="__VIEWSTATEGENERATOR"\s+value="([^"]*)"', resp.text)

    # btnDownloadText is the "Excel" (CSV) export button
    post = {
        '__VIEWSTATE':          viewstate.group(1) if viewstate else '',
        '__EVENTVALIDATION':    eventval.group(1) if eventval else '',
        '__VIEWSTATEGENERATOR': vsg.group(1) if vsg else '',
        'ctl00$ContentPlaceHolder1$btnDownloadText': 'Excel',
    }
    resp = session.post(cdr_url, data=post, timeout=60)
    resp.raise_for_status()
    return resp.content


def reconcile():
    """Pull Endstream CDRs and compare to our records for the last N days."""
    start, end = date_range()
    session = _get_session()

    try:
        _login(session)
        raw = _download_cdrs(session)
    except Exception as ex:
        IO.printerr("[endstream] failed to fetch CDRs")
        debugException(ex)
        return

    try:
        text_data = raw.decode('utf-8-sig', errors='replace')
    except Exception:
        text_data = raw.decode('latin-1', errors='replace')

    reader = csv.DictReader(io.StringIO(text_data.lstrip('\r\n'), newline=None))
    if not reader.fieldnames:
        IO.printwarn("[endstream] empty CDR response")
        return

    # Actual column names from portal: CallTime, CalledNumber, CallingNumber,
    # OriginatingIpAddress, CallSeconds, BilledSeconds, BilledAmount, Country, Breakout, Prefix
    norm = {h.strip().lower().replace(' ', '_'): h for h in reader.fieldnames if h}

    def col(*aliases):
        for a in aliases:
            if a in norm: return norm[a]
        return None

    time_col   = col('calltime', 'call_time', 'datetime', 'starttime', 'start_time')
    dur_col    = col('billedseconds', 'billed_seconds', 'callseconds', 'call_seconds', 'duration', 'seconds')
    charge_col = col('billedamount', 'billed_amount', 'charge', 'amount', 'cost', 'total')
    dnis_col   = col('callednumber', 'called_number', 'dnis', 'destination', 'to_number')
    ani_col    = col('callingnumber', 'calling_number', 'ani', 'source', 'from_number', 'caller')

    carrier_calls = []
    for row in reader:
        try:
            # Portal numbers include trailing tab chars — strip them
            raw_time = str(row.get(time_col, '') or '').strip() if time_col else ''
            duration = float(str(row.get(dur_col, 0) or 0).strip() or 0) if dur_col else 0
            charge   = float(str(row.get(charge_col, 0) or 0).replace('$', '').strip() or 0) if charge_col else 0.0
            dnis     = str(row.get(dnis_col, '') or '').strip().rstrip('\t') if dnis_col else ''
            ani      = str(row.get(ani_col, '') or '').strip().rstrip('\t') if ani_col else ''

            # Filter to our date range (inclusive of end date since portal returns current month)
            if raw_time:
                try:
                    call_dt = datetime.fromisoformat(raw_time)
                    if call_dt.date() < start.date() or call_dt.date() > end.date():
                        continue
                except Exception:
                    pass

            carrier_calls.append({
                'call_id':  '',  # no call_id in Endstream CDRs
                'call_time': raw_time,
                'duration': duration,
                'charge':   charge,
                'dnis':     dnis,
                'ani':      ani,
            })
        except Exception:
            continue

    if not carrier_calls:
        IO.printinfo("[endstream] no CDR records in date range")
        return

    IO.printinfo(f"[endstream] {len(carrier_calls)} records from portal (in date range)")

    db = DummySession()
    try:
        db = startSession()
        rates = get_ratedeck_for_carrier(db, CARRIER_NAME)
        # Endstream has no call_id; get_our_cdrs returns by call_id key — use without matching
        our_cdrs = get_our_cdrs(db, CARRIER_NAME, start, end)

        our_cost = 0.0
        carrier_cost = 0.0
        unmatched = len(carrier_calls)  # no reliable call_id matching

        for rec in carrier_calls:
            carrier_cost += rec['charge']
            rate = lookup_rate(rates, rec['dnis'], rec['ani'])
            our_cost += rate * billed_minutes(rec['duration'])

        status, discrepancy = store_reconciliation(
            db, CARRIER_NAME, start, end,
            our_cost, carrier_cost, len(carrier_calls),
            0, unmatched
        )
        if status == 'flagged':
            send_discrepancy_alert(
                CARRIER_NAME, start, end,
                our_cost, carrier_cost, discrepancy,
                len(carrier_calls), 0, unmatched
            )
        IO.printinfo(f"[endstream] reconcile: {len(carrier_calls)} records, disc=${discrepancy:+.4f}, status={status}")
    except Exception as ex:
        debugException(ex)
        try: db.rollback()
        except Exception: pass
    finally:
        try: db.close()
        except Exception: pass
