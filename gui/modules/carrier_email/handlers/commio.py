"""
Commio (ThinQ) CDR reconciliation + Prime ratedeck sync (API-driven, cron only).
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import csv
import io
from datetime import timedelta

import requests

from shared import IO, debugException
from database import startSession, DummySession
from sqlalchemy.sql import text
import settings
from modules.carrier_email.handlers import (
    billed_minutes, date_range, get_our_cdrs, get_ratedeck_for_carrier,
    lookup_rate, store_reconciliation, send_discrepancy_alert,
)

CARRIER_NAME = 'Commio'
_BASE = settings.COMMIO_API_URL
_AUTH = (settings.COMMIO_USERNAME, settings.COMMIO_API_TOKEN)
_HEADERS = {'Accept': 'application/json'}
# Jurisdictions available in Commio CDR API
_JURISDICTIONS = ('domestic', 'international')


def _api_get(path, **kwargs):
    resp = requests.get(f"{_BASE}{path}", auth=_AUTH, headers=_HEADERS, timeout=60, **kwargs)
    resp.raise_for_status()
    return resp


def reconcile():
    """Pull Commio CDRs for the last N days across domestic + international and compare."""
    start, end = date_range()

    carrier_calls = []
    current = start
    while current < end:
        y = current.strftime('%Y')
        m = current.strftime('%m')
        d = current.strftime('%d')
        for jurisdiction in _JURISDICTIONS:
            try:
                resp = _api_get(f"/outbound/cdrs/download/{y}/{m}/{d}/{jurisdiction}")
                # Response may be CSV or JSON
                ct = resp.headers.get('Content-Type', '')
                if 'csv' in ct or 'text' in ct:
                    calls = _parse_csv(resp.content, jurisdiction)
                else:
                    data = resp.json()
                    calls = _parse_json(data, jurisdiction)
                carrier_calls.extend(calls)
                IO.printinfo(f"[commio] {y}-{m}-{d} {jurisdiction}: {len(calls)} records")
            except requests.HTTPError as ex:
                if ex.response.status_code == 404:
                    pass  # no data for that day/jurisdiction
                else:
                    IO.printerr(f"[commio] API error {y}-{m}-{d} {jurisdiction}: {ex}")
            except Exception as ex:
                IO.printerr(f"[commio] error {y}-{m}-{d} {jurisdiction}")
                debugException(ex)
        current += timedelta(days=1)

    if not carrier_calls:
        IO.printinfo("[commio] no CDR records for period")
        return

    IO.printinfo(f"[commio] {len(carrier_calls)} total records")

    db = DummySession()
    try:
        db = startSession()
        rates = get_ratedeck_for_carrier(db, CARRIER_NAME)
        our_cdrs = get_our_cdrs(db, CARRIER_NAME, start, end)

        our_cost = 0.0
        carrier_cost = 0.0
        matched = 0
        unmatched = 0

        for rec in carrier_calls:
            carrier_cost += rec['charge']
            our_row = our_cdrs.get(rec['call_id'])
            if our_row:
                matched += 1
                rate = lookup_rate(rates, our_row.lrn or rec['dnis'], our_row.src_username or rec['ani'])
                our_cost += rate * billed_minutes(our_row.duration)
            else:
                unmatched += 1

        status, discrepancy = store_reconciliation(
            db, CARRIER_NAME, start, end,
            our_cost, carrier_cost, len(carrier_calls),
            matched, unmatched
        )
        if status == 'flagged':
            send_discrepancy_alert(
                CARRIER_NAME, start, end,
                our_cost, carrier_cost, discrepancy,
                len(carrier_calls), matched, unmatched
            )
        IO.printinfo(f"[commio] reconcile: {len(carrier_calls)} records, disc=${discrepancy:+.4f}, status={status}")
    except Exception as ex:
        debugException(ex)
        try: db.rollback()
        except Exception: pass
    finally:
        try: db.close()
        except Exception: pass


def _parse_csv(raw, jurisdiction):
    try:
        text_data = raw.decode('utf-8-sig', errors='replace')
    except Exception:
        text_data = raw.decode('latin-1', errors='replace')

    reader = csv.DictReader(io.StringIO(text_data, newline=None))
    if not reader.fieldnames:
        return []

    norm = {h.strip().lower().replace(' ', '_'): h for h in reader.fieldnames if h}

    def col(*aliases):
        for a in aliases:
            if a in norm: return norm[a]
        return None

    id_col     = col('call_id', 'session_id', 'id', 'callid')
    dur_col    = col('duration', 'seconds', 'billable_seconds', 'billed_seconds')
    charge_col = col('charge', 'cost', 'amount', 'total_cost', 'billed_amount')
    dnis_col   = col('dnis', 'called_number', 'destination', 'to')
    ani_col    = col('ani', 'calling_number', 'source', 'from')

    records = []
    for row in reader:
        try:
            call_id  = str(row.get(id_col, '') or '').strip() if id_col else ''
            duration = float(str(row.get(dur_col, 0) or 0).strip() or 0) if dur_col else 0
            charge   = float(str(row.get(charge_col, 0) or 0).replace('$', '').strip() or 0) if charge_col else 0.0
            dnis     = str(row.get(dnis_col, '') or '').strip() if dnis_col else ''
            ani      = str(row.get(ani_col, '') or '').strip() if ani_col else ''
            records.append({'call_id': call_id, 'duration': duration, 'charge': charge, 'dnis': dnis, 'ani': ani})
        except Exception:
            continue
    return records


def _parse_json(data, jurisdiction):
    if isinstance(data, dict):
        items = data.get('data') or data.get('records') or data.get('cdrs') or []
    elif isinstance(data, list):
        items = data
    else:
        return []

    records = []
    for rec in items:
        try:
            call_id  = str(rec.get('callId') or rec.get('call_id') or rec.get('id') or '').strip()
            duration = float(rec.get('duration') or rec.get('billableSeconds') or rec.get('seconds') or 0)
            charge   = float(rec.get('charge') or rec.get('cost') or rec.get('amount') or 0)
            dnis     = str(rec.get('dnis') or rec.get('calledNumber') or rec.get('to') or '').strip()
            ani      = str(rec.get('ani') or rec.get('callingNumber') or rec.get('from') or '').strip()
            records.append({'call_id': call_id, 'duration': duration, 'charge': charge, 'dnis': dnis, 'ani': ani})
        except Exception:
            continue
    return records


def sync_ratedeck():
    """Fetch Commio Prime ratedeck and update dsip_lcr_ratedeck if rates have changed."""
    try:
        resp = _api_get('/outbound/ratedecks')
        ratedecks = resp.json()
    except Exception as ex:
        IO.printerr("[commio] failed to fetch ratedeck list")
        debugException(ex)
        return

    # Find the Prime ratedeck
    prime = None
    if isinstance(ratedecks, list):
        for rd in ratedecks:
            name = str(rd.get('name') or rd.get('type') or '').lower()
            if 'prime' in name:
                prime = rd
                break
        if not prime and ratedecks:
            prime = ratedecks[0]
    elif isinstance(ratedecks, dict):
        prime = ratedecks

    if not prime:
        IO.printwarn("[commio] no ratedeck found in API response")
        return

    rd_id  = prime.get('id') or prime.get('ratedeckId') or prime.get('rate_deck_id')
    dl_url = prime.get('downloadUrl') or prime.get('download_url')
    if not dl_url and rd_id:
        # ThinQ API download endpoint: /outbound/ratedecks/download/:fileName
        # The filename is account-specific and not returned by the ratedeck list endpoint.
        # Try the ID-based path first; if it fails with 404/412, log a helpful message.
        dl_url = f"/outbound/ratedecks/{rd_id}/download"

    if not dl_url:
        IO.printwarn(f"[commio] cannot determine download URL from: {prime}")
        return

    try:
        if dl_url.startswith('http'):
            resp = requests.get(dl_url, auth=_AUTH, headers=_HEADERS, timeout=60)
        else:
            resp = _api_get(dl_url)
        resp.raise_for_status()
        raw = resp.content
    except requests.HTTPError as ex:
        if ex.response is not None and ex.response.status_code in (404, 412):
            IO.printwarn(
                f"[commio] ratedeck download not available via ID-based URL (ratedeck id={rd_id}). "
                "The ThinQ API requires a specific filename — log in to the Commio portal "
                "to find the filename and set COMMIO_RATEDECK_FILENAME in settings.py."
            )
        else:
            IO.printerr("[commio] failed to download ratedeck")
            debugException(ex)
        return
    except Exception as ex:
        IO.printerr("[commio] failed to download ratedeck")
        debugException(ex)
        return

    _import_commio_ratedeck(raw)


def _import_commio_ratedeck(raw_bytes):
    try:
        text_data = raw_bytes.decode('utf-8-sig', errors='replace')
    except Exception:
        text_data = raw_bytes.decode('latin-1', errors='replace')

    reader = csv.DictReader(io.StringIO(text_data, newline=None))
    if not reader.fieldnames:
        IO.printwarn("[commio] empty ratedeck CSV")
        return

    norm = {h.strip().lower().replace(' ', '_'): h for h in reader.fieldnames if h}

    def col(*aliases):
        for a in aliases:
            if a in norm: return norm[a]
        return None

    dc_col    = col('prefix', 'dest_code', 'dialcode', 'npanxx', 'code')
    rate_col  = col('rate', 'interstate_rate', 'inter_rate', 'price', 'cost_per_minute')
    intra_col = col('intrastate_rate', 'intra_rate', 'intra')

    if not dc_col or not rate_col:
        IO.printwarn(f"[commio] unrecognized ratedeck columns: {list(reader.fieldnames)}")
        return

    db = DummySession()
    try:
        db = startSession()
        row = db.execute(text("SELECT id FROM dsip_lcr_carriers WHERE name = :n"), {'n': CARRIER_NAME}).first()
        if not row:
            IO.printerr(f"[commio] carrier '{CARRIER_NAME}' not in dsip_lcr_carriers")
            return
        carrier_id = row.id

        batch = []
        inserted = 0
        for csv_row in reader:
            try:
                dc   = str(csv_row.get(dc_col, '') or '').strip().replace('+', '')
                if not dc or not dc.isdigit():
                    continue
                ir   = float(str(csv_row.get(rate_col, 0) or 0).replace('$', '').strip() or 0)
                inr  = float(str(csv_row.get(intra_col, ir) or ir).replace('$', '').strip() or ir) if intra_col else ir
                batch.append({'cid': carrier_id, 'dc': dc, 'ir': ir, 'inr': inr})
            except Exception:
                continue

            if len(batch) >= 1000:
                db.execute(text(
                    "INSERT INTO dsip_lcr_ratedeck (carrier_id, dest_code, inter_rate, intra_rate, enabled, created_at) "
                    "VALUES (:cid, :dc, :ir, :inr, 1, NOW()) "
                    "ON DUPLICATE KEY UPDATE inter_rate=VALUES(inter_rate), intra_rate=VALUES(intra_rate), enabled=1"
                ), batch)
                db.commit()
                inserted += len(batch)
                batch = []

        if batch:
            db.execute(text(
                "INSERT INTO dsip_lcr_ratedeck (carrier_id, dest_code, inter_rate, intra_rate, enabled, created_at) "
                "VALUES (:cid, :dc, :ir, :inr, 1, NOW()) "
                "ON DUPLICATE KEY UPDATE inter_rate=VALUES(inter_rate), intra_rate=VALUES(intra_rate), enabled=1"
            ), batch)
            db.commit()
            inserted += len(batch)

        IO.printinfo(f"[commio] ratedeck sync: {inserted} rows upserted for {CARRIER_NAME}")
    except Exception as ex:
        debugException(ex)
        try: db.rollback()
        except Exception: pass
    finally:
        try: db.close()
        except Exception: pass
