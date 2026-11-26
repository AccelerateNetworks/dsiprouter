"""
IDT Express handler.

Email trigger: ratedeck update (zip attachment from idtexpress@idt.net).
Cron trigger: CDR reconciliation via web scrape of secure.idtexpress.com.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import csv
import io
import re
import uuid
import zipfile
from datetime import datetime

import requests

from shared import IO, debugException
from database import startSession, DummySession
from sqlalchemy.sql import text
import settings
from modules.carrier_email.handlers import (
    billed_minutes, date_range, get_our_cdrs, get_ratedeck_for_carrier,
    lookup_rate, store_reconciliation, send_discrepancy_alert,
)

CARRIER_NAME = 'IDT'
# Divisions to import from IDT ratedeck email (in priority order — first match wins per dest_code)
_WANTED_DIVISIONS = {'platinum', 'plat'}
_DATE_RE = re.compile(r'(\d{1,2})[/-](\d{1,2})[/-](\d{2,4})')


def _get_carrier_id(db):
    row = db.execute(text("SELECT id FROM dsip_lcr_carriers WHERE name = :n"), {'n': CARRIER_NAME}).first()
    if row is None:
        raise ValueError(f"Carrier '{CARRIER_NAME}' not found in dsip_lcr_carriers")
    return row.id


def _parse_idt_ratedeck_csv(raw_bytes):
    """Parse IDT's ratedeck CSV.

    IDT sends one CSV per division inside a zip, e.g.:
      "ACCELERATE NETWORKS Platinum 1902_Jul-01-2026 182061780.csv"
    Columns: Location Name, Platinum $ USD, Status, Effective Date,
             Dial Code, Initial Billing, Incremental Billing, Notes

    Also handles legacy row-per-division format:
      Country, Dialcode, Division, Rate, Effective_Date

    Returns: (list of {dest_code, rate}, effective_date or None)
    """
    try:
        text_data = raw_bytes.decode('utf-8-sig')
    except UnicodeDecodeError:
        text_data = raw_bytes.decode('latin-1')

    reader = csv.DictReader(io.StringIO(text_data, newline=None))
    if not reader.fieldnames:
        return [], None

    import re as _re
    # Normalize: lowercase, collapse non-alphanumeric runs to single underscore
    def _norm(h):
        return _re.sub(r'[^a-z0-9]+', '_', h.strip().lower()).strip('_')

    headers_norm = {_norm(h): h for h in reader.fieldnames if h}

    def col(*aliases):
        for a in aliases:
            if a in headers_norm:
                return headers_norm[a]
        return None

    def col_startswith(*prefixes):
        for key, orig in headers_norm.items():
            for p in prefixes:
                if key.startswith(p):
                    return orig
        return None

    dialcode_col = col('dialcode', 'dial_code', 'prefix', 'code', 'dest_code', 'npanxx')
    division_col = col('division', 'plan', 'rate_plan')
    rate_col     = col('rate', 'new_rate', 'price')
    eff_date_col = col('effective_date', 'eff_date', 'start_date', 'date')
    # Per-division CSV: rate column is named "Platinum $ USD", "Gold $ USD", etc.
    plat_col     = col('platinum', 'plat_rate', 'platinum_rate') or col_startswith('platinum')

    rows_out = []
    effective_date = None

    for row in reader:
        try:
            if dialcode_col is None:
                continue

            dc_raw = str(row.get(dialcode_col, '') or '').strip()
            if not dc_raw or dc_raw == '-1' or dc_raw == '-1.00000':
                continue

            # Normalize dest_code: strip leading + and ensure it's numeric
            dc = dc_raw.replace('+', '').strip()
            if not dc.isdigit():
                continue

            # IDT's Platinum CSV covers international destinations too
            # (e.g. dial code 509 = Haiti, 212 = Morocco). We only manage
            # NANPA rates for IDT, so discard anything without the leading 1.
            if not dc.startswith('1'):
                continue

            if eff_date_col and not effective_date:
                date_raw = str(row.get(eff_date_col, '') or '').strip()
                for fmt in ('%m/%d/%Y', '%Y-%m-%d', '%B %d, %Y %I:%M %p',
                            '%B %d, %Y', '%b %d, %Y', '%b %d %Y'):
                    try:
                        effective_date = datetime.strptime(date_raw, fmt)
                        break
                    except ValueError:
                        continue

            if plat_col:
                # Multi-column format: one column per rate plan
                rate_raw = str(row.get(plat_col, '') or '').strip().replace('$', '')
                if not rate_raw or rate_raw in ('-1', '-1.00000', ''):
                    continue
                try:
                    rate = float(rate_raw)
                except ValueError:
                    continue
                rows_out.append({'dc': dc, 'rate': rate})
            elif division_col and rate_col:
                # Row-per-division format
                div = str(row.get(division_col, '') or '').strip().lower()
                if div not in _WANTED_DIVISIONS:
                    continue
                rate_raw = str(row.get(rate_col, '') or '').strip().replace('$', '')
                if not rate_raw or rate_raw in ('-1', '-1.00000', ''):
                    continue
                try:
                    rate = float(rate_raw)
                except ValueError:
                    continue
                rows_out.append({'dc': dc, 'rate': rate})
        except Exception:
            continue

    return rows_out, effective_date


def handle_ratedeck_email(parsed):
    """Process IDT ratedeck update email: unzip attachment, parse CSV, stage in pending table."""
    zip_data = None
    zip_name = None
    for fname, fdata in parsed.get('attachments', []):
        if fname.lower().endswith('.zip'):
            zip_data = fdata
            zip_name = fname
            break

    if not zip_data:
        IO.printwarn(f"[idt] no zip attachment found in: {parsed.get('subject', '')}")
        return

    # Unzip and find the Platinum CSV (preferred) or the first CSV
    csv_bytes = None
    csv_filename = None
    try:
        with zipfile.ZipFile(io.BytesIO(zip_data)) as zf:
            csvs = [n for n in zf.namelist() if n.lower().endswith('.csv')]
            # Prefer the Platinum division file
            plat = next((n for n in csvs if 'platinum' in n.lower()), None)
            chosen = plat or (csvs[0] if csvs else None)
            if chosen:
                csv_bytes = zf.read(chosen)
                csv_filename = chosen
    except Exception as ex:
        IO.printerr(f"[idt] failed to unzip {zip_name}")
        debugException(ex)
        return

    if not csv_bytes:
        IO.printwarn(f"[idt] no CSV found inside {zip_name}")
        return

    # Try to get effective date from subject/filename if not in CSV
    subj = parsed.get('subject', '')
    fallback_date = None
    m = re.search(r'(\w+ \d{1,2},?\s*\d{4})', subj)
    if m:
        for fmt in ('%b %d, %Y', '%b %d %Y', '%B %d, %Y', '%B %d %Y'):
            try:
                fallback_date = datetime.strptime(m.group(1).replace(',', ''), fmt.replace(',', ''))
                break
            except ValueError:
                continue

    rows, effective_date = _parse_idt_ratedeck_csv(csv_bytes)
    if not effective_date:
        effective_date = fallback_date
    if not effective_date:
        # Default to 7 days from now if we can't parse
        from datetime import timedelta
        effective_date = datetime.utcnow() + timedelta(days=7)
        IO.printwarn(f"[idt] could not parse effective date, defaulting to {effective_date.date()}")

    if not rows:
        IO.printwarn(f"[idt] no usable rate rows found in {csv_filename}")
        return

    IO.printinfo(f"[idt] staging {len(rows)} rate rows effective {effective_date.date()}")

    db = DummySession()
    try:
        db = startSession()
        carrier_id = _get_carrier_id(db)
        batch_id = str(uuid.uuid4())

        batch = []
        inserted = 0
        for r in rows:
            # IDT rates are per-minute, interstate. Use same rate for intra (they don't differentiate much).
            batch.append({
                'bid': batch_id,
                'cid': carrier_id,
                'dc': r['dc'],
                'ir': r['rate'],   # inter
                'inr': r['rate'],  # intra (IDT doesn't break out)
                'eff': effective_date,
                'repl': 0,
            })
            if len(batch) >= 500:
                db.execute(text(
                    "INSERT INTO dsip_lcr_ratedeck_pending "
                    "  (batch_id, carrier_id, dest_code, inter_rate, intra_rate, effective_date, replace_all) "
                    "VALUES (:bid, :cid, :dc, :ir, :inr, :eff, :repl) "
                    "ON DUPLICATE KEY UPDATE inter_rate=VALUES(inter_rate), intra_rate=VALUES(intra_rate)"
                ), batch)
                db.commit()
                inserted += len(batch)
                batch = []

        if batch:
            db.execute(text(
                "INSERT INTO dsip_lcr_ratedeck_pending "
                "  (batch_id, carrier_id, dest_code, inter_rate, intra_rate, effective_date, replace_all) "
                "VALUES (:bid, :cid, :dc, :ir, :inr, :eff, :repl) "
                "ON DUPLICATE KEY UPDATE inter_rate=VALUES(inter_rate), intra_rate=VALUES(intra_rate)"
            ), batch)
            db.commit()
            inserted += len(batch)

        IO.printinfo(f"[idt] staged {inserted} rate rows (batch {batch_id}) effective {effective_date.date()}")
    except Exception as ex:
        debugException(ex)
        try: db.rollback()
        except Exception: pass
    finally:
        try: db.close()
        except Exception: pass


def reconcile():
    """Pull IDT CDRs for the last N days and compare to our records.

    NOTE: secure.idtexpress.com is behind ShieldSquare bot protection which requires
    JavaScript execution. This function will not work with requests-based scraping.
    Requires a headless browser (Playwright/Selenium) to bypass the JS challenge.
    """
    IO.printwarn("[idt] CDR reconciliation skipped: secure.idtexpress.com requires JS challenge bypass (ShieldSquare). Use a headless browser or download CDRs manually.")


def _process_idt_cdr_csv(raw_bytes, start, end):
    try:
        text_data = raw_bytes.decode('utf-8-sig', errors='replace')
    except Exception:
        text_data = raw_bytes.decode('latin-1', errors='replace')

    reader = csv.DictReader(io.StringIO(text_data, newline=None))
    if not reader.fieldnames:
        IO.printwarn("[idt] empty CDR response")
        return

    norm = {h.strip().lower().replace(' ', '_'): h for h in reader.fieldnames if h}

    def col(*aliases):
        for a in aliases:
            if a in norm: return norm[a]
        return None

    id_col     = col('call_id', 'session_id', 'id', 'unique_id')
    dur_col    = col('duration', 'seconds', 'call_duration', 'billsecs')
    charge_col = col('charge', 'amount', 'cost', 'billed_amount', 'total')
    dnis_col   = col('dnis', 'called_number', 'destination', 'to')
    ani_col    = col('ani', 'calling_number', 'source', 'from')

    carrier_calls = []
    for row in reader:
        try:
            call_id  = str(row.get(id_col, '') or '').strip() if id_col else ''
            duration = float(str(row.get(dur_col, 0) or 0).strip() or 0) if dur_col else 0
            charge   = float(str(row.get(charge_col, 0) or 0).replace('$', '').strip() or 0) if charge_col else 0.0
            dnis     = str(row.get(dnis_col, '') or '').strip() if dnis_col else ''
            ani      = str(row.get(ani_col, '') or '').strip() if ani_col else ''
            carrier_calls.append({'call_id': call_id, 'duration': duration, 'charge': charge, 'dnis': dnis, 'ani': ani})
        except Exception:
            continue

    if not carrier_calls:
        IO.printinfo("[idt] no CDR records in response for period")
        return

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
        IO.printinfo(f"[idt] reconcile: {len(carrier_calls)} records, disc=${discrepancy:+.4f}, status={status}")
    except Exception as ex:
        debugException(ex)
        try: db.rollback()
        except Exception: pass
    finally:
        try: db.close()
        except Exception: pass
