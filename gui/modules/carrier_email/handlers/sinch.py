"""
Sinch / Inteliquent handler.

Triggered by email to sinchcdrs@ or matching Inteliquent file-notification subjects.
Downloads files from SFTP, parses ntcdr CDRs, reconciles against our records.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import gzip
import os
import io
import re
import csv
from datetime import datetime

import paramiko

from shared import IO, debugException
from database import startSession, DummySession
import settings
from modules.carrier_email.handlers import (
    billed_minutes, date_range, get_our_cdrs, get_ratedeck_for_carrier,
    lookup_rate, store_reconciliation, send_discrepancy_alert, LOCAL_IP,
)

# Carrier name as stored in dsip_lcr_carriers / cdrs.lcr_carrier
CARRIER_NAME = 'Sinch'

# Regex to extract filenames from Inteliquent notification emails
_FILE_RE = re.compile(r'(\d+\.[A-Z0-9_]+(?:\.[A-Z0-9]+)?\.[\d.]+\.[a-z]+(?:\.[a-z]+)?\.gz)', re.IGNORECASE)


def _sftp_connect():
    ssh = paramiko.SSHClient()
    # Pin the server's host key. AutoAddPolicy trusted any key, so anyone on
    # the path could pose as the server and collect the SFTP password.
    # Create the pin once:  see SINCH_SFTP_KNOWN_HOSTS in settings.py
    ssh.load_system_host_keys()
    known_hosts = getattr(settings, 'SINCH_SFTP_KNOWN_HOSTS', '/etc/dsiprouter/sinch_known_hosts')
    if os.path.exists(known_hosts):
        ssh.load_host_keys(known_hosts)
    ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
    ssh.connect(
        settings.SINCH_SFTP_HOST,
        port=settings.SINCH_SFTP_PORT,
        username=settings.SINCH_SFTP_USER,
        password=settings.SINCH_SFTP_PASS,
        timeout=30,
    )
    return ssh, ssh.open_sftp()


def _download_file(sftp, filename):
    """Try common path locations on the SFTP server."""
    paths_to_try = [
        filename,
        f'./{filename}',
        f'/{filename}',
        f'/outgoing/{filename}',
        f'/incoming/{filename}',
    ]
    # Also try listing root to find where files land
    try:
        root_entries = sftp.listdir('.')
        for entry in root_entries:
            try:
                sub_entries = sftp.listdir(entry)
                if filename in sub_entries:
                    paths_to_try.insert(0, f'{entry}/{filename}')
            except Exception:
                pass
    except Exception:
        pass

    for path in paths_to_try:
        try:
            buf = io.BytesIO()
            sftp.getfo(path, buf)
            buf.seek(0)
            return buf.read()
        except FileNotFoundError:
            continue
    raise FileNotFoundError(f"Could not locate {filename} on SFTP")


def _is_ntcdr(filename):
    return '.ntcdr.' in filename.lower()


def _is_emi(filename):
    return '.emi.' in filename.lower()


def _is_tsa(filename):
    return '_TSA.' in filename or '_tsa.' in filename


def _is_osa(filename):
    return '_OSA.' in filename or '_osa.' in filename


def _parse_ntcdr(raw_gz):
    """Parse a gzipped ntcdr file. Returns list of dicts with normalized keys."""
    raw = gzip.decompress(raw_gz)
    text_data = raw.decode('utf-8', errors='replace')

    # Detect delimiter: try pipe first, then tab, then comma
    first_line = text_data.split('\n')[0]
    if '|' in first_line:
        delim = '|'
    elif '\t' in first_line:
        delim = '\t'
    else:
        delim = ','

    reader = csv.DictReader(io.StringIO(text_data), delimiter=delim)
    if not reader.fieldnames:
        return []

    # Normalize header names
    norm = {h.strip().upper().replace(' ', '_').replace('-', '_'): h for h in reader.fieldnames if h}

    def col(*aliases):
        for a in aliases:
            if a in norm:
                return norm[a]
        return None

    call_id_col  = col('CALL_ID', 'CALLID', 'CALL_IDENTIFIER', 'UNIQUE_CALL_ID', 'ID')
    ani_col      = col('ANI', 'CALLING_NUMBER', 'FROM_NUMBER', 'A_NUMBER', 'ORIG')
    dnis_col     = col('DNIS', 'CALLED_NUMBER', 'TO_NUMBER', 'B_NUMBER', 'TERM')
    dur_col      = col('DURATION', 'DURATION_SECONDS', 'CALL_DURATION', 'SECONDS', 'ELAPSED')
    charge_col   = col('CHARGE', 'AMOUNT', 'BILLED_AMOUNT', 'TOTAL_CHARGE', 'COST', 'PRICE')
    date_col     = col('DATE', 'CALL_DATE', 'START_DATE', 'CONNECT_DATE')
    time_col     = col('TIME', 'CALL_TIME', 'START_TIME', 'CONNECT_TIME')
    datetime_col = col('DATETIME', 'CALL_DATETIME', 'START_DATETIME', 'CONNECT_DATETIME', 'TIMESTAMP')

    records = []
    for row in reader:
        try:
            if datetime_col:
                dt_str = str(row.get(datetime_col, '') or '').strip()
                try:
                    call_dt = datetime.strptime(dt_str, '%Y-%m-%d %H:%M:%S')
                except ValueError:
                    try:
                        call_dt = datetime.strptime(dt_str, '%Y%m%d%H%M%S')
                    except ValueError:
                        call_dt = None
            elif date_col and time_col:
                d = str(row.get(date_col, '') or '').strip()
                t = str(row.get(time_col, '') or '').strip().zfill(6)
                try:
                    call_dt = datetime.strptime(d + t, '%Y%m%d%H%M%S')
                except ValueError:
                    call_dt = None
            else:
                call_dt = None

            records.append({
                'call_id':  str(row.get(call_id_col, '') or '').strip() if call_id_col else '',
                'ani':      str(row.get(ani_col, '') or '').strip() if ani_col else '',
                'dnis':     str(row.get(dnis_col, '') or '').strip() if dnis_col else '',
                'duration': float(str(row.get(dur_col, 0) or 0).strip() or 0) if dur_col else 0,
                'charge':   float(str(row.get(charge_col, 0) or 0).replace('$', '').strip() or 0) if charge_col else 0.0,
                'call_dt':  call_dt,
            })
        except Exception:
            continue

    return records


def _all_local(records):
    """Return True if every record's ANI or DNIS is the local IP."""
    if not records:
        return True
    for r in records:
        ani = r.get('ani', '')
        dnis = r.get('dnis', '')
        if LOCAL_IP not in ani and LOCAL_IP not in dnis:
            return False
    return True


def _reconcile_ntcdr(records, filename):
    """Compare ntcdr records against our CDRs and store result."""
    db = DummySession()
    try:
        db = startSession()
        rates = get_ratedeck_for_carrier(db, CARRIER_NAME)

        # Index our CDRs by call_id for O(1) lookup
        # Use a generous time window since we don't know the exact date range
        if records:
            dts = [r['call_dt'] for r in records if r.get('call_dt')]
            if dts:
                start = min(dts).replace(hour=0, minute=0, second=0)
                end = max(dts).replace(hour=23, minute=59, second=59)
            else:
                start, end = date_range()
        else:
            start, end = date_range()

        our_cdrs = get_our_cdrs(db, CARRIER_NAME, start, end)

        our_cost = 0.0
        carrier_cost = 0.0
        matched = 0
        unmatched = 0

        for rec in records:
            carrier_cost += rec['charge']
            call_id = rec['call_id']
            our_row = our_cdrs.get(call_id)
            if our_row:
                matched += 1
                rate = lookup_rate(rates, our_row.lrn or rec['dnis'], our_row.src_username or rec['ani'])
                our_cost += rate * billed_minutes(our_row.duration)
            else:
                unmatched += 1

        status, discrepancy = store_reconciliation(
            db, CARRIER_NAME, start, end,
            our_cost, carrier_cost, len(records),
            matched, unmatched, source_file=filename
        )

        if status == 'flagged':
            send_discrepancy_alert(
                CARRIER_NAME, start, end,
                our_cost, carrier_cost, discrepancy,
                len(records), matched, unmatched, source_file=filename
            )
        IO.printinfo(f"[sinch] {filename}: {len(records)} records, matched={matched}, "
                     f"unmatched={unmatched}, disc=${discrepancy:+.4f}, status={status}")
    except Exception as ex:
        debugException(ex)
        try: db.rollback()
        except Exception: pass
    finally:
        try: db.close()
        except Exception: pass


def handle_email(parsed):
    """Entry point called by the email poller for Sinch/Inteliquent notifications."""
    body = parsed.get('body', '')
    filenames = _FILE_RE.findall(body)

    if not filenames:
        IO.printwarn(f"[sinch] no filenames found in email: {parsed.get('subject', '')}")
        return

    ssh = sftp = None
    try:
        ssh, sftp = _sftp_connect()
        for filename in filenames:
            try:
                IO.printinfo(f"[sinch] downloading {filename}")
                raw_gz = _download_file(sftp, filename)

                if _is_ntcdr(filename):
                    records = _parse_ntcdr(raw_gz)
                    IO.printinfo(f"[sinch] {filename}: {len(records)} ntcdr records")
                    if not records or _all_local(records):
                        IO.printinfo(f"[sinch] archiving {filename} (empty or all-local)")
                    else:
                        _reconcile_ntcdr(records, filename)
                elif _is_emi(filename) or _is_tsa(filename) or _is_osa(filename):
                    IO.printinfo(f"[sinch] received non-CDR file {filename}, stored")
                else:
                    IO.printinfo(f"[sinch] unknown file type {filename}, skipping reconciliation")
            except Exception as ex:
                IO.printerr(f"[sinch] error processing {filename}")
                debugException(ex)
    finally:
        if sftp:
            try: sftp.close()
            except Exception: pass
        if ssh:
            try: ssh.close()
            except Exception: pass
