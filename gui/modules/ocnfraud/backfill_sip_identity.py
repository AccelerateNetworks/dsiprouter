"""
One-off backfill of dsip_shaken_log from a CSV extracted out of FusionPBX's
xml_cdr (see the extraction prompt this pairs with -- fields: sip_identity,
sip_call_id, caller_id_number, destination_number, dialed_number,
start_stamp). Recovers STIR/SHAKEN attestation history for calls that
predate this box's own capture pipeline (dsip_shaken_log has nothing before
2026-08-14 01:31:31 local / 08:31:31 UTC -- see ingest_shaken_log.py).

Parses each row's sip_identity the same way route[STIRSHAKEN_INBOUND] does
(stir-shaken.cfg): split on '.', base64url-decode segment 0 (JOSE header,
for x5u) and segment 1 (PASSporT payload, for attest/orig.tn/dest.tn).
orig_tn/dest_tn come from those decoded JWT claims, not from the CSV's own
caller_id_number/dialed_number columns -- dsip_shaken_log.orig_tn/dest_tn
are defined everywhere else in this codebase as the JWT-claimed values, and
this keeps that consistent rather than mixing in FusionPBX's own
(differently-sourced) idea of the same call.

Deduplicates against the live table by callid before inserting anything --
not just via INSERT IGNORE's unique-key backstop, but as an explicit,
reported pre-filter, since a callid match here is a genuine identity match
(confirmed by cross-checking several overlapping callids' orig_tn between
this file and dsip_shaken_log -- they agree). This matters because
dsip_shaken_log.created reflects INGESTION time, not call time: the first
ingest_shaken_log.py run on 2026-08-14 caught up on whatever kamailio.log
rotation history still existed on disk at that moment (back to ~8/10), so
"earliest created row" understates how far native capture actually reaches
back -- callid identity, not any timestamp, is what correctly determines
overlap.

created is set explicitly to the CSV's start_stamp (converted from its UTC
timestamp to this box's local naive convention, US/Pacific, matching every
other row in the table) -- never left to default to NOW(), which would
misreport every recovered row as having just happened.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import argparse
import base64
import csv
import json
import re
from datetime import datetime
from zoneinfo import ZoneInfo

from .db import connection

# Matches a JWT-shaped substring (three dot-separated base64url segments).
# Used instead of a plain raw.split('.') because a small number of rows
# (confirmed 14/117650) carry a JSON-array-*like* value with TWO Identity
# headers -- a normal "shaken" PASSporT plus a "div" (RFC 8946 diversion)
# one FreeSWITCH appended after a call was forwarded -- and that wrapper
# isn't actually valid JSON (an unescaped literal '"' sits inside what
# should be an escaped string), so json.loads() can't be trusted to unwrap
# it. Scanning for JWT-shaped substrings directly sidesteps the wrapper
# syntax entirely, single value or not.
_JWT_RE = re.compile(r'([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)')

CSV_PATH = '/root/sip_identity_backfill.csv'
LOCAL_TZ = ZoneInfo('US/Pacific')
INSERT_BATCH_SIZE = 2000

INSERT_SQL = """
    INSERT IGNORE INTO dsip_shaken_log
        (callid, orig_tn, dest_tn, attest, ocn_code, x5u, identity_jwt, created, source)
    VALUES
        (%(callid)s, %(orig_tn)s, %(dest_tn)s, %(attest)s, %(ocn_code)s, %(x5u)s, %(identity)s, %(created)s, 'backfill')
"""


def _b64url_decode(segment):
    # JWT segments are base64url with padding stripped -- restore it before
    # decoding, same as stir-shaken.cfg's s.decode.base64urlt
    padding = '=' * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _parse_identity(raw):
    """
    Returns {x5u, attest, orig_tn, dest_tn} from the first "shaken" (not
    "div") JWT found in a raw Identity header value, or None if none is
    found. Ordinarily there's exactly one JWT (header.payload.signature;
    info=<url>;alg=...;ppt=shaken) and this returns it; when a row carries
    more than one (see _JWT_RE), the first whose decoded payload has an
    'attest' key wins -- a "div" diversion PASSporT has no attest, since it
    asserts a diversion, not a calling-number attestation.
    """
    for match in _JWT_RE.finditer(raw):
        parts = match.group(1).split('.')
        try:
            header = json.loads(_b64url_decode(parts[0]))
            payload = json.loads(_b64url_decode(parts[1]))
        except Exception:
            continue
        if 'attest' not in payload:
            continue
        dest_tns = (payload.get('dest') or {}).get('tn') or ['']
        return {
            'x5u': header.get('x5u', ''),
            'attest': payload.get('attest', ''),
            'orig_tn': (payload.get('orig') or {}).get('tn', ''),
            'dest_tn': dest_tns[0],
        }
    return None


def run(csv_path=CSV_PATH, dry_run=False):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute('SELECT callid FROM dsip_shaken_log')
            existing_callids = {r['callid'] for r in cur.fetchall()}
            cur.execute('SELECT x5u, ocn_code FROM dsip_ocn_cert_map')
            cert_map = {r['x5u']: r['ocn_code'] for r in cur.fetchall()}

    stats = {'total': 0, 'skipped_duplicate': 0, 'skipped_unparseable': 0, 'to_insert': 0, 'inserted': 0}
    batch = []

    with connection() as conn:
        with conn.cursor() as cur:
            with open(csv_path, newline='') as f:
                for row in csv.DictReader(f):
                    stats['total'] += 1
                    callid = row['sip_call_id']

                    if callid in existing_callids:
                        stats['skipped_duplicate'] += 1
                        continue

                    parsed = _parse_identity(row['sip_identity'])
                    if parsed is None:
                        stats['skipped_unparseable'] += 1
                        continue

                    created_local = datetime.fromisoformat(row['start_stamp']).astimezone(LOCAL_TZ).replace(tzinfo=None)

                    batch.append({
                        'callid': callid,
                        'orig_tn': parsed['orig_tn'],
                        'dest_tn': parsed['dest_tn'],
                        'attest': parsed['attest'],
                        'ocn_code': cert_map.get(parsed['x5u'], ''),
                        'x5u': parsed['x5u'],
                        'identity': row['sip_identity'],
                        'created': created_local,
                    })
                    # guards against this exact callid appearing again later
                    # in the same file (verified none do, but cheap to keep)
                    existing_callids.add(callid)
                    stats['to_insert'] += 1

                    if not dry_run and len(batch) >= INSERT_BATCH_SIZE:
                        cur.executemany(INSERT_SQL, batch)
                        stats['inserted'] += len(batch)
                        print(f"  ...inserted {stats['inserted']}/{stats['to_insert']} so far", file=sys.stderr)
                        batch = []

            if not dry_run and batch:
                cur.executemany(INSERT_SQL, batch)
                stats['inserted'] += len(batch)

    return stats


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--csv', default=CSV_PATH)
    parser.add_argument('--dry-run', action='store_true', help='Parse and report counts, but write nothing')
    args = parser.parse_args()

    result = run(csv_path=args.csv, dry_run=args.dry_run)
    print(json.dumps(result, indent=2))
