"""
Same FusionPBX xml_cdr CSV backfill as backfill_sip_identity.py (same CSV
shape, same JWT parsing, same dedup-by-callid, same created=historical-call-
time convention -- reuses all of it directly), except rows are inserted in
two passes instead of file order: everything signed by a caller-specified
priority OCN set first, then everything else. Added for
/root/sip_identity_slice2.csv specifically, to get Lumen (7575) rows into
dsip_shaken_log (and therefore into dsip_tn_attest_cache/tnbestattest on the
next refresh) without waiting on the full ~126k-row file to finish.

Which OCN a row belongs to isn't in the raw CSV -- it only comes out once
the JWT is parsed and its x5u resolved via dsip_ocn_cert_map, so this has to
parse everything up front before it can decide what "first" means, unlike
the plain file-order backfill.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import argparse
import csv
import json
from datetime import datetime

from .db import connection
from .backfill_sip_identity import _parse_identity, LOCAL_TZ, INSERT_SQL, INSERT_BATCH_SIZE, CSV_PATH

DEFAULT_PRIORITY_OCN_CODES = {'7575'}


def run(csv_path=CSV_PATH, priority_ocn_codes=DEFAULT_PRIORITY_OCN_CODES, dry_run=False):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute('SELECT callid FROM dsip_shaken_log')
            existing_callids = {r['callid'] for r in cur.fetchall()}
            cur.execute('SELECT x5u, ocn_code FROM dsip_ocn_cert_map')
            cert_map = {r['x5u']: r['ocn_code'] for r in cur.fetchall()}

    stats = {'total': 0, 'skipped_duplicate': 0, 'skipped_unparseable': 0,
              'priority_to_insert': 0, 'other_to_insert': 0, 'inserted': 0}
    priority_rows = []
    other_rows = []

    print("Pass 1/2: reading + parsing CSV, resolving OCN per row...", file=sys.stderr)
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
            ocn_code = cert_map.get(parsed['x5u'], '')

            record = {
                'callid': callid,
                'orig_tn': parsed['orig_tn'],
                'dest_tn': parsed['dest_tn'],
                'attest': parsed['attest'],
                'ocn_code': ocn_code,
                'x5u': parsed['x5u'],
                'identity': row['sip_identity'],
                'created': created_local,
            }
            # guards against this exact callid appearing again later in the
            # same file (verified none do for slice1; kept as cheap insurance)
            existing_callids.add(callid)

            if ocn_code in priority_ocn_codes:
                priority_rows.append(record)
            else:
                other_rows.append(record)

    stats['priority_to_insert'] = len(priority_rows)
    stats['other_to_insert'] = len(other_rows)
    print(
        f"Pass 1 done: {stats['total']} total, {stats['skipped_duplicate']} dup, "
        f"{stats['skipped_unparseable']} unparseable, {len(priority_rows)} priority "
        f"({sorted(priority_ocn_codes)}), {len(other_rows)} other -- to insert",
        file=sys.stderr,
    )

    if dry_run:
        return stats

    print("Pass 2/2: inserting priority rows first, then the rest...", file=sys.stderr)
    with connection() as conn:
        with conn.cursor() as cur:
            for label, batch_source in (('priority', priority_rows), ('other', other_rows)):
                for i in range(0, len(batch_source), INSERT_BATCH_SIZE):
                    batch = batch_source[i:i + INSERT_BATCH_SIZE]
                    cur.executemany(INSERT_SQL, batch)
                    stats['inserted'] += len(batch)
                    print(
                        f"  ...[{label}] inserted {min(i + INSERT_BATCH_SIZE, len(batch_source))}/{len(batch_source)} "
                        f"({stats['inserted']} total so far)",
                        file=sys.stderr,
                    )

    return stats


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--csv', default=CSV_PATH)
    parser.add_argument('--priority-ocn', action='append', dest='priority_ocns',
                         help='OCN code to prioritize (repeatable); defaults to 7575 (Lumen)')
    parser.add_argument('--dry-run', action='store_true', help='Parse and report counts, but write nothing')
    args = parser.parse_args()

    priority = set(args.priority_ocns) if args.priority_ocns else DEFAULT_PRIORITY_OCN_CODES
    result = run(csv_path=args.csv, priority_ocn_codes=priority, dry_run=args.dry_run)
    print(json.dumps(result, indent=2, default=str))
