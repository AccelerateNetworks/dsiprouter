#!/opt/dsiprouter/venv/bin/python3
"""
Ingests spooled live-LRN-dip results into dsip_lrn_cache.

route[LRN_RESOLVE] dips through /usr/local/bin/lrn-lookup.sh, which runs as the
`kamailio` user. That user deliberately has no access to settings.py (mode 0600,
dsiprouter-owned, and it carries the database credentials and the dSIPRouter
admin hash), so it cannot write to the database itself. Instead it drops the raw
BulkVS JSON into /var/spool/dsiprouter/lrn/<tn>.json, and this script -- run
from the hourly `ocnfraud lrnbackfill` job as the dsiprouter user -- drains it.

Enforcement never waits on this: LRN_RESOLVE writes the Kamailio htables the
moment it has an answer, so the block is live on the call that triggered the
dip. All this adds is durability, so the row survives an htable reload and the
backfill does not re-buy an answer already paid for.

Usage: lrn-cache-write.py [spool_dir]
Prints "<ingested> <skipped>" and exits 0 even on partial failure -- a bad spool
file must never fail the surrounding cron job.
"""
import json
import os
import re
import sys

sys.path.insert(0, '/opt/dsiprouter/gui')
sys.path.insert(0, '/opt/dsiprouter/gui/modules/ocnfraud')

SPOOL_DIR = '/var/spool/dsiprouter/lrn'
TN_RE = re.compile(r'^(1[0-9]{10})\.json$')


def ingest(spool_dir=SPOOL_DIR):
    """Drains spool_dir into dsip_lrn_cache. Returns (ingested, skipped)."""
    if not os.path.isdir(spool_dir):
        return 0, 0

    from modules.ocnfraud import lrn
    from modules.ocnfraud.db import connection

    ingested = skipped = 0
    rows = []
    for name in sorted(os.listdir(spool_dir)):
        m = TN_RE.match(name)
        if not m:
            # ".<tn>.<pid>" temp files from an in-flight write, or junk
            continue
        path = os.path.join(spool_dir, name)
        try:
            with open(path) as f:
                payload = json.load(f)
            if not isinstance(payload, dict):
                raise ValueError('not a JSON object')
            rows.append((path, lrn._row_from_payload(m.group(1), payload)))
        except ValueError:
            # bad content (not JSON, not UTF-8, not an object): it never gets
            # better, so it goes
            skipped += 1
            try:
                os.unlink(path)
            except OSError:
                pass
        except OSError:
            # could not read it this time (permissions, I/O): kept for the next run
            skipped += 1

    if rows:
        with connection() as conn:
            with conn.cursor() as cur:
                for path, row in rows:
                    try:
                        cur.execute(lrn.UPSERT_SQL, row)
                        ingested += 1
                    except Exception:
                        skipped += 1
                        continue
                    try:
                        os.unlink(path)
                    except OSError:
                        pass

    return ingested, skipped


if __name__ == '__main__':
    try:
        n, s = ingest(sys.argv[1] if len(sys.argv) > 1 else SPOOL_DIR)
        print(f'{n} {s}')
    except Exception as ex:
        print(f'0 0  ({ex})', file=sys.stderr)
    sys.exit(0)
