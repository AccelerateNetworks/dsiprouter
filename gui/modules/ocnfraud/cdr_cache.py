"""
Materializes ocn_dedup_cdrs_full -- the "every captured call's outcome" set
(real CDRs + missed_calls + backfill-only calls, see
kamailio/defaults/ocn_dedup_cdrs_full.sql) -- into a real, indexed table.

Why: it used to be a UNION ALL view. MariaDB can't push a join or WHERE
condition into a UNION view, so every query joining it rebuilt all ~470k rows
first (~2.1 s each). /ocnfraud joined it about seven times per load (23 s),
and the draft, signer-calls and carrier-search pages paid the same cost.

The view's definition now lives in ocn_dedup_cdrs_full_live; refresh() rebuilds
the ocn_dedup_cdrs_full table from it and swaps it in atomically (RENAME TABLE),
so readers never see a half-built table and no query has to change.

Freshness: refreshed by cron_functions.ingestAndDetect() right after
ingest_shaken_log.run() and before any detection step, so detection always
sees the calls just ingested. dsip_shaken_log is itself only populated by
that 15-minute job, so the table is never meaningfully staler than the
signed-call data it is joined against.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import fcntl

from .db import connection

LIVE_VIEW = 'ocn_dedup_cdrs_full_live'
TABLE = 'ocn_dedup_cdrs_full'
LOCK_PATH = '/var/lib/dsiprouter/ocnfraud_cdr_cache.lock'

CREATE_SQL = """
    CREATE TABLE `{name}` (
        `sip_call_id` varchar(255) NOT NULL,
        `call_start_time` datetime NOT NULL,
        `duration` decimal(10,0) NOT NULL,
        `dst_username` varchar(128) DEFAULT NULL,
        `is_missed` int(1) NOT NULL,
        KEY `idx_sip_call_id` (`sip_call_id`),
        KEY `idx_call_start_time` (`call_start_time`)
    ) ENGINE = InnoDB DEFAULT CHARSET = utf8
"""


def refresh():
    """
    Rebuild the table from the live view and swap it in. Returns the row
    count, or None if another refresh already holds the lock.
    """
    with open(LOCK_PATH, 'a') as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return None
        try:
            with connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(f"DROP TABLE IF EXISTS `{TABLE}_new`")
                    cur.execute(CREATE_SQL.format(name=f'{TABLE}_new'))
                    cur.execute(f"INSERT INTO `{TABLE}_new` SELECT sip_call_id, call_start_time, duration, "
                                f"dst_username, is_missed FROM `{LIVE_VIEW}`")
                    count = cur.rowcount
                    cur.execute(f"DROP TABLE IF EXISTS `{TABLE}_old`")
                    cur.execute(f"RENAME TABLE `{TABLE}` TO `{TABLE}_old`, `{TABLE}_new` TO `{TABLE}`")
                    cur.execute(f"DROP TABLE `{TABLE}_old`")
            return count
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)


if __name__ == '__main__':
    print(f"{TABLE} refreshed: {refresh()} rows")
