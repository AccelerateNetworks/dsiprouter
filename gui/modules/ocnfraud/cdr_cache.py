"""
Materializes ocn_dedup_cdrs_full -- the "every captured call's outcome" set
(real CDRs + missed_calls + backfill-only calls, see
kamailio/defaults/ocn_dedup_cdrs_full.sql) -- into a real, indexed table.

Why: it used to be a UNION ALL view. MariaDB can't push a join or WHERE
condition into a UNION view, so every query joining it rebuilt all ~470k rows
first (~2.1 s each). /ocnfraud joined it about seven times per load (23 s),
and the draft, signer-calls and carrier-search pages paid the same cost.

The view's definition now lives in ocn_dedup_cdrs_full_live; refresh() brings
the ocn_dedup_cdrs_full table up to date from it, so no query has to change.

Binlog volume: with binlog_format=ROW every inserted row is written to the
binlog and shipped to the replica, even though this table is not replicated.
Rebuilding and swapping the whole table every 15 minutes logged ~500k rows
per run. So after the first run (or if the table is missing) refresh() does
a delta instead:
  1. the fresh view result goes into a TEMPORARY table (not binlogged in ROW
     format);
  2. per sip_call_id, a fingerprint of that call's row multiset (row count and
     the sum of a 60-bit hash of each full row) is computed for the fresh data
     and for the real table, into two more temporary tables;
  3. the call ids missing on one side, or whose fingerprints differ, are the
     changed ones;
  4. in ONE transaction the real table's rows for the changed ids are deleted
     and the fresh rows for them inserted. Only those rows reach the binlog,
     and readers (InnoDB MVCC) see either the old or the new state.
Afterwards the row counts of the real and fresh tables are compared; on a
mismatch the table is rebuilt in full and swapped in atomically (RENAME TABLE)
as before, so it is never left wrong. Temporary tables are per connection, so
everything runs on one connection.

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


TEMP_CREATE_SQL = """
    CREATE TEMPORARY TABLE `{name}` (
        `sip_call_id` varchar(255) NOT NULL,
        `call_start_time` datetime NOT NULL,
        `duration` decimal(10,0) NOT NULL,
        `dst_username` varchar(128) DEFAULT NULL,
        `is_missed` int(1) NOT NULL,
        KEY `idx_sip_call_id` (`sip_call_id`)
    ) ENGINE = InnoDB DEFAULT CHARSET = utf8
"""

FP_CREATE_SQL = """
    CREATE TEMPORARY TABLE `{name}` (
        `sip_call_id` varchar(255) NOT NULL,
        `n` int NOT NULL,
        `h` decimal(30,0) NOT NULL,
        PRIMARY KEY (`sip_call_id`)
    ) ENGINE = InnoDB DEFAULT CHARSET = utf8
"""

CHANGED_CREATE_SQL = """
    CREATE TEMPORARY TABLE `{name}` (
        `sip_call_id` varchar(255) NOT NULL,
        PRIMARY KEY (`sip_call_id`)
    ) ENGINE = InnoDB DEFAULT CHARSET = utf8
"""

COLS = "sip_call_id, call_start_time, duration, dst_username, is_missed"

# 60-bit hash of a row's full tuple (15 hex digits of its MD5). sip_call_id
# is in it, length-prefixed: the column's collation is case-insensitive, so
# call ids that differ only in case or trailing spaces share a group, and
# only the raw bytes in the hash tell them apart. dst_username's NULL is an
# explicit flag, not a sentinel value.
ROW_HASH = ("CAST(CONV(LEFT(MD5(CONCAT_WS(0x1f, OCTET_LENGTH(sip_call_id), sip_call_id, "
            "call_start_time, duration, dst_username IS NULL, IFNULL(dst_username, ''), "
            "is_missed)), 15), 16, 10) AS UNSIGNED)")

# READ COMMITTED: the INSERT ... SELECT from the live view then reads its
# source tables (cdrs, missed_calls, dsip_shaken_log) without the shared
# next-key locks REPEATABLE READ takes, which would hold up Kamailio's
# inserts into them. Safe with row-based binary logging.
ISOLATION_SQL = "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED"

TMP_NEW = 'tmp_ocn_cdrs_new'
TMP_FP_NEW = 'tmp_ocn_cdrs_fp_new'
TMP_FP_OLD = 'tmp_ocn_cdrs_fp_old'
TMP_CHANGED = 'tmp_ocn_cdrs_changed'


def _eprint(msg):
    print(msg, file=sys.stderr)


def _table_exists(cur, name):
    cur.execute("SELECT 1 FROM information_schema.tables "
                "WHERE table_schema = DATABASE() AND table_name = %s", (name,))
    return cur.fetchone() is not None


def _full_rebuild(cur, exists):
    """Build the whole table from the view and swap it in. Returns the row count."""
    cur.execute(f"DROP TABLE IF EXISTS `{TABLE}_new`")
    cur.execute(CREATE_SQL.format(name=f'{TABLE}_new'))
    cur.execute(f"INSERT INTO `{TABLE}_new` SELECT {COLS} FROM `{LIVE_VIEW}`")
    count = cur.rowcount
    if exists:
        cur.execute(f"DROP TABLE IF EXISTS `{TABLE}_old`")
        cur.execute(f"RENAME TABLE `{TABLE}` TO `{TABLE}_old`, `{TABLE}_new` TO `{TABLE}`")
        cur.execute(f"DROP TABLE `{TABLE}_old`")
    else:
        cur.execute(f"RENAME TABLE `{TABLE}_new` TO `{TABLE}`")
    return count


def _count(cur, name):
    cur.execute(f"SELECT COUNT(*) AS c FROM `{name}`")
    row = cur.fetchone()
    return next(iter(row.values())) if isinstance(row, dict) else row[0]


def _delta_refresh(conn, cur):
    """
    Update the table in place for only the call ids whose rows changed.
    Returns the verified row count, or None if a full rebuild is needed.
    """
    cur.execute(TEMP_CREATE_SQL.format(name=TMP_NEW))
    cur.execute(f"INSERT INTO `{TMP_NEW}` SELECT {COLS} FROM `{LIVE_VIEW}`")
    cur.execute(FP_CREATE_SQL.format(name=TMP_FP_NEW))
    cur.execute(FP_CREATE_SQL.format(name=TMP_FP_OLD))
    cur.execute(f"INSERT INTO `{TMP_FP_NEW}` SELECT sip_call_id, COUNT(*), SUM({ROW_HASH}) "
                f"FROM `{TMP_NEW}` GROUP BY sip_call_id")
    cur.execute(f"INSERT INTO `{TMP_FP_OLD}` SELECT sip_call_id, COUNT(*), SUM({ROW_HASH}) "
                f"FROM `{TABLE}` GROUP BY sip_call_id")
    cur.execute(CHANGED_CREATE_SQL.format(name=TMP_CHANGED))
    # a temporary table can't be named twice in one statement, hence two inserts
    # new or different in the fresh data
    cur.execute(f"INSERT INTO `{TMP_CHANGED}` SELECT n.sip_call_id FROM `{TMP_FP_NEW}` n "
                f"LEFT JOIN `{TMP_FP_OLD}` o ON o.sip_call_id = n.sip_call_id "
                f"WHERE o.sip_call_id IS NULL OR o.n <> n.n OR o.h <> n.h")
    # gone from the fresh data
    cur.execute(f"INSERT INTO `{TMP_CHANGED}` SELECT o.sip_call_id FROM `{TMP_FP_OLD}` o "
                f"LEFT JOIN `{TMP_FP_NEW}` n ON n.sip_call_id = o.sip_call_id "
                f"WHERE n.sip_call_id IS NULL")
    # the connection is autocommit: begin explicitly so readers never see the
    # delete without the insert. The count is checked inside the transaction,
    # so a wrong result is rolled back, never committed or binlogged.
    conn.begin()
    try:
        cur.execute(f"DELETE t FROM `{TABLE}` t JOIN `{TMP_CHANGED}` c "
                    f"ON c.sip_call_id = t.sip_call_id")
        cur.execute(f"INSERT INTO `{TABLE}` ({COLS}) SELECT s.sip_call_id, s.call_start_time, "
                    f"s.duration, s.dst_username, s.is_missed FROM `{TMP_NEW}` s "
                    f"JOIN `{TMP_CHANGED}` c ON c.sip_call_id = s.sip_call_id")
        have, want = _count(cur, TABLE), _count(cur, TMP_NEW)
        if have != want:
            conn.rollback()
            _eprint(f"ocnfraud cdr_cache: delta refresh would leave {have} rows, expected {want}; "
                    f"rolled back, rebuilding {TABLE} in full")
            return None
        conn.commit()
        return have
    except BaseException:
        # a dropped connection must not replace the original error
        try:
            conn.rollback()
        except Exception:
            pass
        raise


def refresh():
    """
    Bring the table up to date with the live view. Returns the row count, or
    None if another refresh already holds the lock. First run (no table yet)
    and the verification fallback build the whole table and swap it in;
    otherwise only the changed call ids are rewritten (see module docstring).
    """
    with open(LOCK_PATH, 'a') as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return None
        try:
            with connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(ISOLATION_SQL)
                    exists = _table_exists(cur, TABLE)
                    if not exists:
                        return _full_rebuild(cur, False)
                    try:
                        count = _delta_refresh(conn, cur)
                    finally:
                        for name in (TMP_CHANGED, TMP_FP_OLD, TMP_FP_NEW, TMP_NEW):
                            try:
                                cur.execute(f"DROP TEMPORARY TABLE IF EXISTS `{name}`")
                            except Exception:
                                pass
                    if count is None:
                        count = _full_rebuild(cur, True)
            return count
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)


if __name__ == '__main__':
    print(f"{TABLE} refreshed: {refresh()} rows")
