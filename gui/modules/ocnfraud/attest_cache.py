"""
Maintains dsip_tn_attest_cache -- the best (highest-rank) STIR/SHAKEN
attestation ever seen per calling number, loaded into Kamailio's
"tnbestattest" htable (see kamailio/defaults/dsip_tn_attest_cache.sql) so
route[ATTEST_DOWNGRADE_CHECK] (kamailio.cfg) can reject, live, a call whose
attestation has regressed from a number's own proven best -- the same
signal signer_flip.py's is_downgrade already logs after the fact for the
GUI, just enforced per call instead of surfaced for review.

As of Aug 23 2026, Kamailio itself also updates the live "tnbestattest"
htable directly (in route[STIRSHAKEN_INBOUND], stir-shaken.cfg) the instant
it sees an A/B-attested call, so a downgrade on the very next call is
catchable within seconds rather than waiting on this module's cron
cadence -- see that route's own comment for why relying on this module
alone left a call-to-call gap of up to 15 minutes for a number's very first
A/B attestation (missed 12315550100's A->C flip 2026-08-21, 54 seconds
apart, both calls landing before the next cron tick had ingested either
one). refresh() here is now a backstop, not the primary update path:
Kamailio's live htable write is in-memory only (not written through to
dsip_tn_attest_cache), so it wouldn't survive a Kamailio restart on its
own -- but since refresh() rebuilds entirely from dsip_shaken_log (the
real source of truth, independent of the htable's current state), a lost
in-memory update self-heals on the next cron tick once that same call's
row has been ingested. This is also still the only path that populates the
cache at all for a fresh install or historical backfill.

Only run by cron (see cron_functions.ingestAndDetect(), which calls
refresh() every 15 minutes right after signer_flip.detect_flips()) --
nothing here is user-facing or GUI-triggered, unlike caller_block.py/
ocn_block.py.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from .db import connection
from .htable_reload import reload_htable

WINDOW_DAYS = 180

# Binlog volume (binlog_format=ROW, row image FULL): every changed row is
# written to the binlog and shipped to the replica, even though this table is
# not replicated. The old "updated_at = NOW()" changed every existing row on
# every run (~86k unchanged rows per 15 minutes). Now updated_at moves only
# when one of the three values changes, and MariaDB does not modify (or log)
# a row whose assigned values equal the stored ones. ON DUPLICATE KEY UPDATE
# assigns left to right, so the updated_at test must come FIRST, while the
# columns still hold their old values (compared as bytes: the columns'
# collation is case-insensitive, InnoDB's change check is not). The explicit updated_at assignment also
# suppresses the column's ON UPDATE CURRENT_TIMESTAMP, which would otherwise
# fire whenever any value changed (same result, but now deliberate).
# cur.rowcount: 1 per inserted row, 2 per changed row, 0 per unchanged row.
#
# A=3, B=2 (matches signer_flip.py's ATTEST_RANK) -- C is deliberately
# excluded everywhere in this module: a number whose best-ever attestation
# is C can never be "downgraded" (nothing ranks below C), so there's no
# reason to ever cache or enforce against a best-ever of C.
REFRESH_SQL = """
    INSERT INTO dsip_tn_attest_cache (orig_tn, best_rank, best_attest, best_ocn_code)
    SELECT s.orig_tn,
           CASE s.attest WHEN 'A' THEN 3 WHEN 'B' THEN 2 ELSE 0 END,
           s.attest, s.ocn_code
    FROM dsip_shaken_log s
    JOIN (
        SELECT s2.orig_tn, MAX(s2.id) AS best_id
        FROM dsip_shaken_log s2
        JOIN (
            SELECT orig_tn, MAX(CASE attest WHEN 'A' THEN 3 WHEN 'B' THEN 2 ELSE 0 END) AS best_rank
            FROM dsip_shaken_log
            WHERE orig_tn != '' AND attest IN ('A', 'B')
              AND created >= NOW() - INTERVAL %(window_days)s DAY{inner_orig_tn_filter}
            GROUP BY orig_tn
        ) ranked ON ranked.orig_tn = s2.orig_tn
            AND CASE s2.attest WHEN 'A' THEN 3 WHEN 'B' THEN 2 ELSE 0 END = ranked.best_rank
        WHERE s2.created >= NOW() - INTERVAL %(window_days)s DAY{outer_orig_tn_filter}
        GROUP BY s2.orig_tn
    ) latest ON latest.best_id = s.id
    ON DUPLICATE KEY UPDATE
        updated_at = IF(best_rank <=> VALUES(best_rank)
                        AND BINARY best_attest <=> BINARY VALUES(best_attest)
                        AND BINARY best_ocn_code <=> BINARY VALUES(best_ocn_code),
                        updated_at, NOW()),
        best_rank = VALUES(best_rank), best_attest = VALUES(best_attest),
        best_ocn_code = VALUES(best_ocn_code)
"""


def _refresh_sql_and_params(window_days, orig_tns=None):
    """
    orig_tns, if given, restricts the refresh to that specific set of
    caller IDs -- e.g. to prioritize just-backfilled Lumen(7575)-signed
    numbers into the cache/live htable before the rest of a large backfill's
    numbers are processed. Both dsip_shaken_log references in REFRESH_SQL
    need the same restriction (each independently scans the table), but at
    different scopes: the innermost one only has the bare (unaliased)
    table, while the outer one already has both `s2` and `ranked` joined
    in -- an unqualified "orig_tn" there is ambiguous between them, so that
    occurrence must be qualified as s2.orig_tn. Both filters reuse the same
    %(otnN)s placeholders; pymysql substitutes a named param wherever it
    appears, so listing each value once in `params` is enough for both.
    """
    params = {'window_days': window_days}
    if orig_tns:
        placeholders = ', '.join(f'%(otn{i})s' for i in range(len(orig_tns)))
        for i, tn in enumerate(orig_tns):
            params[f'otn{i}'] = tn
        return REFRESH_SQL.format(
            inner_orig_tn_filter=f' AND orig_tn IN ({placeholders})',
            outer_orig_tn_filter=f' AND s2.orig_tn IN ({placeholders})',
        ), params
    return REFRESH_SQL.format(inner_orig_tn_filter='', outer_orig_tn_filter=''), params


def refresh(window_days=WINDOW_DAYS, orig_tns=None, reload=True):
    """
    orig_tns restricts the refresh to just those caller IDs (see
    _refresh_sql_and_params) -- used to prioritize a subset (e.g. Lumen-
    signed numbers from a large backfill) ahead of a full refresh.
    reload=False skips the live htable reload, for a caller doing multiple
    scoped refreshes in a row that only wants to reload once at the end.
    """
    sql, params = _refresh_sql_and_params(window_days, orig_tns)
    with connection() as conn:
        with conn.cursor() as cur:
            # READ COMMITTED: read dsip_shaken_log without the shared
            # next-key locks REPEATABLE READ takes for INSERT ... SELECT
            cur.execute("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
            cur.execute(sql, params)
            # 1 per inserted row + 2 per changed row; unchanged rows count 0
            updated = cur.rowcount
    if reload:
        reload_htable('tnbestattest')
    return updated


if __name__ == '__main__':
    n = refresh()
    print(f"dsip_tn_attest_cache refreshed ({n} row changes; 0 = nothing changed), tnbestattest htable reloaded")
