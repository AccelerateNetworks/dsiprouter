"""
Manually flags a specific call as citable escalation evidence, with a
human-supplied reason (e.g. "Invalid phone number") -- specifically for a
call that reached a REAL inbound route, which report.py's EVIDENCE_SQL
otherwise excludes on its own (a call that landed on a real destination is
a weaker, easier-to-dispute claim than one that provably went nowhere real
-- see that module's docstring). Flagging one here is a deliberate human
override: the reason itself supplies the missing evidentiary basis, e.g.
the caller ID is provably invalid/unassigned regardless of where the call
landed.

Used from the signer-calls page (ocnfraud_signer.html) -- nothing here is
automated or cron-driven, unlike detect.py/signer_flip.py/tn_mismatch.py.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from .db import connection

INSERT_SQL = """
    INSERT INTO ocn_flagged_calls (callid, ocn_code, reason, flagged_by)
    VALUES (%(callid)s, %(ocn_code)s, %(reason)s, %(flagged_by)s)
    ON DUPLICATE KEY UPDATE reason = VALUES(reason), flagged_by = VALUES(flagged_by), flagged_at = NOW()
"""

DELETE_SQL = "DELETE FROM ocn_flagged_calls WHERE callid = %(callid)s"

LIST_FOR_OCN_SQL = "SELECT callid, reason FROM ocn_flagged_calls WHERE ocn_code = %(ocn_code)s"


def flag_call(callid, ocn_code, reason, flagged_by):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(INSERT_SQL, {'callid': callid, 'ocn_code': ocn_code, 'reason': reason, 'flagged_by': flagged_by})


def unflag_call(callid):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(DELETE_SQL, {'callid': callid})


def flag_calls(callids, reason, flagged_by, ocn_code=None):
    """
    Bulk form of flag_call(), one reason for many calls. Each flag is filed
    under the OCN that actually signed the call, looked up from
    dsip_shaken_log -- the callid list comes from the browser, so it is never
    trusted for that. With `ocn_code` given (the signer-calls page), calls
    signed by anyone else are dropped. Calls whose signer has no OCN mapping
    are dropped too: flags are per OCN, and an escalation draft needs one.
    Returns the callids actually flagged.
    """
    callids = sorted({c for c in callids if c})
    if not callids:
        return []
    placeholders = ','.join(['%s'] * len(callids))
    sql = f"SELECT callid, ocn_code FROM dsip_shaken_log WHERE ocn_code != '' AND callid IN ({placeholders})"
    params = list(callids)
    if ocn_code:
        sql += " AND ocn_code = %s"
        params.append(ocn_code)
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            valid = cur.fetchall()
            if valid:
                cur.executemany(INSERT_SQL, [
                    {'callid': r['callid'], 'ocn_code': r['ocn_code'], 'reason': reason, 'flagged_by': flagged_by}
                    for r in valid
                ])
    return [r['callid'] for r in valid]


def flags_for_callids(callids):
    """{callid: reason} for whichever of these calls are flagged -- for pages that span several OCNs."""
    callids = sorted({c for c in callids if c})
    if not callids:
        return {}
    placeholders = ','.join(['%s'] * len(callids))
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT callid, reason FROM ocn_flagged_calls WHERE callid IN ({placeholders})", callids)
            return {row['callid']: row['reason'] for row in cur.fetchall()}


def unflag_calls(callids):
    """Bulk form of unflag_call(). Returns how many flags were removed."""
    callids = sorted({c for c in callids if c})
    if not callids:
        return 0
    placeholders = ','.join(['%s'] * len(callids))
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(f"DELETE FROM ocn_flagged_calls WHERE callid IN ({placeholders})", callids)
            return cur.rowcount


def flags_for_ocn(ocn_code):
    """{callid: reason} for every flagged call under this OCN -- lets the signer-calls page mark already-flagged rows."""
    if not ocn_code:
        return {}
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(LIST_FOR_OCN_SQL, {'ocn_code': ocn_code})
            return {row['callid']: row['reason'] for row in cur.fetchall()}
