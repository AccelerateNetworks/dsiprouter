"""
Broader analytics over ALL captured signed calls (dsip_shaken_log), for
manually eyeballing the population rather than only looking at whatever
detect.py's fraud-signature thresholds happened to flag. Backs the
"Signed Call Analytics" section of the /ocnfraud GUI page.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from .db import connection
from .detect import RULE67_TN
from .tn_mismatch import _normalize_tn_sql

WINDOW_HOURS = 24 * 7
RECENT_LIMIT = 200

# The signer drill-down (/ocnfraud/signer-calls) shows a signer's WHOLE
# capture history by default, not a windowed "what is happening right now"
# view like the main page's summary()/recent_calls() above -- deciding
# whether to escalate or block one signer repeatedly turned out to need
# more than any fixed window (7 days, then 30) could show. SIGNER_LIMIT is
# the only cap: a signer past this many calls gets its newest
# SIGNER_LIMIT rows, and the page says so rather than silently truncating.
SIGNER_WINDOW_HOURS = 24 * 30
SIGNER_LIMIT = 2000

# dsip_lrn_cache is keyed on the bare 11-digit E164 form (leading country code,
# no '+') that lrn.normalize_tn() produces, while _normalize_tn_sql() yields the
# bare 10-digit form the rest of this package compares on. Bridge the two here
# rather than storing the caller ID twice.
def _lrn_join_key_sql(column):
    return f"CONCAT('1', {_normalize_tn_sql(column)})"


# LRN enrichment for the signer drill-down: who the ANI's carrier of RECORD is,
# which is a different question from who signed the call (s.ocn_code). Joined
# from cache only -- never dipped live on a page render, same rule
# cert_spc.get_cached_subject_name() follows. An ANI with no cached dip yet
# simply shows blank until the next lrn.backfill_uncached() run.
#
# lrn_carrier prefers the name the dip itself returned and falls back to the
# hand-curated ocn_registry, so a known OCN still gets a label if BulkVS
# returned a code with no name.
_LRN_SELECT = """
           lc.lrn AS lrn, lc.ocn_code AS lrn_ocn_code, lc.lec_type AS lrn_lec_type,
           lc.rate_center AS lrn_rate_center, lc.state AS lrn_state, lc.dip_error AS lrn_dip_error,
           COALESCE(NULLIF(lc.lec_name, ''), NULLIF(lrnreg.carrier_name, ''), '') AS lrn_carrier
"""

_LRN_JOIN = """
    LEFT JOIN dsip_lrn_cache lc ON lc.orig_tn = {key}
    LEFT JOIN ocn_registry lrnreg ON lrnreg.ocn_code = lc.ocn_code
"""

SUMMARY_SQL = """
    SELECT
        COUNT(*) AS total_calls,
        SUM(s.ocn_code != '') AS resolved_to_ocn,
        SUM(s.attest = 'A') AS attest_a,
        SUM(s.attest = 'B') AS attest_b,
        SUM(s.attest = 'C') AS attest_c,
        SUM(s.attest NOT IN ('A', 'B', 'C') OR s.attest = '') AS attest_other,
        AVG(c.duration) AS avg_duration,
        SUM(c.duration <= 10) AS short_calls
    FROM dsip_shaken_log s
    JOIN ocn_dedup_cdrs_full c ON c.sip_call_id = s.callid
    WHERE s.created >= NOW() - INTERVAL %(window_hours)s HOUR
"""

RECENT_CALLS_SQL = """
    SELECT s.orig_tn, s.dest_tn, s.attest, s.ocn_code, s.x5u, c.call_start_time, c.duration,
           COALESCE(NULLIF(reg.carrier_name, ''), cache.subject_name, '') AS carrier_name
    FROM dsip_shaken_log s
    JOIN ocn_dedup_cdrs_full c ON c.sip_call_id = s.callid
    LEFT JOIN ocn_registry reg ON reg.ocn_code = s.ocn_code
    LEFT JOIN dsip_cert_spc_cache cache ON cache.x5u = s.x5u
    WHERE s.created >= NOW() - INTERVAL %(window_hours)s HOUR
    ORDER BY c.call_start_time DESC
    LIMIT %(limit)s
"""

# Drill-down for one signer, identified either by its resolved OCN or (for an
# unmapped cert) the raw x5u -- includes the full identity_jwt so the raw
# Identity header can be inspected per call, same as an escalation's evidence
# table but without requiring the OCN to already be registered.
#
# Also includes cdrs.dst_username (the actual post-routing destination) and
# is_rule67, so the page can tell apart calls that landed on a real inbound
# route from ones Kamailio hard-forwarded to the Rule ID 67 wildcard target
# -- see detect.py's RULE67_TN docstring for why dst_username, not dest_tn
# (the carrier-attested number), is the field that reflects this. For a call
# with no CDR (see ocn_dedup_cdrs_full.sql), dst_username is a same-named but
# weaker stand-in -- inferred from a Rule-67-specific reject reason where
# possible, else the attested dest_tn -- so is_rule67 on those rows is good
# enough to surface, not good enough to treat as equally certain.
SIGNER_CALLS_BY_OCN_SQL = f"""
    SELECT s.callid, s.orig_tn, s.dest_tn, s.attest, s.ocn_code, s.x5u, s.identity_jwt,
           c.call_start_time, c.duration, c.dst_username,
           CASE WHEN {_normalize_tn_sql('c.dst_username')} = %(rule67_tn)s THEN 1 ELSE 0 END AS is_rule67,
{_LRN_SELECT}
    FROM dsip_shaken_log s
    JOIN ocn_dedup_cdrs_full c ON c.sip_call_id = s.callid
{_LRN_JOIN.format(key=_lrn_join_key_sql('s.orig_tn'))}
    WHERE s.ocn_code = %(ocn_code)s{{window_clause}}{{orig_tn_clause}}{{carrier_clause}}
    ORDER BY c.call_start_time DESC
    LIMIT %(limit)s
"""

SIGNER_CALLS_BY_X5U_SQL = f"""
    SELECT s.callid, s.orig_tn, s.dest_tn, s.attest, s.ocn_code, s.x5u, s.identity_jwt,
           c.call_start_time, c.duration, c.dst_username,
           CASE WHEN {_normalize_tn_sql('c.dst_username')} = %(rule67_tn)s THEN 1 ELSE 0 END AS is_rule67,
{_LRN_SELECT}
    FROM dsip_shaken_log s
    JOIN ocn_dedup_cdrs_full c ON c.sip_call_id = s.callid
{_LRN_JOIN.format(key=_lrn_join_key_sql('s.orig_tn'))}
    WHERE s.x5u = %(x5u)s{{window_clause}}{{orig_tn_clause}}{{carrier_clause}}
    ORDER BY c.call_start_time DESC
    LIMIT %(limit)s
"""


def summary(window_hours=WINDOW_HOURS):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(SUMMARY_SQL, {'window_hours': window_hours})
            row = cur.fetchone()
    if row and row['total_calls']:
        row['short_rate'] = row['short_calls'] / row['total_calls']
    elif row:
        row['short_rate'] = None
    return row


def recent_calls(window_hours=WINDOW_HOURS, limit=RECENT_LIMIT):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(RECENT_CALLS_SQL, {'window_hours': window_hours, 'limit': limit})
            return cur.fetchall()


# Fixed SQL fragments -- no caller data is ever interpolated, only these
# literals; the values themselves stay bound parameters.
_WINDOW_CLAUSE = "\n      AND s.created >= NOW() - INTERVAL %(window_hours)s HOUR"
_ORIG_TN_CLAUSE = f"\n      AND {_normalize_tn_sql('s.orig_tn')} = %(orig_tn)s"
# lc is already joined in from _LRN_JOIN above -- same carrier-of-record
# field the carrier-search page filters on (dsip_lrn_cache.lec_name), so a
# "Signed By" link from there can pivot straight into "just this signer's
# calls from this carrier" here.
_CARRIER_CLAUSE = "\n      AND lc.lec_name LIKE %(carrier_pattern)s"


def calls_for_signer(ocn_code=None, x5u=None, window_hours=SIGNER_WINDOW_HOURS, limit=SIGNER_LIMIT,
                     rule67_tn=RULE67_TN, orig_tn=None, carrier=None):
    """
    Exactly one of ocn_code/x5u should be set -- pass the OCN if resolved, else the raw cert URL.

    `orig_tn` narrows the drill-down to a single caller ID, which is how the
    Caller ID Spam List links here: without it, clicking a signer from a spam-list
    row lands on every call that signer ever carried (57k+ for the tandem), where
    the handful belonging to that caller ID are invisible.

    `carrier` narrows to callers whose carrier of record (LRN dip) fuzzy-matches
    the given name, e.g. "qwest" -- the same filter the carrier-search page uses,
    so its "Signed By" link can pivot into "just this signer's Qwest-hosted calls".

    `window_hours=None` drops the time bound entirely -- the default for every
    caller of this function now, not just orig_tn/carrier-scoped ones (see
    SIGNER_LIMIT's own comment for why).
    """
    if not ocn_code and not x5u:
        return []
    sql, params = (
        (SIGNER_CALLS_BY_OCN_SQL, {'ocn_code': ocn_code})
        if ocn_code else
        (SIGNER_CALLS_BY_X5U_SQL, {'x5u': x5u})
    )
    sql = sql.format(
        window_clause=_WINDOW_CLAUSE if window_hours is not None else '',
        orig_tn_clause=_ORIG_TN_CLAUSE if orig_tn else '',
        carrier_clause=_CARRIER_CLAUSE if carrier else '',
    )
    if window_hours is not None:
        params['window_hours'] = window_hours
    if orig_tn:
        # match the bare 10-digit form _normalize_tn_sql() yields
        params['orig_tn'] = str(orig_tn)[-10:]
    if carrier:
        params['carrier_pattern'] = f'%{carrier.strip()}%'
    params.update({'limit': limit, 'rule67_tn': rule67_tn})
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall()


CARRIER_SEARCH_LIMIT = 2000

# Searches by the CALLING NUMBER's carrier of record (dsip_lrn_cache.lec_name)
# rather than who signed the call -- a different axis from calls_for_signer()
# above. A legacy ILEC/CLEC's numbers (e.g. Qwest) show up presented as caller
# ID across many different signing OCNs/tandems, so this spans dsip_shaken_log
# unfiltered by ocn_code/x5u and relies entirely on the LRN join to select the
# population. signer_carrier_name is who actually vouched for the call
# (registry name, falling back to the cert's own Subject) -- distinct from
# lrn_carrier (aliased from _LRN_SELECT), which is the caller ID's carrier of
# record and the field being searched on.
CALLS_BY_LRN_CARRIER_SQL = f"""
    SELECT s.callid, s.orig_tn, s.dest_tn, s.attest, s.ocn_code, s.x5u, s.identity_jwt,
           c.call_start_time, c.duration, c.dst_username,
           CASE WHEN {_normalize_tn_sql('c.dst_username')} = %(rule67_tn)s THEN 1 ELSE 0 END AS is_rule67,
           COALESCE(NULLIF(reg.carrier_name, ''), cache.subject_name, '') AS signer_carrier_name,
{_LRN_SELECT}
    FROM dsip_shaken_log s
    JOIN ocn_dedup_cdrs_full c ON c.sip_call_id = s.callid
{_LRN_JOIN.format(key=_lrn_join_key_sql('s.orig_tn'))}
    LEFT JOIN ocn_registry reg ON reg.ocn_code = s.ocn_code
    LEFT JOIN dsip_cert_spc_cache cache ON cache.x5u = s.x5u
    WHERE lc.lec_name LIKE %(pattern)s
    ORDER BY c.call_start_time DESC
    LIMIT %(limit)s
"""


def calls_by_carrier(carrier_name, limit=CARRIER_SEARCH_LIMIT, rule67_tn=RULE67_TN):
    """
    Fuzzy substring search against the calling number's carrier of record
    (LRN dip), e.g. "Qwest" matches "QWEST CORPORATION" -- shows every
    captured call from a number allocated to that carrier, regardless of
    which OCN actually signed it, and how each was attested. Across the
    whole capture history, not windowed -- same reasoning as the RMD search
    (rmd.search_by_business_name): a carrier lookup is a point-in-time
    question, not a "what's happening now" dashboard.
    """
    if not carrier_name or not carrier_name.strip():
        return []
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(CALLS_BY_LRN_CARRIER_SQL, {
                'pattern': f'%{carrier_name.strip()}%', 'limit': limit, 'rule67_tn': rule67_tn,
            })
            return cur.fetchall()


if __name__ == '__main__':
    import json
    print(json.dumps({'summary': summary(), 'recent': recent_calls(limit=20)}, indent=2, default=str))
