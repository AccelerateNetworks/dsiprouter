"""
Detects and logs when the same calling number (orig_tn) is signed by a
different OCN (or a different unmapped cert, keyed by x5u when there's no
OCN) than its immediately preceding captured call.

A legitimate number is originated consistently through one carrier, but
simply hopping between signers is not itself the fraud signal -- confirmed
against real flips, the overwhelming majority are our own upstream Feature
Group D tandem (224C) re-signing TDM-originated traffic with a gateway (C)
attestation, immediately followed by the real originating carrier's fully-
attested (A) signing of the same call reaching us via SIP. That direction
(C improving to A/B) is the expected, desired pattern. The real signal is
the OPPOSITE direction: attestation getting WORSE across the hop (A/B
dropping to C) -- a previously-verified number suddenly showing up on a
gateway-attested path is what a real caller-ID reuse/spoofing case looks
like. See _is_downgrade() / is_downgrade below, which is what the GUI
highlights, not gap_seconds or which OCN is involved -- distinct from what
detect.py looks for (detect.py flags a *signer* whose overall traffic looks
fraudulent; this flags a *number* whose attestation quality regressed,
which can catch fraud even when no single signer's aggregate stats look
bad).

Uses a window function (LAG) to find consecutive-call transitions per
orig_tn directly in SQL, then INSERT IGNOREs into ocn_signer_flip_log --
the table's UNIQUE KEY on to_callid makes this idempotent, so it can just
re-scan and re-run on the whole window every cron cycle with no separate
high-water-mark bookkeeping.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from .db import connection
from .detect import RULE67_TN
from .tn_mismatch import _normalize_tn_sql

WINDOW_HOURS = 24 * 30
LIST_LIMIT = 200

DETECT_AND_INSERT_SQL = """
    INSERT IGNORE INTO ocn_signer_flip_log
        (orig_tn, from_ocn_code, from_x5u, from_callid, from_call_time, from_attest,
         to_ocn_code, to_x5u, to_callid, to_call_time, to_attest, gap_seconds)
    SELECT orig_tn, prev_ocn_code, prev_x5u, prev_callid, prev_call_time, prev_attest,
           ocn_code, x5u, callid, call_start_time, attest,
           TIMESTAMPDIFF(SECOND, prev_call_time, call_start_time)
    FROM (
        SELECT
            s.orig_tn, s.ocn_code, s.x5u, s.callid, s.attest, c.call_start_time,
            LAG(COALESCE(NULLIF(s.ocn_code, ''), s.x5u)) OVER w AS prev_signer,
            LAG(s.ocn_code) OVER w AS prev_ocn_code,
            LAG(s.x5u) OVER w AS prev_x5u,
            LAG(s.callid) OVER w AS prev_callid,
            LAG(s.attest) OVER w AS prev_attest,
            LAG(c.call_start_time) OVER w AS prev_call_time
        FROM dsip_shaken_log s
        JOIN ocn_dedup_cdrs_full c ON c.sip_call_id = s.callid
        WHERE s.orig_tn != '' AND s.created >= NOW() - INTERVAL %(window_hours)s HOUR
        WINDOW w AS (PARTITION BY s.orig_tn ORDER BY c.call_start_time)
    ) t
    WHERE prev_signer IS NOT NULL
      AND prev_signer != COALESCE(NULLIF(ocn_code, ''), x5u)
"""

LIST_SQL = f"""
    SELECT
        f.*,
        COALESCE(NULLIF(from_reg.carrier_name, ''), from_cache.subject_name, '') AS from_carrier_name,
        COALESCE(NULLIF(to_reg.carrier_name, ''), to_cache.subject_name, '') AS to_carrier_name,
        from_c.duration AS from_duration,
        to_c.duration AS to_duration,
        to_c.dst_username AS recipient_tn,
        CASE WHEN {_normalize_tn_sql('from_c.dst_username')} = %(rule67_tn)s THEN 1 ELSE 0 END AS from_is_rule67,
        CASE WHEN {_normalize_tn_sql('to_c.dst_username')} = %(rule67_tn)s THEN 1 ELSE 0 END AS to_is_rule67
    FROM ocn_signer_flip_log f
    LEFT JOIN ocn_registry from_reg ON from_reg.ocn_code = f.from_ocn_code
    LEFT JOIN dsip_cert_spc_cache from_cache ON from_cache.x5u = f.from_x5u
    LEFT JOIN ocn_registry to_reg ON to_reg.ocn_code = f.to_ocn_code
    LEFT JOIN dsip_cert_spc_cache to_cache ON to_cache.x5u = f.to_x5u
    LEFT JOIN ocn_dedup_cdrs_full from_c ON from_c.sip_call_id = f.from_callid
    LEFT JOIN ocn_dedup_cdrs_full to_c ON to_c.sip_call_id = f.to_callid
    ORDER BY f.to_call_time DESC
    LIMIT %(limit)s
"""

# 224C is Accelerate's own upstream Feature Group D tandem -- it re-signs
# virtually all TDM-originated traffic, so it's one side of nearly every
# logged flip (a call signed by carrier X, then re-signed as 224C when it
# transits the tandem, looks identical to a real caller-ID-reuse flip). A
# "View Calls" link should go to the OTHER, more specific signer -- 224C's
# own call list is huge and unrelated to this particular flip. See
# ocnfraud.html for the row-highlight that uses this same distinction to
# surface flips where NEITHER side is 224C -- i.e. actual cross-carrier
# reuse, not a tandem re-sign artifact.
TANDEM_OCN = '224C'


# STIR/SHAKEN attestation quality, best to worst: A (full) > B (partial) >
# C (gateway). Deliberately not a dict.get default of 0 for unknown values --
# see _is_downgrade().
ATTEST_RANK = {'A': 3, 'B': 2, 'C': 1}


def _is_downgrade(row):
    """
    True if attestation quality got WORSE from the "from" call to the "to"
    call -- the real fraud signal here, not merely that the signer changed
    (see module docstring). An unrecognized/blank attest value on either
    side can't be ranked, so it's never called a downgrade either way.
    """
    from_rank = ATTEST_RANK.get(row['from_attest'])
    to_rank = ATTEST_RANK.get(row['to_attest'])
    if from_rank is None or to_rank is None:
        return False
    return to_rank < from_rank


def _pick_link(row):
    """Returns (ocn_code, x5u) to link "View Calls" to -- whichever side isn't the tandem OCN."""
    for ocn_code, x5u in ((row['to_ocn_code'], row['to_x5u']), (row['from_ocn_code'], row['from_x5u'])):
        if ocn_code and ocn_code != TANDEM_OCN:
            return ocn_code, None
    for ocn_code, x5u in ((row['to_ocn_code'], row['to_x5u']), (row['from_ocn_code'], row['from_x5u'])):
        if not ocn_code:
            return None, x5u
    # both sides resolved and both are the tandem OCN -- shouldn't happen
    # (a flip requires two different signers), but link somewhere rather
    # than omit the button entirely
    return row['to_ocn_code'], row['to_x5u']


def detect_flips(window_hours=WINDOW_HOURS):
    """Returns the number of newly-logged flips (rows already logged from a prior run don't recount)."""
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(DETECT_AND_INSERT_SQL, {'window_hours': window_hours})
            return cur.rowcount


def list_flips(limit=LIST_LIMIT, rule67_tn=RULE67_TN):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(LIST_SQL, {'limit': limit, 'rule67_tn': rule67_tn})
            rows = cur.fetchall()
    for row in rows:
        row['link_ocn_code'], row['link_x5u'] = _pick_link(row)
        row['is_downgrade'] = _is_downgrade(row)
    return rows


if __name__ == '__main__':
    n = detect_flips()
    print(f"{n} new OCN/signer flip(s) logged")
    for row in list_flips(limit=20):
        frm = row['from_ocn_code'] or row['from_x5u']
        to = row['to_ocn_code'] or row['to_x5u']
        print(f"{row['orig_tn']}: {frm} -> {to} (gap {row['gap_seconds']}s, at {row['to_call_time']})")
