"""
Detects and logs calls where the calling number cryptographically attested
in the STIR/SHAKEN Identity header (the JWT's orig.tn) does not match the
number actually delivered as the calling party (cdrs.src_username).

For legitimately attested traffic these must always agree -- the whole
point of attestation is the carrier vouching that THIS number is the real,
authorized caller. A mismatch means either the Identity header was replayed
from a different call, an intermediate hop altered the caller ID after
signing without re-signing, or the signing carrier itself is generating
attestations that don't describe the delivered traffic. Any of those is
worth escalating regardless of how the specific signer's aggregate stats
look (a carrier could do this occasionally while still looking "clean" on
volume/duration-based detection).

Both numbers are normalized to bare NANP 10-digit form before comparing --
confirmed against real data that naive string comparison produces false
positives from formatting alone: "5715550100" vs "+15715550100" (same
number, one missing the country code) and "Anonymous" (privacy calls, where
the JWT still signs the real underlying number for traceback purposes even
though the SIP display is withheld) both compare unequal as raw strings but
aren't real mismatches. Calls where either side can't be normalized to a
10-digit number are excluded rather than guessed at.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from .db import connection

WINDOW_HOURS = 24 * 30
LIST_LIMIT = 200

# Normalizes a raw TN string (which may have a leading "+", may or may not
# include the "1" country code, or may be non-numeric like "Anonymous") to a
# bare 10-digit NANP number, or NULL if it can't be normalized to one.
def format_tn10(tn):
    """Display a NANP number as its bare 10 digits: '+12065550101' / '12065550101' -> '2065550101'.
    Anything else (international, short codes, 'anonymous') is returned exactly as captured.
    Used by the GUI's tn10 filter and the mismatch escalation draft."""
    if not tn:
        return tn or ''
    s = str(tn).strip()
    if len(s) == 12 and s.startswith('+1') and s[2:].isdigit():
        return s[2:]
    if len(s) == 11 and s.startswith('1') and s.isdigit():
        return s[1:]
    return s


def _normalize_tn_sql(column):
    digits = f"REGEXP_REPLACE({column}, '[^0-9]', '')"
    return f"""
        CASE
            WHEN CHAR_LENGTH({digits}) = 11 AND LEFT({digits}, 1) = '1' THEN SUBSTRING({digits}, 2)
            WHEN CHAR_LENGTH({digits}) = 10 THEN {digits}
            ELSE NULL
        END
    """


DETECT_AND_INSERT_SQL = f"""
    INSERT IGNORE INTO ocn_tn_mismatch_log
        (callid, ocn_code, x5u, attested_tn, actual_tn, dest_tn, attest, duration, call_start_time, identity_jwt)
    SELECT s.callid, s.ocn_code, s.x5u, s.orig_tn, c.src_username, s.dest_tn, s.attest, c.duration,
           c.call_start_time, s.identity_jwt
    FROM dsip_shaken_log s
    JOIN ocn_dedup_cdrs c ON c.sip_call_id = s.callid
    WHERE s.orig_tn != ''
      AND s.created >= NOW() - INTERVAL %(window_hours)s HOUR
      AND {_normalize_tn_sql('s.orig_tn')} IS NOT NULL
      AND {_normalize_tn_sql('c.src_username')} IS NOT NULL
      AND {_normalize_tn_sql('s.orig_tn')} != {_normalize_tn_sql('c.src_username')}
"""

LIST_SQL = """
    SELECT * FROM ocn_tn_mismatch_log
    ORDER BY call_start_time DESC
    LIMIT %(limit)s
"""

LIST_FOR_OCN_SQL = """
    SELECT * FROM ocn_tn_mismatch_log
    WHERE ocn_code = %(ocn_code)s
    ORDER BY call_start_time DESC
    LIMIT %(limit)s
"""


def detect_mismatches(window_hours=WINDOW_HOURS):
    """Returns the number of newly-logged mismatches (already-logged calls don't recount)."""
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(DETECT_AND_INSERT_SQL, {'window_hours': window_hours})
            return cur.rowcount


def list_mismatches(limit=LIST_LIMIT):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(LIST_SQL, {'limit': limit})
            return cur.fetchall()


def list_mismatches_for_ocn(ocn_code, limit=LIST_LIMIT):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(LIST_FOR_OCN_SQL, {'ocn_code': ocn_code, 'limit': limit})
            return cur.fetchall()


if __name__ == '__main__':
    n = detect_mismatches()
    print(f"{n} new caller ID mismatch(es) logged")
    for row in list_mismatches(limit=20):
        print(f"{row['ocn_code']}: attested {row['attested_tn']} but delivered {row['actual_tn']} "
              f"-> {row['dest_tn']} at {row['call_start_time']}")
