"""
Aggregates dsip_shaken_log (attesting OCN per call) joined against
ocn_dedup_cdrs_full (call duration) to find short-duration/fraud calling
patterns -- grouped by OCN when the signing cert resolves to one, or by the
raw cert URL (x5u) when it doesn't. Earlier versions of this query only
looked at calls with a resolved ocn_code, which meant a genuinely unknown
signer -- the case you most want to catch -- was invisible to it entirely.
Fixed so every captured call is considered, not just ones already mapped in
dsip_ocn_cert_map.

Joins ocn_dedup_cdrs_full (see kamailio/defaults/ocn_dedup_cdrs_full.sql),
not the raw cdrs table -- cdrs.sip_call_id is NOT unique (periodic
interim-accounting snapshots for long calls, plus some true duplicate
writes), so a plain join on it fans out and double-counts affected calls in
every aggregate here. ocn_dedup_cdrs_full additionally folds in missed_calls
-- calls that never got a CDR at all because they were cancelled or rejected
by our own fraud rules before completing -- so a signer whose traffic is
mostly getting blocked will now correctly show a high short_rate/rule67_rate
here instead of being invisible because none of it ever became a real call.

Two outputs:
  - known:  stats for every OCN already in ocn_registry (the carriers we're
            actively tracking), regardless of whether they cross threshold --
            useful for building the evidence table in report.py.
  - review: every other signer (registered-but-unmapped OCN, or a cert URL
            with no OCN mapping at all) whose traffic crosses the same
            fraud-signature thresholds (short duration, B/C attestation,
            enough volume to not be noise). These are surfaced for a human
            to manually confirm -- nothing here creates an escalation record
            or sends anything on its own.

Thresholds are deliberately conservative defaults; tune per real traffic
patterns (e.g. legitimate short calls like fax handshake/tone checks exist
on this network too -- see the packet captures kept off-repo -- so a single
short call is not a signal, only a sustained high rate is).
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from .db import connection
from .tn_mismatch import _normalize_tn_sql

SHORT_DURATION_SECS = 10
MIN_CALLS = 5
SHORT_RATE_THRESHOLD = 0.5
BC_ATTEST_RATE_THRESHOLD = 0.5
WINDOW_HOURS = 24 * 7

# Rule ID 67 (dr_rules/dsip_hardfwd) is a wildcard inbound rule that hard-
# forwards its matched calls to this number, under active investigation as
# a victim/complainant line. What fraction of a signer's traffic actually
# gets forwarded there is a strong signal independent of the short-duration/
# B-C-attestation heuristics above -- a carrier could look "clean" on those
# while still disproportionately triggering this forward.
#
# This must be read off cdrs.dst_username, NOT dsip_shaken_log.dest_tn:
# dest_tn is the destination the calling carrier itself attested in the
# Identity header/PASSporT, fixed at call setup and never rewritten by our
# own routing -- so it (almost) never shows this number even when a call
# gets hard-forwarded to it. cdrs.dst_username reflects Kamailio's actual
# post-routing $rU, which the hard-forward route DOES rewrite -- confirmed
# empirically: dest_tn matched this number in 45 rows total, ever, while
# cdrs.dst_username matched it in ~26,000 -- the real forwarding rate, not
# calls where the caller happened to dial this number directly.
# Site value kept out of git (docs/site-ops/SECRETS.md): the RULE67_TN
# environment variable, else RULE67_TN in the host's settings.py. The default
# is a placeholder that matches no real traffic.
import os
try:
    import settings as _settings
except ImportError:  # unit tests import this module without a site settings.py
    _settings = None


def _normalize_rule67_tn(tn):
    """Bare 10-digit NANP, the form _normalize_tn_sql() yields, so the SQL
    equality matches whatever format the host configured (+1..., 1..., NXX-NXX-XXXX)."""
    d = ''.join(ch for ch in str(tn) if ch.isdigit())
    if len(d) == 11 and d.startswith('1'):
        d = d[1:]
    return d if len(d) == 10 else str(tn).strip()


RULE67_TN = _normalize_rule67_tn(
    os.environ.get("RULE67_TN") or getattr(_settings, "RULE67_TN", None) or "2065550199")

# signer_key is the OCN if the cert resolved to one, otherwise the raw x5u --
# this is what distinguishes two different unmapped signers from each other
# instead of collapsing every unresolved call into one bucket.
STATS_SQL = f"""
    SELECT
        COALESCE(NULLIF(s.ocn_code, ''), s.x5u) AS signer_key,
        s.ocn_code,
        MAX(s.x5u) AS x5u,
        COALESCE(NULLIF(MAX(reg.carrier_name), ''), MAX(cache.subject_name), '') AS carrier_name,
        COUNT(*) AS call_count,
        AVG(c.duration) AS avg_duration,
        SUM(CASE WHEN c.duration <= %(short_secs)s THEN 1 ELSE 0 END) / COUNT(*) AS short_rate,
        SUM(CASE WHEN s.attest IN ('B', 'C') THEN 1 ELSE 0 END) / COUNT(*) AS bc_attest_rate,
        SUM(CASE WHEN {_normalize_tn_sql('c.dst_username')} = %(rule67_tn)s THEN 1 ELSE 0 END) AS rule67_count,
        SUM(CASE WHEN {_normalize_tn_sql('c.dst_username')} = %(rule67_tn)s THEN 1 ELSE 0 END) / COUNT(*) AS rule67_rate
    FROM dsip_shaken_log s
    JOIN ocn_dedup_cdrs_full c ON c.sip_call_id = s.callid
    LEFT JOIN ocn_registry reg ON reg.ocn_code = s.ocn_code
    LEFT JOIN dsip_cert_spc_cache cache ON cache.x5u = s.x5u
    WHERE s.created >= NOW() - INTERVAL %(window_hours)s HOUR
    GROUP BY signer_key
    HAVING call_count >= %(min_calls)s
"""

REGISTERED_OCNS_SQL = "SELECT ocn_code FROM ocn_registry"


def _is_flagged(row):
    return (
        row['short_rate'] is not None and row['short_rate'] >= SHORT_RATE_THRESHOLD and
        row['bc_attest_rate'] is not None and row['bc_attest_rate'] >= BC_ATTEST_RATE_THRESHOLD
    )


def _is_registered(row, registered):
    return bool(row['ocn_code']) and row['ocn_code'] in registered


def signer_stats(window_hours=WINDOW_HOURS, short_secs=SHORT_DURATION_SECS, min_calls=MIN_CALLS, rule67_tn=RULE67_TN):
    """Every signer (OCN or unmapped cert URL) with enough volume, unfiltered by fraud thresholds."""
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(STATS_SQL, {
                'window_hours': window_hours,
                'short_secs': short_secs,
                'min_calls': min_calls,
                'rule67_tn': rule67_tn,
            })
            return cur.fetchall()


def run(window_hours=WINDOW_HOURS, short_secs=SHORT_DURATION_SECS, min_calls=MIN_CALLS):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(REGISTERED_OCNS_SQL)
            registered = {r['ocn_code'] for r in cur.fetchall()}

    stats = signer_stats(window_hours, short_secs, min_calls)

    known = [row for row in stats if _is_registered(row, registered)]
    review = [row for row in stats if not _is_registered(row, registered) and _is_flagged(row)]

    return {'known': known, 'review': review}


if __name__ == '__main__':
    import json
    result = run()
    print(json.dumps(result, indent=2, default=str))
    if result['review']:
        print(f"\n{len(result['review'])} OCN(s) not yet in ocn_registry match the fraud signature "
              f"-- review manually before adding to escalation.", file=sys.stderr)
