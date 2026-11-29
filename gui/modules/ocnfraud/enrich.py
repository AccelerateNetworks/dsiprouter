"""
Resolves OCNs for captured calls that don't have one yet, using cert_spc's
TNAuthList extraction, and propagates confirmed mappings into
dsip_ocn_cert_map so Kamailio's live htable lookup (the fast path used for
blocklist enforcement) picks them up on future calls without needing to
fetch the cert again.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from . import cert_spc
from . import registry
from .db import connection

UNRESOLVED_X5U_SQL = "SELECT DISTINCT x5u FROM dsip_shaken_log WHERE ocn_code = '' AND x5u != ''"

BACKFILL_OCN_SQL = "UPDATE dsip_shaken_log SET ocn_code = %(ocn_code)s WHERE x5u = %(x5u)s AND ocn_code = ''"

# Signers whose ocn_code already resolved -- typically because Kamailio's own
# live ocncertmap htable already had the mapping, so the unresolved-only
# query/loop above never touches their x5u -- never had their cert fetched
# for cert_spc at all, so dsip_cert_spc_cache (and its subject_name column,
# the "Carrier" fallback label for signers not yet in ocn_registry) has no
# row for them.
UNCACHED_X5U_SQL = """
    SELECT DISTINCT s.x5u
    FROM dsip_shaken_log s
    LEFT JOIN dsip_cert_spc_cache cache ON cache.x5u = s.x5u
    WHERE s.x5u != '' AND cache.x5u IS NULL
"""


def backfill_unresolved_ocns():
    """
    For every distinct x5u in dsip_shaken_log with no ocn_code yet, try to
    resolve it via the cert's SPC. Returns (resolved_count, attempted_count).
    """
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(UNRESOLVED_X5U_SQL)
            unresolved = [r['x5u'] for r in cur.fetchall()]

    resolved = 0
    for x5u in unresolved:
        ocn_code = cert_spc.resolve_spc(x5u)
        if not ocn_code:
            continue

        with connection() as conn:
            with conn.cursor() as cur:
                cur.execute(BACKFILL_OCN_SQL, {'ocn_code': ocn_code, 'x5u': x5u})

        registry.add_cert_map(x5u, ocn_code)
        resolved += 1

    if resolved:
        registry.reload_cert_map_htable()

    return resolved, len(unresolved)


def backfill_subject_names():
    """
    For every distinct x5u seen in dsip_shaken_log with no dsip_cert_spc_cache
    row at all, fetch the cert once purely so its Subject Organization/CN
    lands in the cache -- see detect.py's join for where this feeds the
    "Carrier" column for signers not yet in ocn_registry. Returns the count
    of x5u values fetched.
    """
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(UNCACHED_X5U_SQL)
            uncached = [r['x5u'] for r in cur.fetchall()]

    for x5u in uncached:
        cert_spc.resolve_subject_name(x5u)

    return len(uncached)


if __name__ == '__main__':
    resolved, attempted = backfill_unresolved_ocns()
    print(f"resolved {resolved}/{attempted} unmapped signer(s) via cert SPC extraction")
    fetched = backfill_subject_names()
    print(f"fetched cert subject name for {fetched} previously-uncached signer(s)")
