"""
LRN (Location Routing Number) dips for calling numbers, against BulkVS's
lrn.bulkvs.com JSON service, cached in dsip_lrn_cache.

WHAT THIS ANSWERS, AND WHAT IT DOES NOT
---------------------------------------
An LRN dip tells you which carrier the ANI is *ported/allocated to* -- its
carrier of record. It does NOT tell you who originated the call. Those are
different questions, and conflating them is the main way this data gets
misread:

  dsip_shaken_log.ocn_code  = the OCN that SIGNED the call (cryptographic,
                              from the cert's TNAuthList SPC -- cert_spc.py)
  dsip_lrn_cache.ocn_code   = the OCN that HOSTS the caller ID (this module)

A number hosted at Telnyx can legitimately be presented as caller ID by an
originator with no relationship to Telnyx -- that is ordinary BYO-caller-ID
contact-centre traffic, not spoofing. See the measurement note at the bottom
of this docstring before using lec_type to reject anything.

RESPONSE SHAPE (confirmed live 2026-09-03)
------------------------------------------
    GET https://lrn.bulkvs.com/?id=<key>&did=<e164>&ani=<e164>&format=json

    {"tn":"12055550100","lrn":"12055550101","ocn":"073H","lata":"476",
     "city":"CENTREVL","ratecenter":"CENTREVL","province":"AL",
     "jurisdiction":"INTRASTATE","local":"Y","lec":"TELNYX LLC",
     "lectype":"IPES","spid":"073H","activation":"1557374400"}

`lectype` is the carrier category, and it is the reason this module exists at
all: it distinguishes interconnected-VoIP carriers directly. Observed values
across a 350-ANI sample: IPES, CLEC, ILEC, RBOC, WIRELESS, PCS, OTHER. This is
NOT derivable from the public LERG-based sources -- localcallingguide reports
Telnyx, Twilio, Bandwidth and Comcast IP Phone all as plain company-type "C"
(CLEC), the same letter as Level 3 and Onvoy's own OCNs. BulkVS's lectype is
what makes an "is this an IPES carrier" test possible without a LERG licence.

Two distinct negative results, which must not be collapsed:
  - dip failed (network/HTTP/auth): dip_error is set, everything else is junk.
  - ANI is not allocated to anyone: HTTP 200, ocn/lec/lectype all null, and
    `lrn` echoes the input number back. Cached as ocn_code='' with an empty
    dip_error. This is a much stronger spoofing signal than "hosted at a VoIP
    carrier" -- 11.5% of the high-volume 224C/C sample looked like this.

The service answered in ~70ms per dip and is billed per dip, so every result
(including "unallocated") is cached in dsip_lrn_cache and re-dipped only after
CACHE_MAX_AGE_DAYS -- a number's carrier of record changes only when it ports.

MEASUREMENT NOTE -- why nothing here rejects a call
---------------------------------------------------
Sampled 2026-09-03 over 30 days of 224C (Onvoy FG-D tandem) C-attested traffic,
350 distinct ANIs dipped. Of the 26 high-volume ANIs whose LRN came back IPES,
12 were ALSO signed A or B for the same caller ID by a real originating carrier
(Telnyx and Twilio themselves, plus Five9, LiveVox, AMCS, Genesys, Convoso) --
i.e. legitimate callers whose TDM copy simply transits Onvoy, exactly the C->A
pattern signer_flip.py documents as expected and desired. Narrowed to the three
carriers originally proposed (Telnyx 073H / Twilio 506J / Comcast 318J), 6 of
the 7 matching high-volume ANIs were cross-signed A or B.

So this module deliberately only ever *labels*. Enforcement lives behind
route[LRN_IPES_CHECK] in kamailio.cfg, gated off by default -- see the
lrn_ipes_check.* cfg_get flags there.
"""
import os
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')
# APPEND (never insert at 0) the gui root, so db.py's `from util.security import
# AES_CTR` resolves when this file is run directly as a script -- without it the
# CLI at the bottom only works via dsiprouter_cron.py, whose own script dir puts
# the gui root on sys.path for free. Appending matters: /opt/dsiprouter/gui holds
# a STOCK settings.py alongside the live one in /etc/dsiprouter/gui, and putting
# it first would silently load the stock file's default DB password.
_gui_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _gui_root not in sys.path:
    sys.path.append(_gui_root)

import json
import re
import urllib.parse
import urllib.request

import settings

from .db import connection

# HTTPS, not the plain http:// the vendor's example uses: the API id is a bearer
# credential carried in the query string, so the URL itself is a secret. The
# service answers on both; confirmed 2026-09-03.
DEFAULT_API_URL = 'https://lrn.bulkvs.com/'
FETCH_TIMEOUT_SECS = 3
CACHE_MAX_AGE_DAYS = 90

# lectype value that marks an interconnected-VoIP ("IP Enabled Service")
# carrier -- the category the original 503-reject proposal was aiming at.
IPES_LEC_TYPE = 'IPES'

GET_CACHED_SQL = """
    SELECT orig_tn, lrn, ocn_code, spid, lec_name, lec_type, lata, rate_center, state,
           dipped_at, dip_error
    FROM dsip_lrn_cache
    WHERE orig_tn = %(orig_tn)s AND dipped_at >= NOW() - INTERVAL %(max_age_days)s DAY
"""

UPSERT_SQL = """
    INSERT INTO dsip_lrn_cache
        (orig_tn, lrn, ocn_code, spid, lec_name, lec_type, lata, rate_center, state,
         dipped_at, dip_error)
    VALUES
        (%(orig_tn)s, %(lrn)s, %(ocn_code)s, %(spid)s, %(lec_name)s, %(lec_type)s, %(lata)s,
         %(rate_center)s, %(state)s, NOW(), %(dip_error)s)
    ON DUPLICATE KEY UPDATE
        lrn = VALUES(lrn), ocn_code = VALUES(ocn_code), spid = VALUES(spid),
        lec_name = VALUES(lec_name), lec_type = VALUES(lec_type), lata = VALUES(lata),
        rate_center = VALUES(rate_center), state = VALUES(state),
        dipped_at = NOW(), dip_error = VALUES(dip_error)
"""

# Rows dipped before the spid column existed, so they carry '' for it regardless
# of whether the number is ported. Distinguishable from a genuinely unported
# number only by re-dipping, which is what backfill_missing_spid() does.
MISSING_SPID_SQL = """
    SELECT orig_tn FROM dsip_lrn_cache
    WHERE spid = '' AND dip_error = '' AND dipped_at < %(cutoff)s
"""

# Calling numbers seen in the capture log with no fresh dsip_lrn_cache row yet.
# Mirrors enrich.py's UNCACHED_X5U_SQL -- same "resolve what the log has newly
# shown us" shape, keyed on orig_tn instead of x5u.
#
# The join normalizes dsip_shaken_log.orig_tn to the same bare 11-digit form the
# cache is keyed on (what normalize_tn() produces), rather than comparing the
# raw column. Most captures are already 11-digit, but ~22 distinct numbers show
# up in the 10-digit form -- and matching those raw would never find their
# (11-digit) cache row, so they would report as uncached and be re-dipped on
# every single run. Billed per dip, so that is a slow leak, not just noise.
UNCACHED_TN_SQL = """
    SELECT DISTINCT CONCAT('1', RIGHT(REGEXP_REPLACE(s.orig_tn, '[^0-9]', ''), 10)) AS orig_tn
    FROM dsip_shaken_log s
    LEFT JOIN dsip_lrn_cache c
           ON c.orig_tn = CONCAT('1', RIGHT(REGEXP_REPLACE(s.orig_tn, '[^0-9]', ''), 10))
          AND c.dipped_at >= NOW() - INTERVAL %(max_age_days)s DAY
    WHERE s.orig_tn REGEXP '^1?[0-9]{10}$'
      AND s.created >= NOW() - INTERVAL %(window_hours)s HOUR
      AND c.orig_tn IS NULL
"""


def normalize_tn(tn):
    """
    Bare 11-digit NANP E164 (leading country code, no '+'), or None if this
    isn't a NANP number we can dip. dsip_shaken_log.orig_tn is already
    normalized this way by STIRSHAKEN_INBOUND, but the 10-digit form shows up
    too, and the cache is keyed on exactly one form.
    """
    if not tn:
        return None
    digits = re.sub(r'\D', '', str(tn))
    if len(digits) == 10:
        digits = '1' + digits
    return digits if re.fullmatch(r'1[0-9]{10}', digits) else None


def _api_url():
    return getattr(settings, 'BULKVS_LRN_API_URL', '') or DEFAULT_API_URL


def _api_id():
    return getattr(settings, 'BULKVS_LRN_API_ID', '') or ''


def configured():
    """False when no API id is set -- callers should label rather than fail."""
    return bool(_api_id())


def _dip(e164):
    """
    One live dip. Returns the parsed JSON dict. Raises on transport/HTTP/JSON
    failure (a bad API id answers HTTP 401 with an empty body).
    """
    query = urllib.parse.urlencode({'id': _api_id(), 'did': e164, 'ani': e164, 'format': 'json'})
    req = urllib.request.Request(f'{_api_url()}?{query}')
    with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_SECS) as resp:
        return json.loads(resp.read().decode('utf-8', errors='replace'))


def _row_from_payload(orig_tn, payload):
    # Every field is nullable in a 200 response -- an unallocated ANI comes back
    # with ocn/lec/lectype null and `lrn` echoing the input. '' not None, so the
    # NOT NULL columns take it.
    def s(key, limit):
        value = payload.get(key)
        return ('' if value is None else str(value))[:limit]

    return {
        'orig_tn': orig_tn,
        'lrn': s('lrn', 16),
        'ocn_code': s('ocn', 16),
        # NPAC service provider ID. Only populated for numbers that have actually
        # been ported (~86% of the 224C/C legs sampled) -- null otherwise, so it
        # is a supplement to ocn_code, never a replacement for it.
        'spid': s('spid', 16),
        'lec_name': s('lec', 255),
        'lec_type': s('lectype', 16),
        'lata': s('lata', 16),
        'rate_center': s('ratecenter', 64),
        'state': s('province', 8),
        'dip_error': '',
    }


def resolve(tn, max_age_days=CACHE_MAX_AGE_DAYS, force=False):
    """
    Cached-or-dip. Returns the dsip_lrn_cache row as a dict, or None if `tn`
    isn't a dippable NANP number or no API id is configured.

    A failed dip is cached too (dip_error set), so a number whose dip is
    persistently failing doesn't get re-dipped on every pass -- but note the
    row is then only a failure record: ocn_code/lec_type are empty and mean
    nothing. Check dip_error before reading them.
    """
    orig_tn = normalize_tn(tn)
    if orig_tn is None:
        return None

    if not force:
        with connection() as conn:
            with conn.cursor() as cur:
                cur.execute(GET_CACHED_SQL, {'orig_tn': orig_tn, 'max_age_days': max_age_days})
                cached = cur.fetchone()
                if cached is not None:
                    return cached

    if not configured():
        return None

    try:
        row = _row_from_payload(orig_tn, _dip(orig_tn))
    except Exception as ex:
        row = {
            'orig_tn': orig_tn, 'lrn': '', 'ocn_code': '', 'spid': '', 'lec_name': '',
            'lec_type': '', 'lata': '', 'rate_center': '', 'state': '',
            'dip_error': str(ex)[:255],
        }

    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(UPSERT_SQL, row)

    return row


def get_cached_many(tns):
    """
    Read-only bulk cache lookup, no network -- for page-render paths that want
    LRN/carrier labels for a table of calls without risking a live dip per row
    (same rule cert_spc.get_cached_subject_name() follows, and the reason the
    signer drill-down page can show this column at all).

    Returns {normalized_tn: row}. Absent keys simply aren't cached yet; a
    background backfill_uncached() run fills them in.
    """
    keys = {normalize_tn(tn) for tn in tns}
    keys.discard(None)
    if not keys:
        return {}

    placeholders = ','.join(['%s'] * len(keys))
    ordered = list(keys)
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                'SELECT orig_tn, lrn, ocn_code, spid, lec_name, lec_type, lata, rate_center, '
                f'state, dipped_at, dip_error FROM dsip_lrn_cache WHERE orig_tn IN ({placeholders})',
                ordered,
            )
            return {r['orig_tn']: r for r in cur.fetchall()}


def get_cached(tn):
    """Single-number form of get_cached_many(). Returns the row, or None."""
    orig_tn = normalize_tn(tn)
    if orig_tn is None:
        return None
    return get_cached_many([orig_tn]).get(orig_tn)


def is_ipes(row):
    """True if this cache row says the ANI's carrier of record is an IPES carrier."""
    return bool(row) and not row.get('dip_error') and row.get('lec_type') == IPES_LEC_TYPE


def is_unallocated(row):
    """
    True if the dip succeeded but the ANI belongs to no carrier in the LERG --
    a materially stronger spoofing signal than is_ipes(). Distinct from a
    missing/failed row, which tells you nothing.
    """
    return bool(row) and not row.get('dip_error') and not row.get('ocn_code')


def backfill_uncached(window_hours=24 * 7, max_age_days=CACHE_MAX_AGE_DAYS, limit=None):
    """
    Dips every calling number seen in dsip_shaken_log within `window_hours`
    that has no fresh dsip_lrn_cache row. Returns (dipped, failed, skipped).

    Billed per dip, so this is bounded by the capture window and by `limit`,
    and never re-dips a number already cached inside max_age_days.
    """
    if not configured():
        return 0, 0, 0

    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(UNCACHED_TN_SQL, {'window_hours': window_hours, 'max_age_days': max_age_days})
            pending = [r['orig_tn'] for r in cur.fetchall()]

    if limit is not None:
        pending = pending[:limit]

    dipped = failed = 0
    for tn in pending:
        row = resolve(tn, max_age_days=max_age_days)
        if row is None:
            continue
        if row.get('dip_error'):
            failed += 1
        else:
            dipped += 1

    return dipped, failed, len(pending) - dipped - failed


def backfill_missing_spid(cutoff, limit=None):
    """
    Re-dips rows cached before the spid column existed, so SPID-based rules can
    see them. `cutoff` is a datetime -- rows dipped before it are candidates.

    One-shot catch-up, not something to schedule: once every row has been dipped
    by a version of this module that stores spid, an empty spid genuinely means
    "never ported" and re-dipping it would just re-buy the same answer. Pass the
    deploy time as the cutoff so it converges instead of looping forever.

    Returns (redipped, failed).
    """
    if not configured():
        return 0, 0

    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(MISSING_SPID_SQL, {'cutoff': cutoff})
            pending = [r['orig_tn'] for r in cur.fetchall()]

    if limit is not None:
        pending = pending[:limit]

    redipped = failed = 0
    for tn in pending:
        row = resolve(tn, force=True)
        if row is None:
            continue
        if row.get('dip_error'):
            failed += 1
        else:
            redipped += 1
    return redipped, failed


if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_dip = sub.add_parser('dip', help='Dip one number (uses the cache unless --force)')
    p_dip.add_argument('tn')
    p_dip.add_argument('--force', action='store_true', help='Ignore the cache and re-dip')

    p_back = sub.add_parser('backfill', help='Dip every recently-seen caller ID with no fresh cache row')
    p_back.add_argument('--window-hours', type=int, default=24 * 7)
    p_back.add_argument('--limit', type=int, default=None, help='Cap the number of dips (billed per dip)')

    args = parser.parse_args()

    if not configured():
        print('BULKVS_LRN_API_ID is not set in /etc/dsiprouter/gui/settings.py -- nothing to dip.',
              file=sys.stderr)
        raise SystemExit(1)

    if args.cmd == 'dip':
        result = resolve(args.tn, force=args.force)
        if result is None:
            print(f'{args.tn} is not a dippable NANP number')
            raise SystemExit(1)
        if result['dip_error']:
            print(f"{result['orig_tn']} dip FAILED: {result['dip_error']}")
            raise SystemExit(1)
        label = 'UNALLOCATED' if is_unallocated(result) else \
            f"{result['ocn_code']} {result['lec_name']} [{result['lec_type']}]"
        print(f"{result['orig_tn']}  LRN {result['lrn'] or '(none)'}  -> {label}"
              f"  {result['rate_center']} {result['state']}")
    elif args.cmd == 'backfill':
        dipped, failed, skipped = backfill_uncached(window_hours=args.window_hours, limit=args.limit)
        print(f'dipped {dipped}, failed {failed}, skipped {skipped}')
