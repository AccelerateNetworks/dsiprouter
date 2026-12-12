"""
CallerAPI DID reputation lookups, and the only intended write path to
dsip_did_reputation_cache -- the same cached-or-dip shape lrn.py uses for
BulkVS, for the same reason: the upstream is billed per call.

WHAT THIS ADDS THAT WE DID NOT ALREADY HAVE
-------------------------------------------
Every other signal on /ocnfraud is something we observed ourselves: who signed
the call, how long it lasted, who hosts the number. This is the first
outside-in signal -- what the rest of the ecosystem already thinks of a caller
ID, before it ever reaches us:

  Hiya                 what a mobile handset displays for this number
                       ("Scam Likely"), plus its reputationLevel/profileTag
  CallerAPI complaints FTC-style complaint counts and the most recent date
  YouMail              listed on YouMail's spam feed     } no longer returned by CallerAPI
  Blacklist Alliance   listed, with classification codes } (2026-09); the columns stay for old rows
  DNO                  Do-Not-Originate: the number should never originate a
                       call at all, so a call *from* it is spoofed by
                       definition -- categorically stronger than the rest

It is corroborating evidence for a spam-list decision, never proof, and
nothing here writes to dsip_tn_spam_list. See the table's SQL comment for why
this stays out of every enforcement path (no htable, no route).

COST
----
1 CallerAPI credit per lookup. That single fact drives the whole design:

  * page renders NEVER dip. tn_spam.py's list/candidate queries LEFT JOIN this
    cache; a number with no row renders as "not looked up" rather than
    triggering a lookup. Rendering /ocnfraud/spam with 50 candidates would
    otherwise cost 50 credits per refresh, per operator.
  * the only live-dip paths are lookup() -- the manual /ocnfraud/did-lookup
    page, one number per deliberate operator action -- and warm_spam_page(),
    the cron job, which is bounded both by what the page actually shows and by
    an explicit per-run cap.
  * failures are cached (lookup_error) so a persistently-failing number is not
    re-bought every cron tick, exactly as in lrn.py.

CACHE_MAX_AGE_DAYS is 90, matching lrn.py. Reputation does move faster than a
number's carrier of record, so this is a cost decision rather than a claim that
the data is stable: at 90 days the steady-state spend is well under a credit a
day, where 7 days cost roughly eight times that to refresh readings that had
mostly not changed. Two things make the staleness tolerable -- every cell on
/ocnfraud/spam is stamped with the date it was read, so an operator can see
exactly how old a verdict is, and the manual lookup page can force a fresh read
on any single number at the moment a decision is actually being made. If a
number matters enough to act on, re-read it there rather than trusting a
90-day-old "clean".
"""
import os
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')
# see lrn.py for why this is appended, never inserted at 0
_gui_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _gui_root not in sys.path:
    sys.path.append(_gui_root)

import argparse
import json
import re
import threading
from contextlib import contextmanager
from datetime import datetime

import requests
import settings

from .db import connection
from .lrn import normalize_tn

DEFAULT_API_URL = 'https://api.callerapi.com'
FETCH_TIMEOUT_SECS = 10
CACHE_MAX_AGE_DAYS = 90

# Reputation verdicts, worst first. The page and the CLI both render these, so
# they are a closed set rather than free text.
RISK_SPAM = 'spam'
RISK_CAUTION = 'caution'
RISK_CLEAN = 'clean'
RISK_UNKNOWN = 'unknown'

class GlobalLookupError(RuntimeError):
    """
    A failure that is about the CallerAPI account rather than the number being
    looked up -- 401 (bad key) and 402 (out of credits). Kept distinct because
    these must never be recorded against a number: doing so would fill the cache
    with per-number "verdicts" that say nothing about any number, and would read
    on the page as though each caller ID had been checked and come back bad.
    They also cost no credit, so retrying later is free.
    """


UPSERT_SQL = """
    INSERT INTO dsip_did_reputation_cache
        (orig_tn, risk, hiya_display_name, hiya_reputation_level, hiya_profile_tag,
         hiya_profile_icon, hiya_line_type, hiya_entity_type, hiya_location,
         callerapi_complaints, callerapi_last_complaint, youmail_listed,
         ba_listed, ba_codes, dno_listed, dno_type, payload, looked_up_at, lookup_error)
    VALUES
        (%(orig_tn)s, %(risk)s, %(hiya_display_name)s, %(hiya_reputation_level)s, %(hiya_profile_tag)s,
         %(hiya_profile_icon)s, %(hiya_line_type)s, %(hiya_entity_type)s, %(hiya_location)s,
         %(callerapi_complaints)s, %(callerapi_last_complaint)s, %(youmail_listed)s,
         %(ba_listed)s, %(ba_codes)s, %(dno_listed)s, %(dno_type)s, %(payload)s, NOW(), %(lookup_error)s)
    ON DUPLICATE KEY UPDATE
        risk = VALUES(risk), hiya_display_name = VALUES(hiya_display_name),
        hiya_reputation_level = VALUES(hiya_reputation_level), hiya_profile_tag = VALUES(hiya_profile_tag),
        hiya_profile_icon = VALUES(hiya_profile_icon), hiya_line_type = VALUES(hiya_line_type),
        hiya_entity_type = VALUES(hiya_entity_type), hiya_location = VALUES(hiya_location),
        callerapi_complaints = VALUES(callerapi_complaints),
        callerapi_last_complaint = VALUES(callerapi_last_complaint),
        youmail_listed = VALUES(youmail_listed), ba_listed = VALUES(ba_listed),
        ba_codes = VALUES(ba_codes), dno_listed = VALUES(dno_listed), dno_type = VALUES(dno_type),
        payload = VALUES(payload), looked_up_at = NOW(), lookup_error = VALUES(lookup_error)
"""

GET_CACHED_SQL = """
    SELECT * FROM dsip_did_reputation_cache
    WHERE orig_tn = %(orig_tn)s
      AND looked_up_at >= NOW() - INTERVAL %(max_age_days)s DAY
"""

GET_ANY_SQL = "SELECT * FROM dsip_did_reputation_cache WHERE orig_tn = %(orig_tn)s"

GET_MANY_SQL = "SELECT * FROM dsip_did_reputation_cache WHERE orig_tn IN %(tns)s"

INSERT_HISTORY_SQL = """
    INSERT IGNORE INTO dsip_did_reputation_history
        (orig_tn, risk, hiya_display_name, hiya_reputation_level, hiya_profile_tag,
         hiya_profile_icon, hiya_line_type, hiya_entity_type, hiya_location,
         callerapi_complaints, callerapi_last_complaint, youmail_listed,
         ba_listed, ba_codes, dno_listed, dno_type, payload, looked_up_at, lookup_error)
    SELECT orig_tn, risk, hiya_display_name, hiya_reputation_level, hiya_profile_tag,
           hiya_profile_icon, hiya_line_type, hiya_entity_type, hiya_location,
           callerapi_complaints, callerapi_last_complaint, youmail_listed,
           ba_listed, ba_codes, dno_listed, dno_type, payload, looked_up_at, lookup_error
    FROM dsip_did_reputation_cache
    WHERE orig_tn = %(orig_tn)s
"""

GET_HISTORY_SQL = """
    SELECT * FROM dsip_did_reputation_history
    WHERE orig_tn = %(orig_tn)s
    ORDER BY looked_up_at DESC, id DESC
    LIMIT %(limit)s
"""


def _api_url():
    return (getattr(settings, 'CALLERAPI_API_URL', '') or DEFAULT_API_URL).rstrip('/')


def _api_key():
    return getattr(settings, 'CALLERAPI_API_KEY', '') or ''


def configured():
    """False when no API key is set -- callers should label rather than fail."""
    return bool(_api_key())


def _e164(orig_tn):
    """CallerAPI takes E.164; the cache and the rest of ocnfraud key on the bare form."""
    return '+' + orig_tn


def _fetch(orig_tn, hlr=False, timeout=None):
    """
    One live lookup against /api/did-reputation/{phone}. Returns the parsed
    `data` object. Raises on transport/HTTP/JSON failure.

    401 (bad key) and 402 (out of credits) are raised with their message
    intact rather than flattened into a generic failure -- those two are
    operator-actionable and look nothing alike, and a caller that cannot tell
    "we are out of credits" from "the number has no data" would quietly cache
    an outage as a verdict.
    """
    url = f'{_api_url()}/api/did-reputation/{_e164(orig_tn)}'
    resp = requests.get(
        url,
        headers={'X-Auth': _api_key(), 'Accept': 'application/json'},
        params={'hlr': 'true'} if hlr else None,
        timeout=timeout or FETCH_TIMEOUT_SECS,
    )
    if resp.status_code in (400, 401, 402, 500):
        try:
            msg = resp.json().get('message', '')
        except Exception:
            msg = ''
        detail = f'CallerAPI HTTP {resp.status_code}: {msg or resp.reason}'
        if resp.status_code in (401, 402):
            raise GlobalLookupError(detail)
        raise RuntimeError(detail)
    resp.raise_for_status()

    body = resp.json()
    if not isinstance(body, dict) or 'data' not in body:
        raise RuntimeError('CallerAPI response had no data object')
    return body['data']


def _risk(row):
    """
    Collapses the sources into the one token the tables render. Worst wins.

    The split is between "somebody has positively listed this number" and
    "somebody has complained about it":

      spam     DNO-listed (the number is not supposed to originate calls at
               all), or Hiya says SPAM, or YouMail or Blacklist Alliance list
               it. These are all standing listings by a party that took a
               deliberate decision about the number.
      caution  complaints on file, or Hiya shows a warning icon without
               calling it SPAM outright. Real signal, but complaint counts run
               noisy on shared and recycled numbers, so this is explicitly not
               the same verdict.
      clean    the lookup succeeded and nothing above hit. Note this means
               "nobody has flagged it", which is not the same as "not a spammer"
               -- a brand-new number used for exactly this reason reads clean.
      unknown  the lookup failed. Never treat as clean.

    Deliberately not a numeric score: every consumer of this is a human
    deciding whether to add one caller ID to a list, and a score invites being
    thresholded into an automatic action, which is the one thing this data is
    not good enough for.
    """
    if row['lookup_error']:
        return RISK_UNKNOWN
    if (row['dno_listed'] or row['youmail_listed'] or row['ba_listed']
            or row['hiya_reputation_level'].upper() == 'SPAM'):
        return RISK_SPAM
    if row['callerapi_complaints'] > 0 or row['hiya_profile_icon'].upper() == 'WARN':
        return RISK_CAUTION
    return RISK_CLEAN


def _parse_dt(value):
    """CallerAPI dates are ISO-8601; anything unparseable becomes NULL rather than failing the row."""
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace('Z', '+00:00')).replace(tzinfo=None)
    except (ValueError, TypeError):
        return None


def _row_from_payload(orig_tn, data):
    """
    Flattens a /api/did-reputation response into the cache row.

    Absent keys under `spam` mean no hit for that source (per the API's own
    schema), so every source defaults to not-listed. `data.errors` carries
    per-source upstream failures on an otherwise-successful response -- those
    are kept in `payload` and surfaced on the detail page, but they do NOT set
    lookup_error, because the sections that did come back are still good.
    """
    def s(value, limit):
        return ('' if value is None else str(value))[:limit]

    hiya = data.get('hiya') or {}
    spam = data.get('spam') or {}
    callerapi = spam.get('callerapi') or {}
    ba = spam.get('blacklist_alliance') or {}
    dno = spam.get('dno') or {}

    row = {
        'orig_tn': orig_tn,
        'hiya_display_name': s(hiya.get('displayName'), 255),
        'hiya_reputation_level': s(hiya.get('reputationLevel'), 32),
        'hiya_profile_tag': s(hiya.get('profileTag'), 64),
        'hiya_profile_icon': s(hiya.get('profileIcon'), 32),
        'hiya_line_type': s(hiya.get('lineType'), 64),
        'hiya_entity_type': s(hiya.get('entityType'), 32),
        'hiya_location': s(hiya.get('location'), 64),
        'callerapi_complaints': int(callerapi.get('complaints_count') or 0),
        'callerapi_last_complaint': _parse_dt(callerapi.get('last_complaint_on')),
        'youmail_listed': 1 if spam.get('youmail') else 0,
        'ba_listed': 1 if ba else 0,
        'ba_codes': s(','.join(str(c) for c in (ba.get('codes') or [])), 255),
        'dno_listed': 1 if dno else 0,
        'dno_type': s(dno.get('type'), 16),
        'payload': json.dumps(data)[:16 * 1024 * 1024],
        'lookup_error': '',
    }
    row['risk'] = _risk(row)
    return row


def _error_row(orig_tn, message):
    """A failure record. Every column but the error is meaningless -- see the table comment."""
    return {
        'orig_tn': orig_tn, 'risk': RISK_UNKNOWN, 'hiya_display_name': '',
        'hiya_reputation_level': '', 'hiya_profile_tag': '', 'hiya_profile_icon': '',
        'hiya_line_type': '', 'hiya_entity_type': '', 'hiya_location': '',
        'callerapi_complaints': 0, 'callerapi_last_complaint': None, 'youmail_listed': 0,
        'ba_listed': 0, 'ba_codes': '', 'dno_listed': 0, 'dno_type': '', 'payload': None,
        'lookup_error': str(message)[:255],
    }


def lookup(tn, max_age_days=CACHE_MAX_AGE_DAYS, force=False, hlr=False, timeout=None,
           persist_errors=True):
    """
    Cached-or-dip. Returns the dsip_did_reputation_cache row as a dict, or None
    if `tn` isn't a NANP number or no API key is configured and nothing is cached.

    BILLED: reaching the network costs 1 credit. Pass force=True only from a
    path a human explicitly triggered.

    A failed lookup is only persisted when there is no good reading to keep;
    otherwise the previous row is returned with a transient `refresh_error` key
    set. See the except branch for why.

    hlr=True adds RouteAI carrier data to the response for the detail page. It
    is not broken out into columns -- dsip_lrn_cache is our authority on carrier
    of record, and a second, differently-sourced answer in its own column would
    invite the two being compared as if they disagreed about the same thing.
    It lands in `payload` and is rendered from there.

    timeout overrides the HTTP timeout (the real-time path uses a short one).
    persist_errors=False returns a transport/HTTP failure row, flagged
    `transient_error`, WITHOUT writing it: a failure row is cached for the full
    freshness window, which is right for a batch job but wrong for a call that
    simply ran out of its 3 seconds.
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
        # fall back to a stale row rather than nothing: an old reading, clearly
        # dated on the page, beats a blank one when the key simply isn't set yet
        return get_cached(orig_tn)

    try:
        row = _row_from_payload(orig_tn, _fetch(orig_tn, hlr=hlr, timeout=timeout))
    except Exception as ex:
        # A failure must NOT overwrite a good reading. The two most likely
        # failures here are 401 (bad key) and 402 (out of credits), and both are
        # global rather than about this number -- letting them persist would wipe
        # every verdict off the spam page the first time the account ran dry,
        # turning "known spam" into "lookup failed" for reasons that have nothing
        # to do with the caller ID. Neither status consumes a credit, so simply
        # retrying on the next pass costs nothing.
        #
        # The error is still reported to the caller, on a key that is deliberately
        # not a column: the manual page shows "refresh failed, this is the last
        # known good reading" rather than silently serving stale data as fresh.
        previous = get_cached(orig_tn)
        if previous is not None and not previous['lookup_error']:
            previous['refresh_error'] = str(ex)[:255]
            if isinstance(ex, GlobalLookupError):
                previous['global_error'] = True   # warm() stops on it, as for a fresh row
            return previous
        row = _error_row(orig_tn, ex)
        if isinstance(ex, GlobalLookupError):
            # flagged on the returned row, not stored -- warm() reads this to
            # abandon a bulk run rather than re-failing once per number
            row['global_error'] = True
            # Nothing about THIS number failed, so nothing about it gets written.
            # The row is returned so the manual page can show what went wrong,
            # but it is deliberately never persisted -- otherwise one exhausted
            # account turns into a table full of numbers that look individually
            # checked-and-failed, and the spam page reads "lookup failed" for
            # every caller ID instead of the honest "not looked up".
            return row
        if not persist_errors:
            row['transient_error'] = True
            return row

    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(UPSERT_SQL, row)
            # the reading just cached, kept in the history (autocommit: the
            # cache row stands even when this fails, e.g. before the fork
            # schema created the table)
            try:
                cur.execute(INSERT_HISTORY_SQL, {'orig_tn': orig_tn})
            except Exception as ex:
                print(f'did_reputation: history row for {orig_tn} not written: {ex}', file=sys.stderr)

    if force:
        # a deliberate refresh (CLI, /ocnfraud/did-lookup) should reach Kamailio
        # now rather than whenever the cron job next learns something
        reload_htables()

    return get_cached(orig_tn)


def get_cached(tn):
    """Read-only, no network, no freshness bound. Returns None if never looked up."""
    orig_tn = normalize_tn(tn)
    if orig_tn is None:
        return None
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(GET_ANY_SQL, {'orig_tn': orig_tn})
            return cur.fetchone()


def get_cached_many(tns):
    """
    Read-only bulk cache lookup, no network -- for page-render paths, which must
    never dip (see the module docstring). Returns {orig_tn: row}.
    """
    keys = {k for k in (normalize_tn(t) for t in tns) if k}
    if not keys:
        return {}
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(GET_MANY_SQL, {'tns': tuple(keys)})
            return {r['orig_tn']: r for r in cur.fetchall()}


def get_history(tn, limit=50):
    """Read-only lookup history for one number, newest first. Never dips."""
    orig_tn = normalize_tn(tn)
    if orig_tn is None:
        return []
    try:
        with connection() as conn:
            with conn.cursor() as cur:
                cur.execute(GET_HISTORY_SQL, {'orig_tn': orig_tn, 'limit': int(limit)})
                return list(cur.fetchall())
    except Exception as ex:
        # no history table yet (fork schema not applied): the page still shows the cached row
        print(f'did_reputation: history for {orig_tn} not read: {ex}', file=sys.stderr)
        return []


def parsed_payload(row):
    """
    The full response for a cache row, or {} if there isn't one. Templates get
    a dict rather than a JSON string so the detail page can walk sections this
    schema does not break out.
    """
    if not row or not row.get('payload'):
        return {}
    try:
        return json.loads(row['payload'])
    except (ValueError, TypeError):
        return {}


def warm(tns, max_age_days=CACHE_MAX_AGE_DAYS, limit=None):
    """
    Looks up every number in `tns` with no fresh cache row. Returns
    (looked_up, failed, skipped).

    BILLED per number actually reached, so `limit` caps a single run no matter
    how many numbers were passed in -- anything past the cap is picked up by
    the next one, the same bound backfillLrn() puts on BulkVS dips.

    Caller order is preserved through the dedupe, so a caller that passes its
    most important numbers first gets them warmed first when `limit` bites --
    warmDidReputation() relies on exactly that to prioritise the spam list over
    the candidate panel.
    """
    if not configured():
        return 0, 0, 0

    keys = list(dict.fromkeys(k for k in (normalize_tn(t) for t in tns) if k))
    # an allowlisted number is one an operator cleared: never buy it again
    # (the allowlist table may not exist on a host without the reputation views)
    allowed = allowlisted(keys)
    keys = [k for k in keys if k not in allowed]
    fresh = set()
    if keys:
        with connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT orig_tn FROM dsip_did_reputation_cache "
                    "WHERE orig_tn IN %(tns)s AND looked_up_at >= NOW() - INTERVAL %(max_age_days)s DAY",
                    {'tns': tuple(keys), 'max_age_days': max_age_days},
                )
                fresh = {r['orig_tn'] for r in cur.fetchall()}

    pending = [k for k in keys if k not in fresh]
    if limit is not None:
        pending = pending[:limit]

    looked_up = failed = 0
    for orig_tn in pending:
        row = lookup(orig_tn, max_age_days=max_age_days)
        if row is None:
            continue
        # refresh_error: a stale row whose re-read failed comes back as the old
        # reading with lookup_error empty -- still a failure, not a lookup
        if row.get('lookup_error') or row.get('refresh_error'):
            failed += 1
            # A bad key or an empty account fails identically for every number,
            # so continuing would make one pointless request per number on the
            # list. Stop at the first; the next run picks this up once the
            # account is fixed, having written nothing in the meantime.
            if row.get('global_error'):
                break
        else:
            looked_up += 1

    return looked_up, failed, len(pending) - looked_up - failed



# --- real-time enforcement feed --------------------------------------------
# Kamailio blocks DNO and spam caller IDs at call time (route[DID_REPUTATION_CHECK]
# in stir-shaken.cfg) from htables loaded off views of this cache, and uses the
# Hiya name ahead of a CNAM dip. It can't dip CallerAPI itself without stalling
# a SIP worker, so this job looks up every new inbound caller within a minute or
# two of its first call, then reloads those htables. The first call from a
# never-seen number is therefore not blocked; every later one is.
INBOUND_WINDOW_MINUTES = 15
INBOUND_PER_RUN = 1000000000   # no per-run cap; the monthly budget and daily soft max still apply
# The budget is monthly (a metered plan sells credits per month). The daily soft
# max only keeps one bad day (a traffic spike or a scan of random numbers) from
# burning the month: by default 3x an even daily share. The default is
# effectively no cap, the same as gui/settings.py, so a host whose settings.py
# predates the setting is not held to an old plan's allowance; set
# DID_REPUTATION_MONTHLY_BUDGET on a metered account.
MONTHLY_BUDGET_DEFAULT = 1000000000   # DID_REPUTATION_MONTHLY_BUDGET in settings.py
DAILY_SOFT_MAX_FACTOR = 3
DID_REPUTATION_HTABLES = ('didrep', 'didname', 'didrepallow')


def reload_htables():
    """Reload every Kamailio htable fed by the reputation cache, each on its
    own so one failure cannot skip the rest. Returns True if all reloaded."""
    ok = True
    try:
        from .htable_reload import reload_htable
    except Exception as ex:
        sys.stderr.write(f'did_reputation: htable reload unavailable: {ex}\n')
        return False
    for name in DID_REPUTATION_HTABLES:
        try:
            reload_htable(name)
        except Exception as ex:
            ok = False
            sys.stderr.write(f'did_reputation: reload of htable {name} failed: {ex}\n')
    return ok


def _days_in_month(now=None):
    now = now or datetime.now()
    nxt = datetime(now.year + (now.month == 12), now.month % 12 + 1, 1)
    return (nxt - datetime(now.year, now.month, 1)).days


def monthly_budget():
    try:
        return max(0, int(getattr(settings, 'DID_REPUTATION_MONTHLY_BUDGET', MONTHLY_BUDGET_DEFAULT)))
    except (TypeError, ValueError):
        return MONTHLY_BUDGET_DEFAULT


def daily_soft_max(now=None):
    """Most lookups one day may spend: DID_REPUTATION_DAILY_SOFT_MAX, else
    3x the even daily share of this month's budget."""
    configured_max = getattr(settings, 'DID_REPUTATION_DAILY_SOFT_MAX', None)
    if configured_max is not None:
        try:
            return max(0, int(configured_max))
        except (TypeError, ValueError):
            pass
    return int(monthly_budget() / _days_in_month(now) * DAILY_SOFT_MAX_FACTOR)


def _count_since(cur, since_sql):
    # looked_up_at is compared bare against a constant so its index can be used
    cur.execute("SELECT COUNT(*) AS n FROM dsip_did_reputation_cache "
                "WHERE looked_up_at >= " + since_sql)
    return int(cur.fetchone()['n'])


def lookups_today():
    """Rows read from CallerAPI since midnight (a number re-read twice in one
    day counts once, so this can only undercount by re-reads, which warm()
    never does inside the cache's freshness window)."""
    with connection() as conn:
        with conn.cursor() as cur:
            return _count_since(cur, "CURDATE()")


def lookups_this_month():
    """Credits spent since the 1st of the current month."""
    with connection() as conn:
        with conn.cursor() as cur:
            return _count_since(cur, "DATE_FORMAT(CURDATE(), '%Y-%m-01')")


def run_allowance(per_run):
    """How many lookups one automated run may spend: the per-run cap, what is
    left of the monthly budget, and what is left of today's soft max."""
    remaining = monthly_budget() - lookups_this_month()
    headroom = daily_soft_max() - lookups_today()
    return max(0, min(int(per_run), remaining, headroom)), max(0, remaining)


def allowlisted(keys):
    """The subset of `keys` on the operator allowlist (dsip_did_reputation_allow)."""
    keys = list(keys)
    if not keys:
        return set()
    try:
        with connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT orig_tn FROM dsip_did_reputation_allow WHERE orig_tn IN %(tns)s",
                            {'tns': tuple(keys)})
                return {r['orig_tn'] for r in cur.fetchall()}
    except Exception as ex:
        # table not created yet: nothing is allowlisted
        sys.stderr.write(f'did_reputation: allowlist unavailable: {ex}\n')
        return set()


def recent_inbound_callers(minutes=INBOUND_WINDOW_MINUTES):
    """Caller IDs of inbound INVITEs in the last `minutes`, newest first --
    answered calls (acc) and unanswered ones (missed_calls: ring-no-answer,
    cancelled, rejected), since a robocall is mostly the latter. Both filter on
    a bare time column so idx_didrep_recent (kamailio/defaults/
    dsip_did_reputation_views.sql) can range-scan."""
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT src_user, MAX(t) AS t FROM ("
                "SELECT src_user, time AS t FROM acc "
                "WHERE method = 'INVITE' AND calltype = 'inbound' "
                "AND time >= NOW() - INTERVAL %(m)s MINUTE "
                "UNION ALL "
                "SELECT src_user, time AS t FROM missed_calls "
                "WHERE method = 'INVITE' AND calltype = 'inbound' "
                "AND time >= NOW() - INTERVAL %(m)s MINUTE"
                ") u GROUP BY src_user ORDER BY t DESC",
                {'m': int(minutes)},
            )
            rows = cur.fetchall()
    return [k for k in (normalize_tn(r['src_user']) for r in rows) if k]


def warm_inbound(minutes=INBOUND_WINDOW_MINUTES, per_run=INBOUND_PER_RUN):
    """Look up new inbound callers within the monthly budget.
    Returns (looked_up, failed, skipped, month_budget_left_before_run)."""
    if not configured():
        return 0, 0, 0, 0
    allowance, remaining = run_allowance(per_run)
    if allowance == 0:
        return 0, 0, 0, remaining
    looked_up, failed, skipped = warm(recent_inbound_callers(minutes), limit=allowance)
    return looked_up, failed, skipped, remaining


# --- real-time lookup (first call from a never-seen number) ----------------
# Kamailio suspends the call and asks the local lookup service (gui/didrep_service.py,
# a threaded loopback server -- NOT the single-threaded GUI) -- never CallerAPI
# directly, so the key, the risk/DNO logic, the cache row and the monthly budget
# all stay here.
REALTIME_TIMEOUT_DEFAULT = 3.0   # DID_REPUTATION_REALTIME_TIMEOUT in settings.py

# Hiya's category and reputation labels are not names. Must match the NOT IN
# list of dsip_did_name_h (kamailio/defaults/dsip_did_reputation_views.sql).
NON_NAME_LABELS = (
    'no name available', 'business line', 'personal line', 'call center',
    'unknown', 'unknown caller', 'wireless caller', 'unavailable', 'private',
    'private number', 'anonymous', 'restricted', 'out of area', 'toll free',
    'toll-free', 'scam likely', 'potential spam', 'spam risk', 'spam',
    'telemarketer', 'fraud', 'robocall', 'suspected spam', 'unidentified',
    'not available', 'blocked',
)


def safe_name(display_name):
    """Hiya's display name as dsip_did_name_h would publish it: restricted to
    a charset safe for a SIP From header, truncated, and empty (not a name)
    for category labels."""
    raw = (display_name or '').strip().lower()
    if not raw or raw in NON_NAME_LABELS:
        return ''
    return re.sub(r"[^A-Za-z0-9 .,&'-]", '', display_name).strip()[:32].strip()


# Per-number locks with a reference count: a lock is dropped only once nobody
# holds or waits on it (clearing a shared dict would orphan a held lock and let
# a second thread lock the same number again).
_locks = {}
_locks_mutex = threading.Lock()


@contextmanager
def _key_lock(key):
    with _locks_mutex:
        entry = _locks.setdefault(key, [threading.Lock(), 0])
        entry[1] += 1
    try:
        with entry[0]:
            yield
    finally:
        with _locks_mutex:
            entry[1] -= 1
            if entry[1] == 0:
                _locks.pop(key, None)


def realtime_timeout():
    try:
        return max(0.5, float(getattr(settings, 'DID_REPUTATION_REALTIME_TIMEOUT', REALTIME_TIMEOUT_DEFAULT)))
    except (TypeError, ValueError):
        return REALTIME_TIMEOUT_DEFAULT


def _usable(row):
    """A row that is a real, current reading: not a failure, and not a stale row
    a failed refresh handed back."""
    return bool(row) and not row.get('lookup_error') and not row.get('refresh_error')


def _verdict(row):
    if not _usable(row):
        return 'unknown'
    if row.get('dno_listed'):
        return 'dno'
    if row.get('risk') == RISK_SPAM:
        return 'spam'
    return 'clean'


def realtime_lookup(tn):
    """
    The answer for one call in progress: {verdict: dno|spam|clean|unknown,
    name, allowlisted, from_cache} (the flags as 0/1 so Kamailio's jansson
    renders them as plain numbers). Raises ValueError for a non-NANP number.

    A fresh cache row (inside CACHE_MAX_AGE_DAYS, the same window the htable
    views use) is answered with no network. An allowlisted number is never
    looked up. Otherwise one CallerAPI lookup with the short realtime timeout,
    unless the monthly budget (or the daily soft max) is spent, in which case
    this answers from cache only. A timeout or any transport failure is
    reported as `unknown` and not cached; so is a failed refresh of an expired
    row (its old verdict is past the freshness window the views enforce).
    """
    key = normalize_tn(tn)
    if key is None:
        raise ValueError('not a NANP number')

    # one lookup per number at a time: a burst of first calls from the same new
    # number would otherwise each buy it before the first row lands
    with _key_lock(key):
        # every read the decision needs, on one connection (call-setup latency)
        with connection() as conn:
            with conn.cursor() as cur:
                allowed = False
                try:
                    cur.execute("SELECT orig_tn FROM dsip_did_reputation_allow WHERE orig_tn = %(k)s",
                                {'k': key})
                    allowed = cur.fetchone() is not None
                except Exception as ex:
                    # allowlist table not created yet: nothing is allowlisted
                    sys.stderr.write(f'did_reputation: allowlist unavailable: {ex}\n')
                cur.execute(GET_CACHED_SQL, {'orig_tn': key, 'max_age_days': CACHE_MAX_AGE_DAYS})
                cached = cur.fetchone()
                spend_ok = False
                if cached is None and not allowed and configured():
                    remaining = monthly_budget() - _count_since(cur, "DATE_FORMAT(CURDATE(), '%Y-%m-01')")
                    headroom = daily_soft_max() - _count_since(cur, "CURDATE()")
                    spend_ok = min(remaining, headroom) > 0

        row, from_cache = cached, True
        if spend_ok:
            row = lookup(key, timeout=realtime_timeout(), persist_errors=False)
            from_cache = False
    return {
        'verdict': _verdict(row),
        'name': safe_name(row.get('hiya_display_name')) if _usable(row) else '',
        'allowlisted': int(allowed),
        'from_cache': int(from_cache),
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_look = sub.add_parser('lookup', help='Look up one caller ID (BILLED unless cached)')
    p_look.add_argument('tn')
    p_look.add_argument('--force', action='store_true', help='ignore the cache and re-buy the lookup')
    p_look.add_argument('--hlr', action='store_true', help='include RouteAI HLR carrier data')
    p_look.add_argument('--json', action='store_true', help='print the raw cached payload')

    p_cache = sub.add_parser('cached', help='Show the cached row only, never dips')
    p_cache.add_argument('tn')

    p_hist = sub.add_parser('history', help='Show full lookup history for one number, never dips')
    p_hist.add_argument('tn')
    p_hist.add_argument('--limit', type=int, default=50, help='max rows to display')

    args = parser.parse_args()

    if args.cmd == 'history':
        rows = get_history(args.tn, limit=args.limit)
        if not rows:
            print(f'{args.tn}: no history recorded')
            raise SystemExit(1)
        for r in rows:
            if r['lookup_error']:
                print(f"{r['looked_up_at']}  ERROR     {r['lookup_error']}")
            else:
                hiya_info = f"{r['hiya_reputation_level'] or '-'} ({r['hiya_display_name'] or 'no name'})"
                flags = []
                if r['dno_listed']: flags.append('DNO')
                if r['youmail_listed']: flags.append('YouMail')
                if r['ba_listed']: flags.append('BA:' + (r['ba_codes'] or 'listed'))
                if r['callerapi_complaints']: flags.append(f"{r['callerapi_complaints']} complaints")
                extra = ('  [' + ', '.join(flags) + ']') if flags else ''
                print(f"{r['looked_up_at']}  {r['risk'].upper():8s}  Hiya={hiya_info}{extra}")
        raise SystemExit(0)
    elif args.cmd == 'cached':
        row = get_cached(args.tn)
        if row is None:
            print(f'{args.tn}: nothing cached')
            raise SystemExit(1)
    else:
        if not configured():
            print('CALLERAPI_API_KEY is not set in settings.py -- nothing to look up with',
                  file=sys.stderr)
            raise SystemExit(2)
        row = lookup(args.tn, force=args.force, hlr=args.hlr)
        if row is None:
            print(f'ERROR: {args.tn!r} is not a NANP number', file=sys.stderr)
            raise SystemExit(2)
        if args.json:
            print(json.dumps(parsed_payload(row), indent=2))
            raise SystemExit(0)

    if row['lookup_error']:
        print(f"{row['orig_tn']}: lookup FAILED -- {row['lookup_error']}")
        print('  (nothing else in this row means anything)')
        raise SystemExit(1)

    print(f"{row['orig_tn']}: {row['risk'].upper()}   (looked up {row['looked_up_at']})")
    if row['dno_listed']:
        print(f"  DNO           listed ({row['dno_type'] or 'type unknown'}) "
              f"-- this number should never originate a call")
    if row['hiya_display_name'] or row['hiya_reputation_level']:
        print(f"  Hiya          {row['hiya_display_name'] or '(no name)'} "
              f"[{row['hiya_reputation_level'] or 'no level'}]"
              f"{'  icon=' + row['hiya_profile_icon'] if row['hiya_profile_icon'] else ''}")
        if row['hiya_line_type'] or row['hiya_location']:
            print(f"                {row['hiya_line_type']}{'  ' + row['hiya_location'] if row['hiya_location'] else ''}")
    print(f"  Complaints    {row['callerapi_complaints']}"
          f"{'  last ' + str(row['callerapi_last_complaint']) if row['callerapi_last_complaint'] else ''}")
    print(f"  YouMail       {'listed' if row['youmail_listed'] else 'not provided by CallerAPI'}")
    print(f"  Blacklist All {'listed: ' + row['ba_codes'] if row['ba_listed'] else 'not provided by CallerAPI'}")
