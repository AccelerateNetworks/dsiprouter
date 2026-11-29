"""
The two-tier, attestation-aware caller-ID spam list, and the only intended write
path to dsip_tn_spam_list -- same role caller_block.py plays for
ocn_caller_blocklist.

WHY THIS EXISTS ALONGSIDE tnblock
---------------------------------
ocn_caller_blocklist/tnblock rejects a caller ID with 603 regardless of how the
call arrived. That is the right tool once a caller is known-bad, but it throws
away the one lever that measurably works here: a 503 on the tandem path makes
Onvoy route-advance, and the caller often comes back properly signed. Measured
2026-09-03 across 28 rejected caller IDs, 13 returned with a real A/B signature
within seconds. So this list makes the verdict depend on HOW the call arrived:

  potential  Allowed only if better than a tandem gateway attestation --
             attestation A or B, or signed by an OCN other than the tandem.
             Signed C by the tandem -> 503, pushing the caller to a signed path.

  confirmed  Not wanted.
               * signed by anyone other than the tandem -> 603 Network Blocked.
                 We know who vouched for it; a hard decline ends the retries.
               * signed by the tandem -> 503 route-advance, NOT 603. A 603 while
                 the call is still anonymous just ends it; the 503 makes Onvoy
                 try another path, and if that one is signed by someone else the
                 first branch hard-blocks it. Identify first, then decline.

Promotion potential -> confirmed is deliberately a human step: 'potential' is a
hypothesis, 'confirmed' hard-declines calls.

Both tiers share one htable ("tnspam") whose VALUE is the tier, so
route[TN_SPAM_CHECK] branches straight off the lookup.

ingest_events() drains the structured TNSPAM lines the route logs into
dsip_tn_spam_event, mirroring how ingest_shaken_log.py handles OCNCAP -- see
that module for why a route logs rather than writing SQL inline.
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
from datetime import datetime

from .db import connection
from .htable_reload import reload_htable
from .lrn import normalize_tn

KAMAILIO_LOG = '/var/log/kamailio.log'
TIERS = ('potential', 'confirmed')

UPSERT_SQL = """
    INSERT INTO dsip_tn_spam_list (orig_tn, tier, reason, added_by)
    VALUES (%(orig_tn)s, %(tier)s, %(reason)s, %(added_by)s)
    ON DUPLICATE KEY UPDATE tier = VALUES(tier), reason = VALUES(reason),
                            added_by = VALUES(added_by)
"""

DELETE_SQL = "DELETE FROM dsip_tn_spam_list WHERE orig_tn = %(orig_tn)s"

# dr is the CallerAPI reputation cache -- read-only here and joined, never
# dipped, because this query renders a page (see did_reputation.py on cost).
# A NULL dr.risk therefore means "not looked up yet", which the template must
# show as its own state rather than folding into "clean".
LIST_SQL = """
    SELECT s.orig_tn, s.tier, s.reason, s.added_by, s.added_at,
           lc.lec_name, lc.lec_type, lc.spid,
           dr.risk AS rep_risk, dr.hiya_display_name AS rep_hiya_name,
           dr.hiya_reputation_level AS rep_hiya_level, dr.dno_listed AS rep_dno,
           dr.youmail_listed AS rep_youmail, dr.ba_listed AS rep_ba,
           dr.callerapi_complaints AS rep_complaints, dr.looked_up_at AS rep_at,
           dr.lookup_error AS rep_error,
           (SELECT COUNT(*) FROM dsip_tn_spam_event e WHERE e.orig_tn = s.orig_tn) AS events
    FROM dsip_tn_spam_list s
    LEFT JOIN dsip_lrn_cache lc ON lc.orig_tn = s.orig_tn
    LEFT JOIN dsip_did_reputation_cache dr ON dr.orig_tn = s.orig_tn
    ORDER BY FIELD(s.tier,'confirmed','potential'), s.added_at DESC
"""

INSERT_EVENT_SQL = """
    INSERT IGNORE INTO dsip_tn_spam_event
        (callid, orig_tn, tier, action, attest, signer_ocn, event_time)
    VALUES (%(callid)s, %(orig_tn)s, %(tier)s, %(action)s, %(attest)s, %(signer_ocn)s, %(event_time)s)
"""

EVENTS_SQL = """
    SELECT orig_tn, tier, action, attest, signer_ocn, COUNT(*) n,
           MIN(event_time) first_seen, MAX(event_time) last_seen
    FROM dsip_tn_spam_event
    WHERE event_time >= NOW() - INTERVAL %(hours)s HOUR
    GROUP BY orig_tn, tier, action, attest, signer_ocn
    ORDER BY n DESC
    LIMIT %(limit)s
"""

# route[TN_SPAM_CHECK] emits: TNSPAM {"callid":..,"orig_tn":..,"tier":..,"action":..,"attest":..,"signer":..}
TNSPAM_RE = re.compile(r'TNSPAM (\{.*?\})')
TS_RE = re.compile(r'^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})')


def _reload():
    try:
        return reload_htable('tnspam')
    except Exception as ex:
        raise RuntimeError(f"dsip_tn_spam_list row written but htable reload failed: {ex}")


def _add_row(tn, tier, reason, added_by):
    """
    Writes the row only. Returns the normalized TN. Raises ValueError on a TN
    that isn't NANP or an unknown tier -- the htable key must match what
    route[TN_SPAM_CHECK] normalizes to, or the entry silently never matches.
    """
    key = normalize_tn(tn)
    if key is None:
        raise ValueError(f'{tn!r} is not a NANP number; the route would never match it')
    if tier not in TIERS:
        raise ValueError(f'tier must be one of {TIERS}')
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(UPSERT_SQL, {'orig_tn': key, 'tier': tier,
                                     'reason': reason, 'added_by': added_by})
    return key


def _delete_row(tn):
    """Deletes the row only. Returns the normalized TN."""
    key = normalize_tn(tn)
    if key is None:
        raise ValueError(f'{tn!r} is not a NANP number')
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(DELETE_SQL, {'orig_tn': key})
    return key


def add(tn, tier, reason, added_by):
    """Adds or re-tiers one caller ID and pushes it live. Raises if the reload fails."""
    key = _add_row(tn, tier, reason, added_by)
    _reload()
    return key


def remove(tn):
    """Removes one caller ID and pushes the change live. Raises if the reload fails."""
    key = _delete_row(tn)
    _reload()
    return key


def list_entries():
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(LIST_SQL)
            return cur.fetchall()


CANDIDATES_SQL = """
    SELECT s.orig_tn,
           COUNT(DISTINCT s.callid)                                       AS legs,
           SUM(cd.is_missed = 0)                                         AS answered,
           AVG(CASE WHEN cd.is_missed = 0 THEN cd.duration END)           AS avg_duration,
           SUM(CASE WHEN cd.is_missed = 0 THEN cd.duration <= 10 END)     AS short_calls,
           COUNT(DISTINCT cd.dst_username)                               AS dests,
           COALESCE(MAX(b.best_rank), 0)                                 AS best_rank,
           MAX(lc.lec_name)                                              AS lec_name,
           MAX(lc.lec_type)                                              AS lec_type,
           MAX(lc.spid)                                                  AS spid,
           MAX(dr.risk)                                                  AS rep_risk,
           MAX(dr.hiya_display_name)                                     AS rep_hiya_name,
           MAX(dr.hiya_reputation_level)                                 AS rep_hiya_level,
           MAX(dr.dno_listed)                                            AS rep_dno,
           MAX(dr.youmail_listed)                                        AS rep_youmail,
           MAX(dr.ba_listed)                                             AS rep_ba,
           MAX(dr.callerapi_complaints)                                  AS rep_complaints,
           MAX(dr.looked_up_at)                                          AS rep_at,
           MAX(dr.lookup_error)                                          AS rep_error,
           MAX(s.created)                                                AS last_seen
    FROM dsip_shaken_log s
    LEFT JOIN ocn_dedup_cdrs_full cd ON cd.sip_call_id = s.callid
    LEFT JOIN dsip_tn_attest_cache b ON b.orig_tn = s.orig_tn
    LEFT JOIN dsip_lrn_cache lc
           ON lc.orig_tn = CONCAT('1', RIGHT(REGEXP_REPLACE(s.orig_tn,'[^0-9]',''),10))
    LEFT JOIN dsip_tn_spam_list sl
           ON sl.orig_tn = CONCAT('1', RIGHT(REGEXP_REPLACE(s.orig_tn,'[^0-9]',''),10))
    -- reputation is displayed alongside each candidate but is deliberately NOT
    -- part of the WHERE/HAVING: it is third-party opinion, and letting it widen
    -- the candidate set would put numbers here on someone else's say-so rather
    -- than on behaviour we observed. It corroborates, it does not qualify.
    LEFT JOIN dsip_did_reputation_cache dr
           ON dr.orig_tn = CONCAT('1', RIGHT(REGEXP_REPLACE(s.orig_tn,'[^0-9]',''),10))
    LEFT JOIN dsip_lrn_spid_blocklist nb
           ON nb.spid = lc.spid AND nb.never_block = 1
    WHERE s.ocn_code = %(tandem_ocn)s
      AND s.attest = 'C'
      AND s.created >= NOW() - INTERVAL %(hours)s HOUR
      AND s.orig_tn REGEXP '^1?[0-9]{10}$'
      AND sl.orig_tn IS NULL
      AND nb.spid IS NULL
      AND COALESCE(lc.lec_type, '') NOT IN ('WIRELESS', 'PCS', 'ILEC', 'RBOC')
    GROUP BY s.orig_tn
    HAVING best_rank = 0
       AND legs >= %(min_legs)s
       AND (
             (answered >= 1 AND avg_duration IS NOT NULL AND avg_duration <= %(max_avg)s)
             OR (answered = 0 AND legs >= %(silent_legs)s)
           )
    ORDER BY legs DESC
    LIMIT %(limit)s
"""


def candidates(hours=24 * 7, min_legs=5, max_avg=20, silent_legs=25, tandem_ocn='224C', limit=50):
    """
    Callers worth considering for the list, and not already on it.

    Deliberately narrow: a candidate list that is mostly noise gets ignored, and
    worse, a wrong entry here becomes a blocked call. Every condition below
    earns its place from the 2026-09-03 analysis.

    Required:
      * signed C by the tandem -- the only population these rules can act on;
      * never proven at attestation A or B (best_rank = 0). This is the
        condition that keeps real callers off the list: those that upgrade when
        503'd either already had a signature or promptly earned one.

    Plus POSITIVE evidence of bad behaviour, one of:
      * answered calls with a very short average (<= max_avg seconds). The
        callers that kept retrying without ever upgrading ran 9-16s; the
        legitimate ones ran 80-570s.
      * no answered call across a large number of attempts (>= silent_legs).
        This threshold was calibrated on 2026-09-03 against ocn_dedup_cdrs
        alone, when only 16.8% of 224C/C legs had a matching CDR at all, so
        "never answered" was usually just missing data -- evidence ONLY at
        volume, where the silence stops being explainable by that gap (at a
        16.8% match rate, 25 legs with zero matches lands around p=0.01).
        cd now comes from ocn_dedup_cdrs_full (2026-09-09), which also
        carries missed_calls -- calls 503'd by our own fraud rules or
        cancelled before answer -- so "answered" here means cd.is_missed = 0
        specifically (a real completed dialog), not just any match. Manually
        auditing this week's full 224C/C population found zero cases of an
        actually-answered (200 OK) call missing its CDR, so the match-rate
        gap this threshold was hedging against is now mostly closed --
        25 is still the number in use, but it was chosen for a noisier
        signal than the one this query produces today and may be worth
        revisiting downward now that "no CDR" reliably means "not answered"
        rather than "unknown."

    Excluded outright:
      * WIRELESS / PCS / ILEC / RBOC caller IDs. A mobile or landline subscriber
        calling repeatedly without being answered is ordinary life, and the
        first version of this query ranked Verizon Wireless and Telus
        subscribers at the top purely on the missing-CDR artifact above.
      * any caller whose carrier carries a never_block rail (Onvoy, Verizon
        Wireless, Teleport, MCImetro) -- those carriers transit traffic from
        carriers that never sign, so a C attestation is expected, not suspect.

    min_legs drops the long tail of callers with one short answered call out of
    two or three attempts -- far too thin to act on, and it swamped the rows that
    matter when the threshold was absent.

    Nothing here writes to the list; judgement is still required, since a call
    can be short for innocent reasons.
    """
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(CANDIDATES_SQL, {'hours': hours, 'silent_legs': silent_legs,
                                         'min_legs': min_legs, 'max_avg': max_avg,
                                         'tandem_ocn': tandem_ocn, 'limit': limit})
            return cur.fetchall()


# Who has signed for each caller ID, straight out of the capture log.
#
# Deliberately unwindowed. Everywhere else in this module a window is about
# bounding cost or noise; here it would change the answer to the question being
# asked. A caller ID sits on the spam list precisely because of what it did --
# often weeks ago -- and "which OCN vouched for that traffic" does not expire.
# The 30-day window the signer drill-down uses for an unfiltered signer query
# would have shown nothing at all for most of the current list.
#
# carrier is a label only: the curated ocn_registry name if we have one, else the
# Subject Organization decoded from the signing cert (cache-only, never fetched
# on a render path -- same rule cert_spc.get_cached_subject_name() follows).
SIGNERS_SQL = """
    SELECT CONCAT('1', RIGHT(REGEXP_REPLACE(s.orig_tn,'[^0-9]',''),10)) AS key_tn,
           s.ocn_code, s.x5u,
           GROUP_CONCAT(DISTINCT s.attest ORDER BY s.attest SEPARATOR '')  AS attests,
           COUNT(DISTINCT s.callid)                                        AS legs,
           COUNT(DISTINCT cd.sip_call_id)                                  AS cdr_legs,
           MIN(s.created)                                                  AS first_seen,
           MAX(s.created)                                                  AS last_seen,
           COALESCE(NULLIF(reg.carrier_name,''), NULLIF(cache.subject_name,''), '') AS carrier
    FROM dsip_shaken_log s
    -- the signer drill-down INNER JOINs the CDR table, so legs with no matching
    -- CDR are invisible there. Count them here so the UI can tell the difference
    -- between "no captures" and "captures we hold no call detail for", and avoid
    -- linking to a page that would render empty and imply nothing ever happened.
    LEFT JOIN ocn_dedup_cdrs_full cd    ON cd.sip_call_id = s.callid
    LEFT JOIN ocn_registry reg          ON reg.ocn_code = s.ocn_code
    LEFT JOIN dsip_cert_spc_cache cache ON cache.x5u = s.x5u
    WHERE CONCAT('1', RIGHT(REGEXP_REPLACE(s.orig_tn,'[^0-9]',''),10)) IN %(tns)s
    GROUP BY key_tn, s.ocn_code, s.x5u, carrier
    ORDER BY legs DESC
"""


def signers_for_many(tns):
    """
    Bulk, read-only: {orig_tn: [signer, ...]}, busiest signer first.

    A caller ID absent from the result has no signed capture at all. That is NOT
    the same as "its calls arrived unsigned" -- dsip_shaken_log only ever holds
    calls that carried an Identity header, so a number that simply has not called
    during the capture history looks identical here. The template says "no signed
    captures" rather than "unsigned" for exactly that reason.
    """
    keys = {k for k in (normalize_tn(t) for t in tns) if k}
    if not keys:
        return {}
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(SIGNERS_SQL, {'tns': tuple(keys)})
            rows = cur.fetchall()

    out = {}
    for r in rows:
        out.setdefault(r.pop('key_tn'), []).append(r)
    return out


def attach_signers(rows):
    """
    Adds a `signers` list to each row of a rendered table, in one query for the
    whole table rather than one per row. Mutates and returns `rows`.
    """
    by_tn = signers_for_many([r['orig_tn'] for r in rows])
    for r in rows:
        r['signers'] = by_tn.get(r['orig_tn'], [])
    return rows


def recent_events(hours=24, limit=200):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(EVENTS_SQL, {'hours': hours, 'limit': limit})
            return cur.fetchall()


def ingest_events(log_path=KAMAILIO_LOG, year=None):
    """
    Drains TNSPAM lines from the kamailio log into dsip_tn_spam_event. Idempotent
    via the UNIQUE key on callid, so re-scanning the whole file is safe and needs
    no high-water mark -- same approach signer_flip.py takes.

    The log carries no year, so it is taken from the file's mtime rather than
    assumed to be now: running this just after midnight against a log whose last
    lines are from December would otherwise stamp them a year in the future.
    """
    if not os.path.exists(log_path):
        return 0
    if year is None:
        year = datetime.fromtimestamp(os.path.getmtime(log_path)).year

    rows = []
    with open(log_path, errors='replace') as f:
        for line in f:
            m = TNSPAM_RE.search(line)
            if not m:
                continue
            try:
                d = json.loads(m.group(1))
            except Exception:
                continue
            t = TS_RE.match(line)
            try:
                when = datetime.strptime(f'{year} {t.group(1)}', '%Y %b %d %H:%M:%S') if t \
                    else datetime.now()
            except ValueError:
                when = datetime.now()
            if not d.get('callid'):
                continue
            rows.append({
                'callid': str(d.get('callid'))[:255],
                'orig_tn': str(d.get('orig_tn', ''))[:16],
                'tier': str(d.get('tier', ''))[:16],
                'action': str(d.get('action', ''))[:16],
                'attest': str(d.get('attest', ''))[:8],
                'signer_ocn': str(d.get('signer', ''))[:16],
                'event_time': when,
            })

    if not rows:
        return 0
    with connection() as conn:
        with conn.cursor() as cur:
            cur.executemany(INSERT_EVENT_SQL, rows)
            return cur.rowcount


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_add = sub.add_parser('add', help='Add a caller ID (default tier: potential)')
    p_add.add_argument('tn')
    p_add.add_argument('--tier', choices=TIERS, default='potential')
    p_add.add_argument('--by', required=True, help='Who authorized this')
    p_add.add_argument('--reason', required=True)

    p_pro = sub.add_parser('promote', help='Move a caller ID to confirmed (hard 603 off-tandem)')
    p_pro.add_argument('tn')
    p_pro.add_argument('--by', required=True)
    p_pro.add_argument('--reason', required=True)

    p_dem = sub.add_parser('demote', help='Move a caller ID back to potential')
    p_dem.add_argument('tn')
    p_dem.add_argument('--by', required=True)
    p_dem.add_argument('--reason', default='demoted')

    p_rm = sub.add_parser('remove', help='Remove a caller ID from the list entirely')
    p_rm.add_argument('tn')

    sub.add_parser('list', help='Show the list with LRN carrier and event counts')

    p_ev = sub.add_parser('events', help='What the list actually did')
    p_ev.add_argument('--hours', type=int, default=24)

    sub.add_parser('ingest', help='Drain TNSPAM log lines into dsip_tn_spam_event')

    args = parser.parse_args()

    # A reload failure is reported, never fatal: the DB row is the durable
    # record and is already written, and the htable simply picks it up on the
    # next reload or kamailio start. This matters most right after deployment,
    # when "No such htable" just means kamailio has not been restarted yet to
    # pick up the tnspam modparam -- exiting non-zero there would wrongly imply
    # the entry had not been saved.
    def _report(action, key, tier=None):
        suffix = f' -> tier={tier}' if tier else ''
        print(f'{key}{suffix}: saved to dsip_tn_spam_list')
        try:
            _reload()
            print('  htable "tnspam" reloaded -- live now')
        except Exception as ex:
            print(f'  NOT live yet: {ex}')
            print('  (the row is saved; it loads on the next kamailio restart or htable reload)')

    if args.cmd in ('add', 'promote', 'demote'):
        tier = {'add': getattr(args, 'tier', 'potential'),
                'promote': 'confirmed', 'demote': 'potential'}[args.cmd]
        try:
            key = _add_row(args.tn, tier, args.reason, args.by)
        except ValueError as ex:
            print(f'ERROR: {ex}', file=sys.stderr)
            raise SystemExit(2)
        _report(args.cmd, key, tier)
    elif args.cmd == 'remove':
        try:
            key = _delete_row(args.tn)
        except ValueError as ex:
            print(f'ERROR: {ex}', file=sys.stderr)
            raise SystemExit(2)
        _report('remove', key)
    elif args.cmd == 'list':
        rows = list_entries()
        conf = sum(1 for r in rows if r['tier'] == 'confirmed')
        print(f"{len(rows)} entr{'y' if len(rows) == 1 else 'ies'} "
              f"({conf} confirmed, {len(rows) - conf} potential)\n")
        print(f"{'CALLER':13}{'TIER':11}{'EVENTS':>7}  {'CARRIER (LRN)':34}REASON")
        for r in rows:
            carrier = f"{r['lec_name'] or 'not dipped'}"
            if r['lec_type']:
                carrier += f" [{r['lec_type']}]"
            print(f"  {r['orig_tn']:13}{r['tier']:11}{r['events']:>7}  {carrier[:34]:34}{r['reason'][:44]}")
    elif args.cmd == 'events':
        rows = recent_events(hours=args.hours)
        if not rows:
            print(f'no spam-list events in the last {args.hours}h')
        else:
            print(f"{'CALLER':13}{'TIER':11}{'ACTION':8}{'ATTEST':8}{'SIGNER':8}{'N':>4}  LAST")
            for r in rows:
                print(f"  {r['orig_tn']:13}{r['tier']:11}{r['action']:8}{r['attest']:8}"
                      f"{r['signer_ocn'] or '-':8}{r['n']:>4}  {r['last_seen']}")
    elif args.cmd == 'ingest':
        print(f'ingested {ingest_events()} event row(s)')
