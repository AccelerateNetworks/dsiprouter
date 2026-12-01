"""
Daily cron entry points, mirroring the existing pattern in
modules/cdr/cron_functions.py:sendCdrReport (ingest/aggregate, then email a
summary via the shared sendEmail() utility).

Two jobs:
  - ingestAndDetect(): pulls new STIR/SHAKEN captures out of the kamailio
    log, resolves any newly-seen signer's OCN via the cert's SPC (enrich.py),
    runs the fraud-pattern detector, logs any caller ID that's been signed
    by more than one OCN across consecutive calls (signer_flip.py), and logs
    any call where the attested calling number doesn't match the number
    actually delivered (tn_mismatch.py). Safe to automate -- it only
    reads/aggregates and fetches certs (the same thing Kamailio's own
    signature verification already does per call), never contacts a carrier.
  - checkEscalationDeadlines(): flips past-deadline escalations to
    READY_TO_BLOCK and emails an internal summary to Trust & Safety. Safe to
    automate for the same reason -- this email goes to internal staff only,
    never to a carrier, and never touches ocn_blocklist itself.
  - refreshRmdCache(): re-downloads the public FCC RMD CSV. Safe to
    automate -- it's a public government dataset, no carrier is contacted.
  - warmDidReputation(): refreshes CallerAPI reputation for exactly the caller
    IDs /ocnfraud/spam renders, so that page can show the column without ever
    dipping. Safe to automate -- it reads a commercial reputation API and
    writes a cache, contacts no carrier, and feeds no enforcement path. It is
    the only automated job here that spends money (1 credit per number), so it
    is bounded twice over: by the page's own contents and by an explicit cap.

ingestAndDetect() also always runs _check_ingestion_staleness(), even if the
pipeline above raised -- confirmed 2026-08-14/15 that a stuck ingestion
pipeline (a logrotate permission regression locked the ingest user out of
reading kamailio.log) produced NO visible error anywhere an operator would
see it (cron has no MTA configured here, so a failing run's traceback just
vanished) and went undetected for over a day, silently blinding every
detection/analytics page on /ocnfraud. This is the backstop for that --
see ingest_shaken_log.py's own docstring for the ingestion-side fix.
"""
import fcntl
import os
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from datetime import datetime, timedelta

from shared import debugException
from util.notifications import sendEmail

from .db import connection
from .htable_reload import reload_htable
from . import attest_cache
from . import cdr_cache
from . import detect
from . import did_reputation
from . import enrich
from . import escalation
from . import ingest_shaken_log
from . import lrn
from . import rmd
from . import signer_flip
from . import tn_mismatch
from . import tn_spam
INTERNAL_ALERT_RECIPIENTS = [a for a in os.environ.get('OCNFRAUD_ALERT_TO', '').split(',') if a]
INTERNAL_ALERT_CC = [a for a in os.environ.get('OCNFRAUD_ALERT_CC', '').split(',') if a]


RAPID_FLIP_GAP_SECONDS = 3600

# see backfillLrn() for why these are bounded. The window matches
# analytics.SIGNER_WINDOW_HOURS (the 30 days /ocnfraud/signer-calls renders) --
# dipping a narrower window than the page shows would leave the older rows
# permanently blank in the LRN column, and dipping a wider one would be paying
# for rows nothing renders.
LRN_BACKFILL_WINDOW_HOURS = 24 * 30
LRN_BACKFILL_MAX_DIPS = 3000
# Confirmed 2026-09-16: a manually-run backfill and the hourly cron tick can
# land in the same minute (both query UNCACHED_TN_SQL before either has
# written anything back, so they pick overlapping candidates and pay for
# the same dip twice), and beyond the wasted spend, contention between
# overlapping runs is the likely explanation for one observed hour
# completing only 34 of its 3000-dip cap. See backfillLrn().
DID_REPUTATION_LOCK_PATH = '/var/lib/dsiprouter/ocnfraud_didrep.lock'
# present while Kamailio's reputation htables are known to be behind the cache
DID_REPUTATION_RELOAD_MARKER = '/var/lib/dsiprouter/ocnfraud_didrep_reload_pending'
LRN_BACKFILL_LOCK_PATH = '/var/lib/dsiprouter/ocnfraud_lrnbackfill.lock'

# Cap on CallerAPI lookups per warmDidReputation() run. Sized against what the
# page actually holds -- the spam list plus at most candidates()' LIMIT of 50 --
# with headroom, so a normal run is nowhere near it. It exists for the abnormal
# case: something makes the candidate query return far more rows than usual, and
# an uncapped job would turn that into a bill before anyone noticed. Anything
# past the cap is picked up on the next run.
DID_REPUTATION_MAX_LOOKUPS = 150

# How long with no new capture before treating ingestion as stalled, and how
# often to re-nag while it stays that way (once, not every 15-minute cron
# tick -- see _check_ingestion_staleness()). 60 minutes was tried first and
# fired a false alarm the very first night (2026-08-17 04:15) -- checked the
# raw kamailio.log directly (not just the DB) across the last several
# rotated logs and found normal overnight lulls in real STIR/SHAKEN traffic
# of up to 229 minutes with no captures at all, nothing wrong. 300 minutes
# gives real margin above that observed worst case while still catching a
# genuinely dead pipeline (the 2026-08-14/15 incident this exists for ran
# undetected for over 24 hours) same-day instead of by accident.
STALENESS_THRESHOLD_MINUTES = 300
STALENESS_REALERT_HOURS = 4
STALENESS_ALERT_STATE_PATH = '/var/lib/dsiprouter/ocnfraud_staleness_alert.state'


def _read_last_staleness_alert():
    try:
        with open(STALENESS_ALERT_STATE_PATH) as f:
            return datetime.fromisoformat(f.read().strip())
    except (FileNotFoundError, ValueError):
        return None


def _write_last_staleness_alert(when):
    os.makedirs(os.path.dirname(STALENESS_ALERT_STATE_PATH), exist_ok=True)
    with open(STALENESS_ALERT_STATE_PATH, 'w') as f:
        f.write(when.isoformat())


def _check_ingestion_staleness():
    """
    Alerts (at most once per STALENESS_REALERT_HOURS, not every cron tick)
    if no STIR/SHAKEN call has been captured in over
    STALENESS_THRESHOLD_MINUTES. Deliberately does not assume WHY -- could
    be ingest_shaken_log.py failing, the cron entry itself removed, kamailio
    not logging, etc. -- the point is just to make a stall visible same-day
    instead of by accident.
    """
    try:
        with connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT MAX(created) AS latest FROM dsip_shaken_log")
                latest = cur.fetchone()['latest']

        now = datetime.now()
        is_stale = latest is None or (now - latest) > timedelta(minutes=STALENESS_THRESHOLD_MINUTES)
        if not is_stale:
            return

        last_alert = _read_last_staleness_alert()
        if last_alert is not None and (now - last_alert) < timedelta(hours=STALENESS_REALERT_HOURS):
            return

        age_desc = "no calls have ever been captured" if latest is None else f"the last capture was at {latest}"
        sendEmail(
            recipients=INTERNAL_ALERT_RECIPIENTS + INTERNAL_ALERT_CC,
            subject="[ocnfraud] STIR/SHAKEN ingestion appears stalled",
            text_body=(
                f"No new signed call has been captured in over {STALENESS_THRESHOLD_MINUTES} minutes -- "
                f"{age_desc}. Every detection/analytics page on /ocnfraud is blind until this is fixed. "
                f"Check: is the ocnfraud cron entry still present, can the dsiprouter user still read "
                f"/var/log/kamailio.log (see the 2026-08-14/15 incident -- a logrotate permission "
                f"regression caused exactly this), and is the DB reachable."
            ),
        )
        _write_last_staleness_alert(now)
    except Exception as ex:
        debugException(ex)


def ingestAndDetect():
    try:
        ingested = ingest_shaken_log.run()
        # rebuild the materialized ocn_dedup_cdrs_full before anything below
        # reads it, so detection sees the calls just ingested (cdr_cache.py)
        try:
            cdr_cache.refresh()
        except Exception as ex:
            debugException(ex)
        resolved, attempted = enrich.backfill_unresolved_ocns()
        subject_names_fetched = enrich.backfill_subject_names()
        result = detect.run()
        new_flips = signer_flip.detect_flips()
        attest_cache_updated = attest_cache.refresh()
        # drain route[TN_SPAM_CHECK]'s structured TNSPAM log lines into
        # dsip_tn_spam_event. Idempotent via the UNIQUE key on callid, so it
        # re-scans the whole file each tick with no high-water mark, exactly like
        # signer_flip.detect_flips() above.
        tn_spam.ingest_events()

        if new_flips:
            rapid = [
                row for row in signer_flip.list_flips(limit=new_flips)
                if row['gap_seconds'] <= RAPID_FLIP_GAP_SECONDS
            ]
            if rapid:
                lines = [
                    f"{row['orig_tn']}: {row['from_ocn_code'] or row['from_x5u']} -> "
                    f"{row['to_ocn_code'] or row['to_x5u']} (gap {row['gap_seconds']}s, at {row['to_call_time']})"
                    for row in rapid
                ]
                sendEmail(
                    recipients=INTERNAL_ALERT_RECIPIENTS + INTERNAL_ALERT_CC,
                    subject=f"[ocnfraud] {len(rapid)} caller ID(s) rapidly re-signed by a different OCN",
                    text_body=(
                        "The following caller IDs were signed by a different OCN/cert within an hour "
                        "of their previous call -- a strong caller-ID reuse/spoofing signal, distinct "
                        "from any single signer's aggregate stats:\n\n" + "\n".join(lines)
                    ),
                )

        if result['review']:
            lines = [
                f"{row['ocn_code'] or row['x5u']}: {row['call_count']} calls, "
                f"{row['short_rate']:.0%} short-duration, {row['bc_attest_rate']:.0%} B/C attested"
                for row in result['review']
            ]
            sendEmail(
                recipients=INTERNAL_ALERT_RECIPIENTS + INTERNAL_ALERT_CC,
                subject=f"[ocnfraud] {len(result['review'])} new signer(s) match the fraud signature",
                text_body=(
                    "The following signers (an OCN not yet in ocn_registry, or a cert URL that "
                    "hasn't been mapped to an OCN at all) match the short-duration fraud signature "
                    "over the last detection window. Confirm manually before adding to ocn_registry "
                    "/ drafting an escalation:\n\n" + "\n".join(lines)
                ),
            )

        new_mismatches = tn_mismatch.detect_mismatches()
        if new_mismatches:
            lines = [
                f"{row['ocn_code']}: attested {row['attested_tn']} but delivered {row['actual_tn']} "
                f"-> {row['dest_tn']} at {row['call_start_time']}"
                for row in tn_mismatch.list_mismatches(limit=new_mismatches)
            ]
            sendEmail(
                recipients=INTERNAL_ALERT_RECIPIENTS + INTERNAL_ALERT_CC,
                subject=f"[ocnfraud] {len(lines)} call(s) with attested/actual caller ID mismatch",
                text_body=(
                    "The following calls' attested (signed) calling number does not match the number "
                    "actually delivered -- direct evidence the attestation doesn't describe the real "
                    "call, regardless of how the signer's aggregate stats look:\n\n" + "\n".join(lines)
                ),
            )

        return {'ingested': ingested, 'ocns_resolved': resolved, 'ocns_attempted': attempted,
                'subject_names_fetched': subject_names_fetched,
                'new_signer_flips': new_flips, 'new_tn_mismatches': new_mismatches,
                'attest_cache_updated': attest_cache_updated, **result}
    except Exception as ex:
        debugException(ex)
    finally:
        # runs even if the pipeline above raised -- that's the whole point,
        # see module docstring
        _check_ingestion_staleness()


# Refreshes the reputation cache the /ocnfraud/spam Reputation column reads.
# Run it from cron as:
#   /opt/dsiprouter/gui/dsiprouter_cron.py ocnfraud didreputation
#
# Warms ONLY the numbers that page displays -- the spam list itself, plus the
# current candidates. Deliberately not every caller ID in dsip_shaken_log: that
# is thousands of numbers, at a credit each, to populate a column nobody is
# looking at. The set this warms is the set an operator is actually reading.
def _reload_didrep_htables(looked_up):
    """Reload the reputation htables after new lookups, or after an earlier
    reload failed. Each table is reloaded on its own; the marker file records a
    failure so the next run retries even if it learns nothing new (the rows are
    already persisted, so nothing else would trigger the retry)."""
    pending = os.path.exists(DID_REPUTATION_RELOAD_MARKER)
    if not looked_up and not pending:
        return True
    try:
        os.makedirs(os.path.dirname(DID_REPUTATION_RELOAD_MARKER), exist_ok=True)
        open(DID_REPUTATION_RELOAD_MARKER, 'a').close()
    except OSError as ex:
        debugException(ex)
    ok = True
    for name in did_reputation.DID_REPUTATION_HTABLES:
        try:
            reload_htable(name)
        except Exception as ex:
            ok = False
            debugException(ex)
    if ok:
        try:
            os.remove(DID_REPUTATION_RELOAD_MARKER)
        except OSError:
            pass
    return ok


def _locked_didrep(fn):
    """Run fn() under a non-blocking exclusive lock shared by both reputation
    warmers: overlapping runs would read the same budget and buy the same
    numbers twice. Returns None if another run holds it."""
    os.makedirs(os.path.dirname(DID_REPUTATION_LOCK_PATH), exist_ok=True)
    lock_file = open(DID_REPUTATION_LOCK_PATH, 'a')
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock_file.close()
        return None
    try:
        return fn()
    finally:
        fcntl.flock(lock_file, fcntl.LOCK_UN)
        lock_file.close()


def warmDidReputation(limit=DID_REPUTATION_MAX_LOOKUPS):
    try:
        if not did_reputation.configured():
            return 0, 0, 0

        def run():
            tns = [r['orig_tn'] for r in tn_spam.list_entries()]
            tns += [r['orig_tn'] for r in tn_spam.candidates()]

            # The spam list is warmed first and the candidates get whatever budget is
            # left: an entry already on the list is one we have acted on, and a stale
            # reading there is the one most likely to be re-read when deciding whether
            # to promote or drop it. warm() dedupes and skips anything still fresh, so
            # the usual run does far fewer lookups than this list is long. The same
            # monthly budget as the inbound job applies.
            allowance, _ = did_reputation.run_allowance(limit)
            if allowance == 0:
                return 0, 0, 0
            result = did_reputation.warm(tns, limit=allowance)
            _reload_didrep_htables(result[0])
            return result

        result = _locked_didrep(run)
        return (0, 0, 0) if result is None else result
    except Exception as ex:
        debugException(ex)
        return 0, 0, 0


def warmInboundDidReputation():
    """Every minute: look up new inbound callers, then reload Kamailio's
    reputation htables if anything new was learned (or a reload is owed)."""
    try:
        def run():
            if not did_reputation.configured():
                return 0, 0, 0, 0
            result = did_reputation.warm_inbound()
            _reload_didrep_htables(result[0])
            return result

        result = _locked_didrep(run)
        return (0, 0, 0, 0) if result is None else result
    except Exception as ex:
        debugException(ex)
        return 0, 0, 0, 0


def checkEscalationDeadlines():
    try:
        past_due = escalation.check_deadlines()
        if past_due:
            lines = [f"{row['ocn_code']} (deadline was {row['deadline_at']})" for row in past_due]
            sendEmail(
                recipients=INTERNAL_ALERT_RECIPIENTS + INTERNAL_ALERT_CC,
                subject=f"[ocnfraud] {len(past_due)} escalation(s) ready to block",
                text_body=(
                    "The following OCNs have passed their 8-day notice deadline with no resolution "
                    "recorded. Confirm no adequate reply was received, then run ocn_block.py manually "
                    "for each:\n\n" + "\n".join(lines)
                ),
            )
        return past_due
    except Exception as ex:
        debugException(ex)


def refreshRmdCache():
    try:
        return rmd.refresh_cache()
    except Exception as ex:
        debugException(ex)


# Kept OUT of ingestAndDetect() on purpose, unlike every other enrichment step
# in this module: BulkVS bills per LRN dip, so this is the one job here that
# costs money per row it touches. Folding it into the 15-minute ingest tick
# would turn a traffic spike into a billing spike with nothing asking first.
# Run it on its own (slower) schedule instead:
#   /opt/dsiprouter/gui/dsiprouter_cron.py ocnfraud lrnbackfill
#
# LRN_BACKFILL_MAX_DIPS caps a single run regardless of how much new traffic
# appeared, so a flood can never produce an unbounded bill -- anything past the
# cap is simply picked up by the next run. The window matches the 7 days the
# /ocnfraud/signer-calls page displays; dipping numbers older than that would
# be paying for rows nothing renders.
def backfillLrn(window_hours=LRN_BACKFILL_WINDOW_HOURS, limit=LRN_BACKFILL_MAX_DIPS):
    try:
        if not lrn.configured():
            return 0, 0, 0

        # Non-blocking exclusive lock -- if another run (the next hourly tick,
        # or a manual one) is already in progress, skip this one outright
        # rather than wait: waiting would just queue up the same
        # overlapping-candidates/duplicate-billing problem this lock exists to
        # prevent, one tick later. The still-running instance already has
        # this tick's pending numbers covered; anything it doesn't get to
        # is picked up on the NEXT tick after the lock is free again.
        os.makedirs(os.path.dirname(LRN_BACKFILL_LOCK_PATH), exist_ok=True)
        lock_file = open(LRN_BACKFILL_LOCK_PATH, 'a')
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            lock_file.close()
            return 0, 0, 0

        try:
            # Drain the live-dip spool FIRST. route[LRN_RESOLVE] dips inline as
            # the `kamailio` user, which has no database credentials (see
            # /usr/local/bin/lrn-cache-write.py), so those answers arrive as
            # spool files instead of rows. Ingesting before the backfill query
            # runs is what stops us re-buying a dip the SIP path already paid for.
            try:
                import subprocess
                subprocess.run(['/usr/local/bin/lrn-cache-write.py'], timeout=120,
                               capture_output=True, check=False)
            except Exception as ex:
                debugException(ex)

            dipped, failed, skipped = lrn.backfill_uncached(window_hours=window_hours, limit=limit)

            # Push the new dips into BOTH Kamailio htables that read them --
            # lrnclass for route[LRN_IPES_CHECK] and lrntnocn for
            # route[LRN_OCN_BLOCK_CHECK] -- so they take effect without a restart,
            # the same live-reload mechanism ocn_block.py and caller_block.py use
            # after writing their blocklists. Missing either one leaves that route
            # silently unable to see any newly dipped caller ID, and since both
            # routes fail open on an absent key that gap looks exactly like normal
            # "no usable answer" behaviour rather than an error.
            #
            # (lrnocnblock is NOT reloaded here -- it mirrors the curated
            # dsip_lrn_ocn_blocklist, which this job never writes. lrn_ocn_block.py
            # reloads that one when a human changes it.)
            #
            # Best-effort on purpose: a reload failure is not worth failing an
            # otherwise-successful, already-billed backfill over. The dips are in
            # dsip_lrn_cache either way, which is all the /ocnfraud pages read.
            if dipped:
                for htable_name in ('lrnclass', 'lrntnocn', 'lrntnspid', 'lrnonvoyocn'):
                    try:
                        reload_htable(htable_name)
                    except Exception as ex:
                        debugException(ex)

            return dipped, failed, skipped
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)
            lock_file.close()
    except Exception as ex:
        debugException(ex)
        return 0, 0, 0
