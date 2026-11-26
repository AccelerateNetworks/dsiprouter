-- 2026-10-10: MATERIALIZED. The query below now defines the view
-- ocn_dedup_cdrs_full_live; ocn_dedup_cdrs_full itself is a real, indexed
-- table rebuilt from it by gui/modules/ocnfraud/cdr_cache.py every 15 minutes
-- (cron_functions.ingestAndDetect, right after ingestion). MariaDB can't push
-- a join condition into a UNION ALL view, so every query joining the view
-- rebuilt all ~470k rows (~2.1 s each); /ocnfraud did that ~7 times per load.
-- Queries keep using the name ocn_dedup_cdrs_full and need no change.
--
-- Extends ocn_dedup_cdrs with calls that never got a CDR at all -- cancelled
-- before answer, or 503'd by our own fraud rules (LRN_OCN_BLOCK_CHECK,
-- ATTEST_DOWNGRADE_CHECK, RULE67_ONVOY_MISMATCH, LRN_IPES_CHECK, the
-- CNAM_LOOKUP_PBX_SINCH Route-Advance throttle). Those calls DO have a
-- dsip_shaken_log row (captured at INVITE time, before any of that runs),
-- but previously vanished from every /ocnfraud query the moment they didn't
-- reach a completed dialog -- which is most of what a fraud detector most
-- wants to see. missed_calls now carries them (populated going forward by
-- FLT_ACCMISSED in kamailio.cfg's RELAY route, added 2026-09-08; backfilled
-- for 2026-09-03 through 2026-09-08 from the retained syslog on the same
-- date).
--
-- Every /ocnfraud query that joins dsip_shaken_log to ocn_dedup_cdrs should
-- join this instead, WITH ONE EXCEPTION: tn_mismatch.py's
-- DETECT_AND_INSERT_SQL compares the attested caller ID against the CDR's
-- actual src_username -- a missed_calls row has no src_username to compare
-- (the call was never routed far enough to record one), so there is nothing
-- that query can validly do with these rows. src_username is intentionally
-- NOT exposed here for exactly that reason: leaving it out turns a mistaken
-- reuse of this view for that comparison into a column-not-found error
-- instead of a silent "NULL != NULL" that would just quietly drop every
-- missed_calls row from the mismatch detector's results.
--
-- dst_username has no equivalent in missed_calls (Kamailio's stock acc
-- schema doesn't carry the R-URI), so it's inferred from sip_reason where
-- the rejecting rule is Rule-67-specific by construction -- RULE67_ONVOY_MISMATCH
-- and the Route-Advance throttle only ever fire on a call already routed to
-- the +12065550199 canary -- and from dsip_shaken_log.dest_tn otherwise. That
-- fallback is the ATTESTED destination, not the post-LNP-rewrite one cdrs.dst_username
-- would show, so it's weaker evidence for is_rule67 than a real CDR's dst_username
-- (see report.py's MISMATCH_EVIDENCE_SQL comment on why that distinction
-- mattered enough to be deliberate there). Good enough to surface these
-- calls to the existing detectors; not good enough to treat a
-- dest_tn-derived Rule67 match with the same confidence as a real one.
--
-- Third branch, added 2026-09-14, corrected same day, and corrected again
-- 2026-09-16: dsip_shaken_log rows backfilled from FusionPBX's xml_cdr (see
-- modules/ocnfraud/backfill_sip_identity.py) that this box never natively
-- captured a CDR for. These have neither a real CDR (Kamailio's own acc
-- never ran for them) nor a missed_calls row, but weren't rejected either
-- -- FusionPBX's xml_cdr only records calls that actually reached it, i.e.
-- a real destination, never Rule 67's +12065550199 canary. Confirmed via
-- the case that surfaced this gap: 71,694 of 114,714 first-backfill rows
-- (62%) had no match in either branch above and were silently invisible to
-- every /ocnfraud query despite sitting correctly in dsip_shaken_log.
--
-- Originally restricted to s.created < 2026-08-14 01:31:31 (native
-- capture's own start) as a stand-in for "this row can only have come from
-- the backfill". That guess broke the moment a SECOND backfill
-- (/root/sip_identity_slice2.csv, run 2026-09-16) turned out to carry real
-- historical call times reaching up to the day it was run, not just the
-- original pre-capture gap: every slice2 row with created past the cutoff
-- fell outside this branch and went invisible again -- ~161,000 rows
-- (/ocnfraud/signer-calls?ocn_code=7575&carrier=qwest showing 1 of 36 real
-- calls surfaced it). Replaced the date guess with an explicit
-- dsip_shaken_log.source column: 'live' (the default) for every row
-- Kamailio's own stir-shaken.cfg capture inserts, 'backfill' for every row
-- either backfill script inserts (existing rows retroactively marked by
-- cross-referencing the CSVs' own callids directly -- deterministic
-- membership, not a date/shape guess). This branch now keys on
-- s.source = 'backfill' with no date restriction at all, so it's immune to
-- a future backfill's date range the same way this one wasn't.
--
-- The first (undated) version of this branch used
-- dsip_shaken_log.dest_tn (the ATTESTED destination) as dst_username --
-- which is wrong for a LIVE call our own enforcement
-- (ATTEST_DOWNGRADE_CHECK, RULE67_ONVOY_MISMATCH, the LRN checks, the
-- CNAM_LOOKUP_PBX_SINCH Route-Advance throttle) rejected before ever
-- reaching a real destination: caught live via 15095550100 showing as a
-- "Real Route" on /ocnfraud/signer-calls for OCN 7575 when the raw
-- kamailio.log showed it was actually dialed to +12065550199 and rejected
-- by ATTEST_DOWNGRADE_CHECK -- the attested dest_tn (15095550100) was what
-- the caller claimed, not where the call actually went. Keying on
-- source = 'backfill' instead of a date/shape guess makes that bug class
-- structurally impossible here: a live-rejected call's callid was never
-- dialed far enough to reach FusionPBX, so it can never appear in a
-- backfill CSV and can never be marked 'backfill'.
--
-- That said, any post-2026-08-14 enforcement reject that ALSO has no
-- missed_calls row is still invisible to /ocnfraud (the pre-existing
-- behavior from before this branch existed) rather than risk mislabeling
-- it -- silence is the safe failure mode here, a wrong "Real Route" claim
-- is not. missed_calls itself has separately been fixed (2026-09-16, the
-- acc db_extra schema mismatch) and is confirmed receiving live rows again.
--
-- call_start_time/dst_username fall back to dsip_shaken_log's own
-- created/dest_tn (created is the real historical call time for a
-- backfilled row, not an ingestion timestamp -- see that module's
-- docstring); duration is unknown (the FusionPBX extraction didn't capture
-- it) and defaults to 0, same as missed_calls. is_missed=2 (not 0 or 1)
-- specifically so these are excluded from tn_spam.py's is_missed=0
-- "answered" duration/short-call statistics -- these calls WERE answered,
-- but 0-duration would misreport them as suspiciously short. Nothing
-- currently reads is_missed=1 vs 2 as equivalent (checked: every existing
-- consumer tests "= 0", never "!= 0"), so this third value doesn't change
-- any existing query's results, only what UNION branch a row comes from.
CREATE OR REPLACE VIEW ocn_dedup_cdrs_full_live AS
SELECT
    c.sip_call_id,
    c.call_start_time,
    c.duration,
    c.dst_username,
    0 AS is_missed
FROM ocn_dedup_cdrs c
UNION ALL
SELECT
    mc.callid AS sip_call_id,
    mc.time AS call_start_time,
    0 AS duration,
    COALESCE(
        CASE
            WHEN mc.sip_reason LIKE 'RULE67_ONVOY_MISMATCH:%' OR mc.sip_reason LIKE 'Route Advance%'
                THEN '+12065550199'
        END,
        s.dest_tn
    ) AS dst_username,
    1 AS is_missed
FROM missed_calls mc
LEFT JOIN dsip_shaken_log s ON s.callid = mc.callid
UNION ALL
SELECT
    s.callid AS sip_call_id,
    s.created AS call_start_time,
    0 AS duration,
    s.dest_tn AS dst_username,
    2 AS is_missed
FROM dsip_shaken_log s
LEFT JOIN ocn_dedup_cdrs c ON c.sip_call_id = s.callid
LEFT JOIN missed_calls mc ON mc.callid = s.callid
WHERE c.sip_call_id IS NULL AND mc.callid IS NULL
  AND s.source = 'backfill';

-- Materialized copy (see header). Created/filled here for a fresh install;
-- cdr_cache.refresh() rebuilds and swaps it in from then on.
CREATE TABLE IF NOT EXISTS ocn_dedup_cdrs_full (
    sip_call_id varchar(255) NOT NULL,
    call_start_time datetime NOT NULL,
    duration decimal(10,0) NOT NULL,
    dst_username varchar(128) DEFAULT NULL,
    is_missed int(1) NOT NULL,
    KEY idx_sip_call_id (sip_call_id),
    KEY idx_call_start_time (call_start_time)
) ENGINE = InnoDB DEFAULT CHARSET = utf8;

INSERT INTO ocn_dedup_cdrs_full
SELECT sip_call_id, call_start_time, duration, dst_username, is_missed
FROM ocn_dedup_cdrs_full_live
WHERE NOT EXISTS (SELECT 1 FROM ocn_dedup_cdrs_full LIMIT 1);
