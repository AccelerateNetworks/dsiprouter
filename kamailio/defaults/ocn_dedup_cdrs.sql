-- cdrs.sip_call_id is NOT unique -- confirmed live: ~17k call-IDs have more
-- than one row (some are byte-for-byte duplicate accounting writes, most
-- are periodic interim-accounting snapshots for long-running calls, each
-- with its own duration/call_start_time). Every ocnfraud query that joins
-- dsip_shaken_log to cdrs on sip_call_id (detect.py, analytics.py,
-- report.py, signer_flip.py, tn_mismatch.py) was silently fanning out on
-- these -- double- (or worse) counting affected calls in every aggregate
-- (call counts, avg duration, short/B-C-attest/Rule-67 rates) and showing
-- literal duplicate rows on pages like the signer-flip table.
--
-- This view picks exactly one CDR per sip_call_id -- originally the highest
-- cdr_id (the most recently written / final accounting record; see below) -- so every
-- ocnfraud query can join this instead of the raw cdrs table and get
-- exactly one row per real call, no fan-out. cdrs previously had no index
-- at all on sip_call_id (every join against it, everywhere in ocnfraud,
-- was a full table scan) -- add one so both this view and the join it
-- replaces stay fast. IF NOT EXISTS makes this file safe to re-run.
ALTER TABLE cdrs ADD INDEX IF NOT EXISTS cdrs_sip_call_id_idx (sip_call_id);

-- 2026-10-18: "highest cdr_id" picked the wrong record whenever the call had
-- in-dialog requests (re-INVITEs / session refreshes). Accounting writes each
-- of those as its own CDR with calltype '' -- in EITHER direction -- whose
-- dst_username is the in-dialog target (not where Kamailio routed the call)
-- and whose duration only runs from that request onward. Two shapes, both
-- seen live:
--   * callee-side re-INVITE: a reversed CDR (from the callee, to the caller).
--     tn_mismatch logged 102 false "caller ID mismatches" comparing the
--     signed caller with the callee's own number.
--   * caller-side refreshes every ~60 s: same direction, but dst_username is
--     the originally dialed number. 1,475 calls actually hard-forwarded to
--     Rule 67 (+12065550199) showed as "Real Route" and were left out of
--     automatic escalation evidence.
-- 5,166 of 75,220 signed calls were affected.
--
-- Now: the newest TYPED CDR (calltype inbound/outbound -- the record of the
-- initial INVITE, which carries Kamailio's actual routing result and the
-- full call duration); newest overall only for a call with no typed CDR at
-- all. "Newest" still collapses byte-for-byte duplicate accounting writes.
CREATE OR REPLACE VIEW ocn_dedup_cdrs AS
SELECT c.*
FROM cdrs c
JOIN (
    SELECT sip_call_id,
           COALESCE(MAX(CASE WHEN calltype <> '' THEN cdr_id END), MAX(cdr_id)) AS pick_cdr_id
    FROM cdrs
    GROUP BY sip_call_id
) latest ON latest.pick_cdr_id = c.cdr_id;
