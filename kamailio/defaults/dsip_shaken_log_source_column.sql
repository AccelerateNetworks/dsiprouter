-- Fixes a recurring version of the same gap ocn_dedup_cdrs_full.sql's third
-- UNION branch was added for (2026-09-14): that branch only trusts a
-- dsip_shaken_log row with no real CDR/missed_calls match as "backfill, not
-- a live reject" when s.created < 2026-08-14 01:31:31 (native capture's own
-- start). That was a reasonable boundary for the FIRST backfill
-- (/root/sip_identity_backfill.csv, "slice1"), which only ever covered the
-- pre-native-capture gap -- but it silently broke the moment a SECOND
-- backfill (/root/sip_identity_slice2.csv, "slice2", run 2026-09-16) turned
-- out to carry real historical FusionPBX call times reaching all the way up
-- to the day it was run, not just the old gap. Every slice2 row with
-- created >= the cutoff fell outside the branch's WHERE clause and went
-- back to being invisible to every /ocnfraud query -- confirmed via
-- /ocnfraud/signer-calls?ocn_code=7575&carrier=qwest showing only 1 of 36
-- real Qwest-carried Lumen(7575) calls since 2026-08-13. Sized the gap
-- broadly: 187,565 backfilled rows have created >= the cutoff, of which
-- only ~26,600 happen to also have a real CDR/missed_calls row -- roughly
-- 161,000 real signed calls currently invisible, not just this one signer/
-- carrier combination.
--
-- The date cutoff was always a guess standing in for "did this row come
-- from a backfill script," not an actual answer to that question -- it
-- happened to be right for slice1 alone. Rather than pick a new guess (the
-- next backfill would just break it again), this adds an explicit,
-- authoritative marker: 'source' defaults to 'live' for every row Kamailio's
-- own stir-shaken.cfg capture inserts, and both backfill scripts
-- (backfill_sip_identity.py / backfill_sip_identity_priority.py) now set it
-- to 'backfill' explicitly on every row they insert, present and future.
-- Existing rows are retroactively marked by cross-referencing the two
-- backfill CSVs' own sip_call_id column directly (see the one-time
-- migration script run alongside this file) -- deterministic membership,
-- not a date/shape heuristic, so there is no risk of it misclassifying a
-- live-rejected native call the way the original undated first version of
-- the third UNION branch did (the 15095550100 case).
ALTER TABLE dsip_shaken_log
    ADD COLUMN IF NOT EXISTS source varchar(16) NOT NULL DEFAULT 'live';

ALTER TABLE dsip_shaken_log
    ADD INDEX IF NOT EXISTS idx_source (source);

-- 2026-10-10: every /ocnfraud analytics query filters on created (last N
-- hours/days); without this each one was a full scan of the table.
ALTER TABLE dsip_shaken_log
    ADD INDEX IF NOT EXISTS idx_created (created);
