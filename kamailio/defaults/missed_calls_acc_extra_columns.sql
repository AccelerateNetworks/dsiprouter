-- Fixes a live INSERT failure that has silently dropped every missed-call
-- accounting row since at least 2026-09-09 (the earliest retained log
-- covering it; likely since FLT_ACCMISSED/db_missed_flag was first wired
-- up on 2026-09-08): kamailio.cfg's single acc "db_extra" modparam
-- ("src_user=$fU;src_domain=$fd;src_ip=$si;dst_ouser=$tU;dst_user=$rU;
-- dst_domain=$rd;calltype=...;src_gwgroupid=...;dst_gwgroupid=...")
-- applies to BOTH db_flag (answered calls, table `acc`) and db_missed_flag
-- (table `missed_calls`) -- but only `acc` was ever migrated to carry those
-- extra columns. Every missed-call INSERT has been failing outright with
-- "Unknown column 'src_user' in 'INSERT INTO' (1054)" (acc.c:497
-- acc_db_request(): failed to insert into database) -- Kamailio's acc
-- module correctly detects and logs every missed call (visible in
-- kamailio.log as "ACC: call missed: ..."), the DB write just never
-- succeeds, so missed_calls has had zero real rows since the one-time
-- 2026-09-03 through 2026-09-08 backfill from retained syslog (see
-- ocn_dedup_cdrs_full.sql) -- not a "stopped working", it never worked live
-- at all. Confirmed via 56 occurrences of this exact error in a single
-- day's kamailio.log.
--
-- Columns/types copied verbatim from the `acc` table, which the same
-- db_extra string already inserts into successfully. sip_reason is also
-- widened to match acc's 255 chars (was 128) -- this table's own reject
-- reasons (LRN_OCN_BLOCK_CHECK/ATTEST_DOWNGRADE_CHECK/etc.) run long and
-- were getting truncated in the one-time backfill.
ALTER TABLE missed_calls
    ADD COLUMN IF NOT EXISTS src_ip varchar(64) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS dst_ouser varchar(128) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS dst_user varchar(128) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS dst_domain varchar(255) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS src_user varchar(128) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS src_domain varchar(255) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS calltype varchar(20) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS src_gwgroupid varchar(10) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS dst_gwgroupid varchar(10) NOT NULL DEFAULT '',
    MODIFY COLUMN sip_reason varchar(255) NOT NULL DEFAULT '';

-- 2026-10-18: X-AI-Call-Id capture (see kamailio.cfg's acc db_extra comment).
-- Added to BOTH tables -- db_extra writes both -- and NULLable, because any
-- request without the header (a BYE, a non-screened call) writes NULL.
ALTER TABLE acc ADD COLUMN IF NOT EXISTS x_ai_call_id varchar(64) DEFAULT NULL;
ALTER TABLE missed_calls ADD COLUMN IF NOT EXISTS x_ai_call_id varchar(64) DEFAULT NULL;
ALTER TABLE acc ADD INDEX IF NOT EXISTS acc_x_ai_call_id (x_ai_call_id);
