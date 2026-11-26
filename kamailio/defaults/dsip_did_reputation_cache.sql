DROP TABLE IF EXISTS `dsip_did_reputation_cache`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
-- One row per calling number looked up against CallerAPI's DID reputation
-- service (see gui/modules/ocnfraud/did_reputation.py).
--
-- WHAT THIS IS, AND WHAT IT IS NOT
-- -------------------------------
-- This is third-party *opinion* about a caller ID: what Hiya shows on a
-- handset, whether the number appears on YouMail's or Blacklist Alliance's
-- lists, whether it is a Do-Not-Originate number, and how many FTC-style
-- complaints CallerAPI holds. That is a completely different kind of fact
-- from dsip_lrn_cache (who *hosts* the number, from the LERG/NPAC) and from
-- dsip_shaken_log (who actually *signed* the call). Keep the three apart:
--   * LRN says who the number belongs to.
--   * SHAKEN says who vouched for this call.
--   * this table says what the wider ecosystem thinks of the number.
-- Only the first two are authoritative. A reputation hit is corroborating
-- evidence for a spam-list decision, never proof, and nothing in the codebase
-- may make an enforcement decision from this table alone -- which is why,
-- unlike dsip_lrn_cache, this table feeds no htable and no Kamailio route.
--
-- BILLED PER LOOKUP (1 CallerAPI credit), so every read path that renders a
-- table reads this cache only and never dips -- same rule lrn.py's
-- get_cached_many() follows, and the reason this cache exists at all. The
-- only live-dip paths are the manual /ocnfraud/did-lookup page (one number,
-- one deliberate operator action) and the bounded cron warm job.
--
-- `payload` keeps the whole JSON response so the detail page can render
-- fields this schema does not break out (the Hiya profile in particular is
-- documented as varying by number) without buying the lookup a second time.
--
-- A failed lookup is cached with lookup_error set -- the other columns are then
-- meaningless, exactly as in dsip_lrn_cache. Check lookup_error before reading
-- anything else. But a failure only ever REPLACES a row that had no good
-- reading in it: did_reputation.lookup() leaves a previously-successful row
-- alone, because the likely failures (401 bad key, 402 out of credits) are
-- global and would otherwise wipe every verdict in this table at once. Note that CallerAPI answers HTTP 200 with
-- success=false when Hiya simply has no data on a number; that is recorded
-- as a successful lookup with an empty profile, NOT as an error, because it
-- is a real answer ("nobody has flagged this number") and re-buying it on
-- every pass would be a slow leak.
CREATE TABLE `dsip_did_reputation_cache` (
    `orig_tn` varchar(16) NOT NULL COMMENT 'bare E164 with country code, no + -- same key as dsip_lrn_cache',
    `risk` varchar(16) NOT NULL DEFAULT '' COMMENT 'derived verdict: spam|caution|clean|unknown -- see did_reputation._risk()',
    `hiya_display_name` varchar(255) NOT NULL DEFAULT '' COMMENT 'what Hiya shows on a handset, e.g. "Scam Likely"',
    `hiya_reputation_level` varchar(32) NOT NULL DEFAULT '' COMMENT 'Hiya reputationLevel, e.g. SPAM',
    `hiya_profile_tag` varchar(64) NOT NULL DEFAULT '' COMMENT 'Hiya profileTag -- the primary reputation token',
    `hiya_profile_icon` varchar(32) NOT NULL DEFAULT '' COMMENT 'e.g. WARN',
    `hiya_line_type` varchar(64) NOT NULL DEFAULT '',
    `hiya_entity_type` varchar(32) NOT NULL DEFAULT '' COMMENT 'PERSON|BUSINESS|...',
    `hiya_location` varchar(64) NOT NULL DEFAULT '',
    `callerapi_complaints` int NOT NULL DEFAULT 0 COMMENT 'rows in CallerAPI ftc_complaints for this number',
    `callerapi_last_complaint` datetime DEFAULT NULL COMMENT 'NULL = never complained about, not "unknown"',
    `youmail_listed` tinyint NOT NULL DEFAULT 0,
    `ba_listed` tinyint NOT NULL DEFAULT 0 COMMENT 'Blacklist Alliance',
    `ba_codes` varchar(255) NOT NULL DEFAULT '' COMMENT 'comma-joined BA classification codes',
    `dno_listed` tinyint NOT NULL DEFAULT 0 COMMENT 'Do-Not-Originate: this number should never place a call',
    `dno_type` varchar(16) NOT NULL DEFAULT '' COMMENT 'auto|manual|us_telecom',
    `payload` mediumtext COMMENT 'the whole JSON response, for fields not broken out above',
    `looked_up_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `lookup_error` varchar(255) NOT NULL DEFAULT '' COMMENT 'non-empty = the lookup failed; every other column is then meaningless',
    PRIMARY KEY (`orig_tn`),
    KEY `idx_risk` (`risk`),
    KEY `idx_looked_up_at` (`looked_up_at`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;
