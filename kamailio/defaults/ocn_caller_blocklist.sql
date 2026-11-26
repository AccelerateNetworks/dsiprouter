DROP TABLE IF EXISTS `ocn_caller_blocklist`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `ocn_caller_blocklist` (
    `caller_tn` varchar(32) NOT NULL DEFAULT '',
    `value` varchar(8) NOT NULL DEFAULT '1',
    `reason_code` varchar(64) NOT NULL DEFAULT '',
    `blocked_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `blocked_by` varchar(128) NOT NULL DEFAULT '',
    PRIMARY KEY (`caller_tn`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;

-- Enforced caller-ID (TN) blocklist, loaded into the kamailio "tnblock"
-- htable. Rows here cause route[STIRSHAKEN_INBOUND] to reject matching
-- calls with a SIP 603, keyed on the STIR/SHAKEN-attested orig_tn (not the
-- SIP From header, which can independently disagree -- see
-- ocn_tn_mismatch_log). Unlike ocn_blocklist (OCN-level, only ever written
-- after an 8-day carrier escalation deadline), this is a manually-curated
-- list of specific numbers a human has already decided to block outright --
-- see modules/ocnfraud/caller_block.py, the only writer.
--
-- reason_code is a free-text classification (e.g. "Insurance", "Debt",
-- "Merchant") rather than an enum, since new categories get added as new
-- numbers are identified; it's also loaded as the htable's value column so
-- the reject log line can cite it for free.
-- Seed rows removed before commit: site data (phone numbers, contacts,
-- carrier decisions) lives in the database only. See docs/site-ops/DATA_SYNC.md.