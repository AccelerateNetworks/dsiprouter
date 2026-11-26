DROP TABLE IF EXISTS `ocn_tn_mismatch_log`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `ocn_tn_mismatch_log` (
    `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
    `callid` varchar(255) NOT NULL DEFAULT '',
    `ocn_code` varchar(16) NOT NULL DEFAULT '',
    `x5u` varchar(512) NOT NULL DEFAULT '',
    `attested_tn` varchar(64) NOT NULL DEFAULT '',
    `actual_tn` varchar(64) NOT NULL DEFAULT '',
    `dest_tn` varchar(64) NOT NULL DEFAULT '',
    `attest` varchar(4) NOT NULL DEFAULT '',
    `duration` int(11) NOT NULL DEFAULT '0',
    `call_start_time` datetime NOT NULL,
    `identity_jwt` text,
    `detected_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `ocn_tn_mismatch_log_callid_uniq` (`callid`),
    KEY `ocn_tn_mismatch_log_ocn` (`ocn_code`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;

-- Logs calls where the calling number cryptographically attested in the
-- STIR/SHAKEN Identity header (attested_tn, from the JWT's orig.tn) does not
-- match the number actually delivered as the calling party (actual_tn, from
-- cdrs.src_username) -- see modules/ocnfraud/tn_mismatch.py. For legitimately
-- attested traffic these must always agree; a mismatch is direct evidence
-- the attestation doesn't describe the real call, which is a stronger signal
-- than any aggregate statistic (duration, volume, etc.) this tool tracks
-- elsewhere.
--
-- Both numbers are normalized to bare 10-digit NANP form before comparing
-- (stripping a leading "1" country code, stripping formatting) so a
-- same-number-different-format case (e.g. "5715550100" vs "+15715550100")
-- isn't a false positive. Calls where either side can't be normalized to a
-- 10-digit number (privacy/"Anonymous" calls, non-NANP numbers) are excluded
-- entirely rather than guessed at -- see tn_mismatch.py's NORMALIZE_TN_SQL.
--
-- UNIQUE KEY on callid makes this append-only and safe to re-run on the
-- whole table every cron cycle, same pattern as ocn_signer_flip_log.
