DROP TABLE IF EXISTS `dsip_tn_attest_cache`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `dsip_tn_attest_cache` (
    `orig_tn` varchar(64) NOT NULL DEFAULT '',
    `best_rank` tinyint NOT NULL DEFAULT 0,
    `best_attest` varchar(4) NOT NULL DEFAULT '',
    `best_ocn_code` varchar(16) NOT NULL DEFAULT '',
    `updated_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`orig_tn`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;

-- The best (highest-quality) STIR/SHAKEN attestation ever seen for each
-- calling number, loaded into the kamailio "tnbestattest" htable. Used by
-- route[STIRSHAKEN_INBOUND]'s real-time attestation-downgrade checks: if a
-- number that has previously proven itself with an A or B attestation shows
-- up again with a worse one, that's the same caller-ID-reuse/spoofing
-- signal ocn_signer_flip_log already detects after the fact (see
-- modules/ocnfraud/signer_flip.py's is_downgrade) -- this table lets
-- Kamailio check it live, per call.
--
-- best_rank uses signer_flip.py's ATTEST_RANK scheme (A=3, B=2, C=1) so the
-- Kamailio-side comparison is a cheap integer compare. Only numbers whose
-- best-ever attestation is A or B are worth a row here -- a number whose
-- best-ever is C can never be "downgraded" (nothing ranks below C), so
-- attest_cache.py never inserts those.
--
-- Populated/refreshed periodically by modules/ocnfraud/attest_cache.py
-- (wired into the existing 15-minute ingestAndDetect() cron job) from
-- dsip_shaken_log history -- NOT written live by Kamailio itself, so there's
-- up to one cron cycle (~15 min) of lag between a number first proving an
-- A/B attestation and that fact being enforceable here.
