DROP TABLE IF EXISTS `ocn_signer_flip_log`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `ocn_signer_flip_log` (
    `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
    `orig_tn` varchar(64) NOT NULL DEFAULT '',
    `from_ocn_code` varchar(16) NOT NULL DEFAULT '',
    `from_x5u` varchar(512) NOT NULL DEFAULT '',
    `from_callid` varchar(255) NOT NULL DEFAULT '',
    `from_call_time` datetime NOT NULL,
    `from_attest` varchar(4) NOT NULL DEFAULT '',
    `to_ocn_code` varchar(16) NOT NULL DEFAULT '',
    `to_x5u` varchar(512) NOT NULL DEFAULT '',
    `to_callid` varchar(255) NOT NULL DEFAULT '',
    `to_call_time` datetime NOT NULL,
    `to_attest` varchar(4) NOT NULL DEFAULT '',
    `gap_seconds` int(11) NOT NULL DEFAULT '0',
    `detected_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `ocn_signer_flip_log_to_callid_uniq` (`to_callid`),
    KEY `ocn_signer_flip_log_orig_tn` (`orig_tn`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;

-- Logs every time the SAME calling number (orig_tn) is signed by a
-- different OCN (or unmapped cert, keyed by x5u) than the immediately
-- preceding call from that same number -- see modules/ocnfraud/signer_flip.py.
-- A legitimate number is originated consistently by one carrier; hopping
-- between signers is only a spoofing/reuse signal when the attestation
-- level gets WORSE across the hop (e.g. A/B dropping to C) -- a hop that
-- goes the other way (C improving to A/B, such as a TDM call re-signed C by
-- our own upstream tandem being followed by the real carrier's fully-
-- attested A signing) is the expected, desired pattern and is not flagged.
--
-- UNIQUE KEY on to_callid makes this append-only and safe to re-run: each
-- "landing" call can only ever close one transition, so detect_flips() can
-- be re-run on the whole table every cron cycle without re-logging or
-- needing a separate high-water-mark to track.
