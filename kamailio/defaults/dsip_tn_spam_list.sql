DROP TABLE IF EXISTS `dsip_tn_spam_list`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
-- Two-tier, attestation-aware caller-ID spam list, enforced by
-- route[TN_SPAM_CHECK] in stir-shaken.cfg.
--
-- Distinct from ocn_caller_blocklist/tnblock, which rejects a caller ID
-- unconditionally with 603 no matter who signed it. This list instead makes the
-- verdict depend on HOW the call arrived, so a caller can be pressured onto a
-- properly-attested route rather than simply cut off:
--
--   tier = 'potential'
--     Allowed through only if the call is better than a tandem gateway
--     attestation -- attestation A or B, or signed by any OCN other than the
--     Feature Group D tandem. A call signed C by the tandem gets 503, which
--     Onvoy treats as route-advance, so the caller is pushed to find a signed
--     path. Measured 2026-09-03: 13 of 28 rejected caller IDs came back with a
--     real A/B signature within seconds, so this pressure demonstrably works.
--
--   tier = 'confirmed'
--     Not wanted at all.
--       * signed by anyone OTHER than the tandem -> 603 Network Blocked. We
--         know who vouched for it, there is nothing left to establish, and a
--         hard non-retryable decline stops the retry storm.
--       * signed by the tandem -> 503 route-advance instead. A 603 here would
--         end the call while it is still anonymous; the 503 makes Onvoy try an
--         alternate path, and if that path is signed by someone else the branch
--         above then hard-blocks it. Net effect: force identification first,
--         then decline. This also keeps behaviour consistent with the existing
--         Aug 13 decision to prefer 503 over 603 on the tandem path.
--
-- Promotion from 'potential' to 'confirmed' is a human decision -- see
-- gui/modules/ocnfraud/tn_spam.py, the only intended write path.
CREATE TABLE `dsip_tn_spam_list` (
    `orig_tn` varchar(16) NOT NULL COMMENT 'bare E164 with country code, no + -- e.g. 12065550101',
    `tier` enum('potential','confirmed') NOT NULL DEFAULT 'potential',
    `reason` varchar(512) NOT NULL DEFAULT '',
    `added_by` varchar(128) NOT NULL DEFAULT '',
    `added_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`orig_tn`),
    KEY `idx_tier` (`tier`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;

DROP TABLE IF EXISTS `dsip_tn_spam_map`;
DROP VIEW IF EXISTS `dsip_tn_spam_map`;
-- key/value shape for the htable loader; the value IS the tier, so the route
-- branches straight off the lookup with no second query.
CREATE VIEW `dsip_tn_spam_map` AS
SELECT `orig_tn` AS `orig_tn`, `tier` AS `tier`
FROM `dsip_tn_spam_list`;

DROP TABLE IF EXISTS `dsip_tn_spam_event`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
-- What the spam list actually did, per call. Populated by tn_spam.ingest_events()
-- from the structured TNSPAM log lines route[TN_SPAM_CHECK] emits -- the same
-- log-line-then-ingest approach ingest_shaken_log.py uses for OCNCAP, chosen
-- over an inline sqlops INSERT because the signer and attestation values come
-- from the caller's own Identity header and have no business being interpolated
-- into SQL inside the SIP path.
--
-- UNIQUE on callid makes ingestion idempotent, so a re-scan of the same log
-- window is harmless (same trick as ocn_signer_flip_log.to_callid).
CREATE TABLE `dsip_tn_spam_event` (
    `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
    `callid` varchar(255) NOT NULL,
    `orig_tn` varchar(16) NOT NULL DEFAULT '',
    `tier` varchar(16) NOT NULL DEFAULT '',
    `action` varchar(16) NOT NULL DEFAULT '' COMMENT '603 | 503 | allow',
    `attest` varchar(8) NOT NULL DEFAULT '' COMMENT 'A | B | C | none',
    `signer_ocn` varchar(16) NOT NULL DEFAULT '',
    `event_time` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `idx_callid` (`callid`),
    KEY `idx_orig_tn` (`orig_tn`),
    KEY `idx_event_time` (`event_time`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;
