DROP TABLE IF EXISTS `dsip_lrn_spid_blocklist`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
-- Caller-ID SPIDs to reject when the call is signed with a gateway (C)
-- attestation by the Feature Group D tandem -- see route[LRN_OCN_BLOCK_CHECK].
--
-- WHY SPID AND NOT JUST OCN. A carrier holds one OCN per state, so an
-- OCN-keyed blocklist needs 20-50 rows per carrier and silently misses every
-- state whose OCN has not been observed yet. That is not hypothetical: the
-- first OCN-only seed here was built from a 2,382-row LRN cache and, once the
-- cache grew to 7,627, 70 further OCNs belonging to carriers already on the
-- list turned out to be unblocked. SPID is the NPAC service provider ID and
-- collapses a carrier to ONE code, measured over 300 of the busiest 224C/C
-- caller IDs on 2026-09-03:
--
--   spid 505B  <- 12+ Onvoy OCNs      (067D 138E 384C 464C 483E 547E ...)
--   spid 8824  <- 10+ Level 3 OCNs    (3234 3285 4018 4802 4804 4863 ...)
--   spid 979E  <- 12+ Bandwidth OCNs  (002F 004F 006F 075F 076F 079F ...)
--   spid 6006  <- 19  Verizon Wireless OCNs (5807 5812 5820 6006 6025 6324 ...)
--
-- One row per carrier, and a newly-seen state OCN is covered automatically.
--
-- SPID DOES NOT REPLACE THE OCN LIST. It is only populated for numbers that
-- have actually been ported: in the same sample 57% of legs had spid != ocn,
-- 29% had spid == ocn, and 14% had NO spid at all. Those last ones are numbers
-- still with their original block holder, and a SPID-only rule is blind to
-- them. route[LRN_OCN_BLOCK_CHECK] therefore checks SPID first and falls back
-- to OCN, and dsip_lrn_ocn_blocklist stays in service for the fallback.
--
-- Same enforce semantics as dsip_lrn_ocn_blocklist: 1 = live, 0 = a recorded
-- recommendation left switched off. Manage with lrn_ocn_block.py, which reloads
-- the htable so a change applies without restarting kamailio.
CREATE TABLE `dsip_lrn_spid_blocklist` (
    `spid` varchar(16) NOT NULL COMMENT 'NPAC service provider ID of the caller ID, from an LRN dip',
    `carrier_name` varchar(255) NOT NULL DEFAULT '',
    `enforce` tinyint(1) NOT NULL DEFAULT 0 COMMENT '1 = live in route[LRN_OCN_BLOCK_CHECK]; 0 = recommendation only',
    `reason` varchar(512) NOT NULL DEFAULT '',
    `carrier_group` varchar(128) NOT NULL DEFAULT '',
    `added_by` varchar(128) NOT NULL DEFAULT '',
    `updated_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`spid`),
    KEY `idx_enforce` (`enforce`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;

DROP TABLE IF EXISTS `dsip_lrn_spid_block_map`;
DROP VIEW IF EXISTS `dsip_lrn_spid_block_map`;
CREATE VIEW `dsip_lrn_spid_block_map` AS
SELECT `spid` AS `spid`, `carrier_group` AS `carrier_group`
FROM `dsip_lrn_spid_blocklist`
WHERE `enforce` = 1;

DROP TABLE IF EXISTS `dsip_lrn_tn_spid_map`;
DROP VIEW IF EXISTS `dsip_lrn_tn_spid_map`;
-- caller ID -> its SPID. Rows with no spid are excluded rather than mapped to
-- an empty string, so "absent" keeps its single meaning of "no usable answer"
-- and the route falls through to the OCN check instead of matching a blank key.
CREATE VIEW `dsip_lrn_tn_spid_map` AS
SELECT `orig_tn` AS `orig_tn`, `spid` AS `lrn_spid`
FROM `dsip_lrn_cache`
WHERE `dip_error` = '' AND `spid` != '';
