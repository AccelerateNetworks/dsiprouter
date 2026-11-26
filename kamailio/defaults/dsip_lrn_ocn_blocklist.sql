DROP TABLE IF EXISTS `dsip_lrn_ocn_blocklist`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
-- Caller-ID carrier-of-record OCNs to reject when the call is signed with a
-- gateway (C) attestation by the Feature Group D tandem -- see
-- route[LRN_OCN_BLOCK_CHECK] in kamailio.cfg.
--
-- The reasoning, and how it differs from every other check in this package: for
-- these carriers the legitimate signing path is visible directly in our own
-- capture log. Level 3-hosted numbers arrive signed A by Lumen (OCN 7575 --
-- confirmed from the signing cert Subject, "LUMEN"); Peerless-hosted numbers
-- arrive signed by Peerless (063E, cert Subject "Peerless Network Inc"; note
-- ocn_registry labels 063E "Infobip Voice", which the cert does not support);
-- Bandwidth-hosted numbers arrive signed by Bandwidth (997E) or by the
-- customer's own OCN. So when one of these numbers instead shows up carrying
-- only a C attestation from the transit tandem, the known-good path was bypassed.
--
-- NOTE this is the deliberate INVERSE of lrn_ipes_check's
-- require_no_prior_attestation guard. That check EXEMPTS caller IDs already
-- proven at A/B; this one TARGETS them, because here a proven A/B path is
-- precisely the evidence that the C-attested copy is not how this caller
-- legitimately originates. The two must not be merged.
--
-- Overlaps route[ATTEST_DOWNGRADE_CHECK] Rule A, which already rejects
-- 224C-signed C calls whose caller ID has a stronger proven attestation -- but
-- only where a stronger rank was actually recorded, and throttled to one reject
-- per 15 min per caller ID. This list covers the carrier-wide case even for
-- numbers never personally seen at A/B.
--
-- enforce = 1 rows are live. enforce = 0 rows are analysis output kept here on
-- purpose, so the next person sees what was considered and set aside instead of
-- rediscovering it; flipping one to 1 and reloading the htable is the whole
-- activation step.
--
-- DELIBERATELY ABSENT, do not add without strong evidence:
--   * Wireless/PCS OCNs (Verizon Wireless 5812 and its ~20 state OCNs, AT&T
--     6010/6214/6534, Boost, Telus, Rogers). Verizon Wireless alone accounts for
--     1,944 C legs across 257 caller IDs with essentially no prior A/B history --
--     the signature of real mobile subscribers reaching us over TDM, not
--     spoofing. Blocking these would drop ordinary inbound calls.
--   * ILEC/RBOC OCNs (Frontier 4324, Qwest 9638) -- same reasoning, landlines.
--   * Non-US carriers (Telus 8301/8303, Rogers 8821, Shaw 497E, Iristel 154E,
--     Distributel 082E, Manitoba Telephone 8088) -- legitimate international TDM.
--   * 147L, ACCELERATE NETWORKS LLC -- our own OCN. Blocking it would reject our
--     own numbers calling in.
CREATE TABLE `dsip_lrn_ocn_blocklist` (
    `ocn_code` varchar(16) NOT NULL COMMENT 'caller ID carrier-of-record OCN from an LRN dip -- NOT the signing OCN',
    `carrier_name` varchar(255) NOT NULL DEFAULT '',
    `enforce` tinyint(1) NOT NULL DEFAULT 0 COMMENT '1 = live in route[LRN_OCN_BLOCK_CHECK]; 0 = recorded recommendation only',
    `reason` varchar(512) NOT NULL DEFAULT '',
    `carrier_group` varchar(128) NOT NULL DEFAULT '' COMMENT 'human grouping, so a whole carrier can be toggled at once',
    `added_by` varchar(128) NOT NULL DEFAULT '',
    `updated_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`ocn_code`),
    KEY `idx_enforce` (`enforce`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;
-- Seed rows removed before commit: site data (phone numbers, contacts,
-- carrier decisions) lives in the database only. See docs/site-ops/DATA_SYNC.md.
DROP TABLE IF EXISTS `dsip_lrn_ocn_block_map`;
DROP VIEW IF EXISTS `dsip_lrn_ocn_block_map`;
-- Only the enforced rows, in the key/value shape the htable dbtable loader
-- wants. carrier_group is the value purely so a reject log line can name the
-- carrier without a second lookup.
CREATE VIEW `dsip_lrn_ocn_block_map` AS
SELECT `ocn_code` AS `ocn_code`, `carrier_group` AS `carrier_group`
FROM `dsip_lrn_ocn_blocklist`
WHERE `enforce` = 1;

DROP TABLE IF EXISTS `dsip_lrn_tn_ocn_map`;
DROP VIEW IF EXISTS `dsip_lrn_tn_ocn_map`;
-- caller ID -> its carrier-of-record OCN, which route[LRN_OCN_BLOCK_CHECK] keys
-- on. Failed dips are excluded for the same reason as dsip_lrn_class_map: absent
-- must mean "no usable answer", so an API outage can never cause a reject.
CREATE VIEW `dsip_lrn_tn_ocn_map` AS
SELECT `orig_tn` AS `orig_tn`, `ocn_code` AS `lrn_ocn_code`
FROM `dsip_lrn_cache`
WHERE `dip_error` = '' AND `ocn_code` != '';
