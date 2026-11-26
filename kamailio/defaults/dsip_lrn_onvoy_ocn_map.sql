DROP TABLE IF EXISTS `dsip_lrn_onvoy_ocn_map`;
DROP VIEW IF EXISTS `dsip_lrn_onvoy_ocn_map`;
-- The set of OCNs that belong to Onvoy itself, derived from the LRN cache rather
-- than hand-listed: Onvoy holds one OCN per state and new ones keep surfacing as
-- the cache grows (the hand-built Level 3 list missed 10 state OCNs for exactly
-- this reason). Feeds the `lrnonvoyocn` htable read by
-- route[RULE67_ONVOY_MISMATCH].
--
-- Used to answer one question: does Onvoy have any basis for signing this caller
-- ID? If the number is Onvoy-hosted, a C attestation from Onvoy's tandem is
-- ordinary. If it is not, Onvoy is vouching for a number it does not serve.
--
-- SPID 505B covers the ported case and is matched directly in the route, so this
-- view only needs the OCN (block-owner) side.
CREATE VIEW `dsip_lrn_onvoy_ocn_map` AS
SELECT DISTINCT `ocn_code` AS `ocn_code`, 'onvoy' AS `owner`
FROM `dsip_lrn_cache`
WHERE `dip_error` = ''
  AND `ocn_code` != ''
  AND (`lec_name` LIKE 'ONVOY%' OR `spid` = '505B');
