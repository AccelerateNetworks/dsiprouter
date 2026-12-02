-- Ring guard: carrier routes that answer 100 Trying and then never ring for some
-- terminating networks. Kamailio (route[RING_GUARD_ARM]) gives a branch to such a
-- carrier gwgroup a short first-response timer; no 180/183 within timeout_ms ->
-- the branch times out and the call advances to the next carrier.
--
-- network: TMO, VZW or ATT (the call's terminating network, from its LNP OCN via
-- dsip_npanxx_carrier) or ANY (every network). Kamailio reads the enabled rows
-- through the views below into htables; after a change:
--     kamcmd htable.reload ringguard
-- Created by resources/schema/fork_schema.sql (apply.sh); this file is the reference copy.
CREATE TABLE IF NOT EXISTS `dsip_lcr_ring_guard` (
  `id` int(10) unsigned NOT NULL AUTO_INCREMENT,
  `gwgroupid` int(10) unsigned NOT NULL COMMENT 'carrier gateway group (dr_gw_lists.id)',
  `network` varchar(8) NOT NULL DEFAULT 'ANY' COMMENT 'TMO, VZW, ATT or ANY',
  `timeout_ms` int(10) unsigned NOT NULL DEFAULT 8000 COMMENT 'no 180/183 within this -> next carrier',
  `enabled` tinyint(1) NOT NULL DEFAULT 1,
  `description` varchar(255) NOT NULL DEFAULT '',
  `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_ring_guard` (`gwgroupid`,`network`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='Ring guard: short first-ring timer per carrier gwgroup and terminating network';

-- htable ringguard: "<gwid>:<network>" -> timeout_ms, one key per member gateway of the
-- guarded gwgroup (a gateway is also in LCR-generated lists, so Kamailio keys on the gateway
-- of the branch, never on a gwgroup); a gateway in two guarded groups gets the shorter timeout
CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS `dsip_lcr_ring_guard_h` AS
SELECT CONCAT(`g`.`gwid`, ':', `r`.`network`) AS `guard_key`, CAST(MIN(`r`.`timeout_ms`) AS CHAR) AS `timeout_ms`
FROM `dsip_lcr_ring_guard` `r`
JOIN `dr_gw_lists` `l` ON `l`.`id` = `r`.`gwgroupid`
JOIN `dr_gateways` `g` ON FIND_IN_SET(`g`.`gwid`, `l`.`gwlist`) > 0
WHERE `r`.`enabled` = 1 AND `r`.`timeout_ms` > 0
GROUP BY `g`.`gwid`, `r`.`network`;

-- htable ringguardocn: OCN -> TMO | VZW | ATT
CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS `dsip_lcr_ring_guard_ocn` AS
SELECT `x`.`ocn` AS `ocn`,
       CASE WHEN `x`.`company` REGEXP 'T-MOBILE|OMNIPOINT|METROPCS|SPRINT|VOICESTREAM|POWERTEL' THEN 'TMO'
            WHEN `x`.`company` REGEXP 'CINGULAR|AT&T' THEN 'ATT'
            ELSE 'VZW' END AS `network`
FROM (SELECT `ocn`, UPPER(MAX(`company`)) AS `company` FROM `dsip_npanxx_carrier`
      WHERE `ocn` <> '' GROUP BY `ocn`) `x`
WHERE `x`.`company` REGEXP 'T-MOBILE|OMNIPOINT|METROPCS|SPRINT|VOICESTREAM|POWERTEL|CINGULAR|AT&T|VERIZON|CELLCO';
