-- FAS guard: abandon a carrier attempt before answer and send it again to the same
-- gateway when the attempt shows a pattern that, on this site, ends in false answer
-- supervision. Kamailio (route[FAS_GUARD_*]) applies two kinds of rule, each one row:
--
--   rule='verifier': trigger_label fetched the attempt's STIR/SHAKEN cert and
--     require_label had not within wait_ms of signing ('' = no requirement: the
--     trigger's fetch alone is enough, once wait_ms has passed). Both are
--     dsip_asn_overrides labels (fetch IPs); scripts/fas_guard_feed.py pushes the
--     fetches of every label a rule names to Kamailio as nginx logs them.
--   rule='media': trigger_label is a dsip_media_ip_labels label (a trailing '?' on
--     the label is ignored) of the carrier's 18x SDP media IP; require_label and
--     wait_ms are not used.
--
-- Scope: gwgroupid (the carrier; 0 = every carrier) and, for verifier rules,
-- network: the call's terminating network from its LNP OCN (TMO, VZW, ATT, see
-- dsip_lcr_ring_guard_ocn; OTHER for the rest) or ANY. Rules overlap freely: an
-- attempt is retried when any rule that applies to it fires.
--
-- A fired attempt is cancelled before answer and, by the rule's action, sent again to
-- the same gateway (retry_same) or on to the next carrier in the route (next_carrier;
-- 503 to the PBX when none is left), at most max_retries times per call; after that,
-- or once answered, it is only labelled (max_retries 0: label only). A verifier rule
-- with answered_action 'hangup' instead ends an answered call whose required fetcher
-- still has not looked it up answered_wait_ms after signing (the caller and the
-- carrier both get a BYE; the call keeps its acc rows, the BYE one written by the
-- guard), and keeps watching an attempt it only labelled before answer.
--
-- tone_check 1: once the rule's trigger matched an answered call (the trigger label
-- looked it up, or the carrier's media came from the label), scripts/fas_guard_feed.py
-- listens to the carrier's audio for fake ringback (440 + 480 Hz) and a "fake ringback"
-- decision is logged when it hears it. A media rule with tone_check 1 and max_retries 0
-- only listens (no cancel, no decision row of its own).
--
-- redial 1: Kamailio hairpins the calls a verifier redial rule covers (its
-- carrier gwgroup and network, view dsip_lcr_fas_guard_b) through scripts/fas_b2bua.py;
-- when the rule fires on such a call once answered (a verifier rule after
-- answered_wait_ms, or fake ringback heard by the listener on a tone_check rule), the
-- B2BUA ends that carrier's leg and dials again, skipping that carrier, while the PBX's
-- call stays up (it is re-INVITEd onto the new leg's media). A call that was not
-- hairpinned (the B2BUA was down) gets answered_action instead.
-- Each decision is a dsip_lcr_fas_guard_log row as it happens, each abandoned attempt
-- an acc row (487, sip_reason 'FAS Guard: ...').
--
-- The rules are site data and are not seeded here. After a change:
--     kamcmd htable.reload fasgv; kamcmd htable.reload fasgr; kamcmd htable.reload fasgl
--     kamcmd htable.reload fasgm; kamcmd htable.reload fasgmip
-- (all reload hourly; the feed re-reads labels every minute).
-- Created by resources/schema/fork_schema.sql (apply.sh); this file is the reference copy.
-- Upgrading a host that has older views: run the view statements as CREATE OR REPLACE.
CREATE TABLE IF NOT EXISTS `dsip_lcr_fas_guard` (
  `id` int(10) unsigned NOT NULL AUTO_INCREMENT,
  `rule` enum('verifier','media') NOT NULL,
  `gwgroupid` int(10) unsigned NOT NULL DEFAULT 0 COMMENT 'carrier gateway group (dr_gw_lists.id); 0 = every carrier',
  `network` varchar(8) NOT NULL DEFAULT 'ANY' COMMENT 'verifier: TMO, VZW, ATT, OTHER or ANY',
  `trigger_label` varchar(128) NOT NULL COMMENT 'verifier: dsip_asn_overrides label; media: dsip_media_ip_labels label without its trailing ?',
  `require_label` varchar(128) NOT NULL DEFAULT '' COMMENT 'verifier: dsip_asn_overrides label that must also have fetched; empty = none',
  `wait_ms` int(10) unsigned NOT NULL DEFAULT 4000 COMMENT 'verifier: how long after signing require_label has to fetch',
  `max_retries` tinyint(3) unsigned NOT NULL DEFAULT 1 COMMENT 'attempts the guard may abandon per call (0 = label only)',
  `action` enum('retry_same','next_carrier') NOT NULL DEFAULT 'retry_same' COMMENT 'after abandoning: the same gateway again, or the next carrier',
  `answered_action` enum('label','hangup') NOT NULL DEFAULT 'label' COMMENT 'verifier: an answered call the rule fires on is labelled, or hung up',
  `answered_wait_ms` int(10) unsigned NOT NULL DEFAULT 0 COMMENT 'verifier: wait for an answered call (0 = wait_ms)',
  `tone_check` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'listen for fake ringback on answered calls the rule matches',
  `redial` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'redial answered calls the rule fires on through the B2BUA (answered_action when not hairpinned)',
  `enabled` tinyint(1) NOT NULL DEFAULT 1,
  `description` varchar(255) NOT NULL DEFAULT '',
  `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_fas_guard` (`rule`,`gwgroupid`,`network`,`trigger_label`,`require_label`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='FAS guard rules: abandon and retry on the same gateway';

CREATE TABLE IF NOT EXISTS `dsip_lcr_fas_guard_log` (
  `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `created_at` datetime(3) NOT NULL DEFAULT current_timestamp(3),
  `call_id` varchar(255) NOT NULL,
  `token` char(10) NOT NULL DEFAULT '' COMMENT 'cert-URL token of the attempt (dsip_stirshaken_verification.token)',
  `carrier` varchar(64) NOT NULL DEFAULT '',
  `gwid` int(10) unsigned NOT NULL DEFAULT 0,
  `network` varchar(8) NOT NULL DEFAULT '',
  `rule_id` int(10) unsigned NOT NULL DEFAULT 0 COMMENT 'dsip_lcr_fas_guard.id',
  `rule` enum('verifier','media') NOT NULL,
  `detail` varchar(255) NOT NULL DEFAULT '',
  `action` enum('retried','answered','limit') NOT NULL COMMENT 'retried: cancelled and sent again; answered: matched after answer; limit: max_retries used',
  `attempt` tinyint(3) unsigned NOT NULL DEFAULT 0 COMMENT '0 = the first attempt on this gateway',
  PRIMARY KEY (`id`),
  KEY `idx_fas_guard_log_call` (`call_id`),
  KEY `idx_fas_guard_log_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='FAS guard decisions, written as they happen';

-- htable fasgl: label code -> label, for every label an enabled verifier rule names.
-- The code (CRC32 of the label) is how the feed and Kamailio name a label; trig = 1 when
-- some rule triggers on it (the feed then also flags the token for a decision).
CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS `dsip_lcr_fas_guard_labels` AS
SELECT CAST(CRC32(`x`.`label`) AS CHAR) AS `code`, `x`.`label` AS `label`, MAX(`x`.`trig`) AS `trig`
FROM (SELECT `trigger_label` AS `label`, 1 AS `trig` FROM `dsip_lcr_fas_guard`
      WHERE `rule` = 'verifier' AND `enabled` = 1
      UNION ALL
      SELECT `require_label`, 0 FROM `dsip_lcr_fas_guard`
      WHERE `rule` = 'verifier' AND `enabled` = 1 AND `require_label` <> '') `x`
GROUP BY `x`.`label`;

-- htable fasgv: "<gwid>:<network>" -> enabled verifier rule ids ("3,7"); gwid 0 = every
-- carrier. A gwgroup is expanded to its gateways (a gateway is also in LCR-generated
-- lists, so Kamailio keys on the branch's gateway, never on a gwgroup).
CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS `dsip_lcr_fas_guard_v` AS
SELECT CONCAT(IFNULL(`g`.`gwid`, 0), ':', `r`.`network`) AS `scope_key`,
       GROUP_CONCAT(`r`.`id` ORDER BY `r`.`id`) AS `rule_ids`
FROM `dsip_lcr_fas_guard` `r`
LEFT JOIN `dr_gw_lists` `l` ON `l`.`id` = `r`.`gwgroupid`
LEFT JOIN `dr_gateways` `g` ON FIND_IN_SET(`g`.`gwid`, `l`.`gwlist`) > 0
WHERE `r`.`rule` = 'verifier' AND `r`.`enabled` = 1 AND (`r`.`gwgroupid` = 0 OR `g`.`gwid` IS NOT NULL)
GROUP BY `scope_key`;

-- htable fasgr: verifier rule id ->
--   "trigger_code:require_code:wait_ms:max_retries:action:answered_action:answered_wait_ms:tone_check:redial"
-- (require_code 0 = no requirement)
CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS `dsip_lcr_fas_guard_r` AS
SELECT CAST(`id` AS CHAR) AS `rule_id`,
       CONCAT(CRC32(`trigger_label`), ':', IF(`require_label` = '', 0, CRC32(`require_label`)), ':',
              `wait_ms`, ':', `max_retries`, ':', `action`, ':', `answered_action`, ':',
              IF(`answered_wait_ms` > 0, `answered_wait_ms`, `wait_ms`), ':', `tone_check`, ':', `redial`) AS `rule_val`
FROM `dsip_lcr_fas_guard` WHERE `rule` = 'verifier' AND `enabled` = 1;

-- htable fasgm: "<gwid>:<media label>" -> "rule_id:max_retries:action:tone_check:redial";
-- gwid 0 = every carrier
CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS `dsip_lcr_fas_guard_m` AS
SELECT CONCAT(IFNULL(`g`.`gwid`, 0), ':', `r`.`trigger_label`) AS `scope_key`,
       CONCAT(MIN(`r`.`id`), ':', MIN(`r`.`max_retries`), ':', MIN(`r`.`action`), ':', MAX(`r`.`tone_check`), ':',
              MAX(`r`.`redial`)) AS `rule_val`
FROM `dsip_lcr_fas_guard` `r`
LEFT JOIN `dr_gw_lists` `l` ON `l`.`id` = `r`.`gwgroupid`
LEFT JOIN `dr_gateways` `g` ON FIND_IN_SET(`g`.`gwid`, `l`.`gwlist`) > 0
WHERE `r`.`rule` = 'media' AND `r`.`enabled` = 1 AND (`r`.`gwgroupid` = 0 OR `g`.`gwid` IS NOT NULL)
GROUP BY `scope_key`;

-- htable fasgmip: media IP -> label, for labels an enabled media rule names. An exact IP
-- is its own key; a /24 or /16 range is keyed "a.b.c." / "a.b." (other prefix lengths
-- are not matched).
CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS `dsip_lcr_fas_guard_mip` AS
SELECT CASE
         WHEN `l`.`ip_addr` NOT LIKE '%/%' THEN `l`.`ip_addr`
         WHEN `l`.`ip_addr` LIKE '%/24' THEN CONCAT(SUBSTRING_INDEX(`l`.`ip_addr`, '.', 3), '.')
         ELSE CONCAT(SUBSTRING_INDEX(`l`.`ip_addr`, '.', 2), '.')
       END AS `ip_key`,
       MAX(`r`.`trigger_label`) AS `label`
FROM `dsip_media_ip_labels` `l`
JOIN `dsip_lcr_fas_guard` `r` ON `r`.`rule` = 'media' AND `r`.`enabled` = 1
  AND `r`.`trigger_label` = TRIM(TRAILING '?' FROM `l`.`label`)
WHERE `l`.`ip_addr` NOT LIKE '%:%'
  AND (`l`.`ip_addr` NOT LIKE '%/%' OR `l`.`ip_addr` LIKE '%/24' OR `l`.`ip_addr` LIKE '%/16')
GROUP BY `ip_key`;

-- htable fasgb: "<gwid>:<network>" -> 1 where a verifier rule redials answered calls
-- (gwid 0 = every carrier): Kamailio hairpins those calls through the B2BUA
CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS `dsip_lcr_fas_guard_b` AS
SELECT CONCAT(IFNULL(`g`.`gwid`, 0), ':', `r`.`network`) AS `scope_key`, '1' AS `redial`
FROM `dsip_lcr_fas_guard` `r`
LEFT JOIN `dr_gw_lists` `l` ON `l`.`id` = `r`.`gwgroupid`
LEFT JOIN `dr_gateways` `g` ON FIND_IN_SET(`g`.`gwid`, `l`.`gwlist`) > 0
WHERE `r`.`rule` = 'verifier' AND `r`.`enabled` = 1 AND `r`.`redial` = 1
  AND (`r`.`gwgroupid` = 0 OR `g`.`gwid` IS NOT NULL)
GROUP BY `scope_key`;
