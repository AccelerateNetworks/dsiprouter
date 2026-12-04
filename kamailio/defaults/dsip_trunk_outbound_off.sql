-- Trunks (source gateway groups) whose outbound calling is switched off.
-- Kamailio loads it into the trkoff htable (route[TRUNK_OUTBOUND_GATE]); written by
-- scripts/trunk_outbound.py. Per host, not replicated: each router is switched on
-- its own, so switch a trunk off on every router its PBX can send calls to.
CREATE TABLE IF NOT EXISTS `dsip_trunk_outbound_off` (
    `gwgroupid` varchar(16) NOT NULL COMMENT 'dr_gw_lists.id of the source trunk',
    `reason` varchar(128) NOT NULL DEFAULT 'off',
    `set_by` varchar(64) NOT NULL DEFAULT '',
    `set_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`gwgroupid`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4;
