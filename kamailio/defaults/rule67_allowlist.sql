-- Caller IDs exempt from the Rule 67 (+12065550199) rejects in kamailio.cfg:
-- route[RULE67_ONVOY_MISMATCH] and CNAM_LOOKUP_PBX_SINCH's Route Advance 503.
-- Loaded into the rule67allow htable; reload it after editing:
--   kamcmd htable.reload rule67allow
CREATE TABLE IF NOT EXISTS `rule67_allowlist` (
    `caller_tn` varchar(32) NOT NULL COMMENT 'bare 11-digit E164, no + -- e.g. 13035550100',
    `reason` varchar(255) NOT NULL DEFAULT '',
    `added_by` varchar(128) NOT NULL DEFAULT '',
    `added_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`caller_tn`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8;
-- Seed rows removed before commit: site data (phone numbers, contacts,
-- carrier decisions) lives in the database only. See docs/site-ops/DATA_SYNC.md.