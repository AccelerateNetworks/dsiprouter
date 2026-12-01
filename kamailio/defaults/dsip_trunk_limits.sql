-- Carrier trunk capacity for kamailio.cfg WITH_TRUNK_LIMITS (htable trunk_limit).
-- One row per carrier signaling IP; rows sharing `trunk` share one limit.
-- max_calls is THIS host's share of the carrier's limit: the table is not
-- replicated. Rows are site data, inserted on each host and never committed.
-- After editing rows: kamcmd htable.reload trunk_limit
-- Idempotent: kamailio's htable needs both objects to exist at startup.
CREATE TABLE IF NOT EXISTS `dsip_trunk_limits` (
  `ip` varchar(64) NOT NULL,
  `trunk` varchar(64) NOT NULL,
  `max_calls` int(10) unsigned NOT NULL,
  `description` varchar(255) NOT NULL DEFAULT '',
  PRIMARY KEY (`ip`),
  KEY `idx_trunk` (`trunk`),
  CONSTRAINT `chk_trunk_name` CHECK (`trunk` NOT LIKE '%,%' AND `trunk` <> '')
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- htable loads every column as a string
CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS `dsip_trunk_limits_h` AS
  SELECT `ip`, `trunk`, CAST(`max_calls` AS char) AS `max_calls`
  FROM `dsip_trunk_limits`;
