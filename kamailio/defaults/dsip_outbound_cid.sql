-- Outbound caller-ID sanitization (route[OUTBOUND_CID_CHECK] in kamailio.cfg,
-- data from scripts/outbound_cid.py). Idempotent: safe to run again.
--
-- A customer call (PBX/trunk -> carrier) whose From number cannot exist is
-- refused with 603 when outbound_cid.action is 2, logged only at 1. "Cannot
-- exist" is decided from public numbering data and from a routing lookup
-- cache, never from reputation. A number with no data is allowed and queued.

-- nanp: also used by route[DID_REP_NANP] on hosts with DID reputation (see
-- dsip_did_reputation_views.sql, same definition). Filled nightly by
-- scripts/nanp_refresh.py.
CREATE TABLE IF NOT EXISTS `dsip_nanp_npa` (
  `npa` char(3) NOT NULL,
  `nxxmap` varchar(800) NOT NULL DEFAULT '-',
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`npa`)
) ENGINE=InnoDB DEFAULT CHARSET=ascii;

-- One row per caller ID we have a verdict for. tn is 11 digits (1NPANXXXXXX).
-- status..last_modified are copied as the routing lookup returned them
-- (status e.g. Active, Pooled, Working, Not active); exch_status is the
-- exchange's state in the public numbering data (assigned, unassigned,
-- unknown). verdict:
--   valid         an active or pooled record exists
--   invalid       the number cannot exist (format, area code or exchange not
--                 assigned, or no routing record at all for its exchange)
--   unverifiable  the lookup has no record but the exchange is assigned
--                 (Canadian numbers, numbers never ported or pooled): never blocked
CREATE TABLE IF NOT EXISTS `dsip_cid_routing` (
  `tn` varchar(16) NOT NULL,
  `status` varchar(32) NOT NULL DEFAULT '',
  `spid` varchar(16) NOT NULL DEFAULT '',
  `sp_name` varchar(96) NOT NULL DEFAULT '',
  `ocn` varchar(8) NOT NULL DEFAULT '',
  `lata` varchar(8) NOT NULL DEFAULT '',
  `lata_name` varchar(64) NOT NULL DEFAULT '',
  `state` varchar(4) NOT NULL DEFAULT '',
  `rate_center` varchar(64) NOT NULL DEFAULT '',
  `lrn` varchar(16) NOT NULL DEFAULT '',
  `last_modified` varchar(32) NOT NULL DEFAULT '',
  `exch_status` varchar(32) NOT NULL DEFAULT '',
  `verdict` enum('valid','invalid','unverifiable') NOT NULL,
  `reason` varchar(64) NOT NULL DEFAULT '',
  `source` varchar(32) NOT NULL DEFAULT '' COMMENT 'numbering (public data only) or the routing lookup used',
  `looked_up_at` datetime DEFAULT NULL COMMENT 'when the routing lookup ran; NULL = public data only',
  `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`tn`),
  KEY `idx_verdict` (`verdict`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- Caller IDs seen on outbound calls that have no routing lookup yet.
CREATE TABLE IF NOT EXISTS `dsip_cid_lookup_queue` (
  `tn` varchar(16) NOT NULL,
  `gwgroupid` varchar(10) NOT NULL DEFAULT '',
  `calls` int(10) unsigned NOT NULL DEFAULT 0,
  `first_seen` datetime NOT NULL,
  `last_seen` datetime NOT NULL,
  PRIMARY KEY (`tn`),
  KEY `idx_last_seen` (`last_seen`)
) ENGINE=InnoDB DEFAULT CHARSET=ascii;

-- Operator allow list: these caller IDs are never refused, whatever the data
-- says (numbers we or a customer hold, data errors). tn is 11 digits, or the
-- caller ID exactly as sent for a non-NANP one.
CREATE TABLE IF NOT EXISTS `dsip_outbound_cid_allow` (
  `tn` varchar(32) NOT NULL,
  `reason` varchar(255) NOT NULL DEFAULT '',
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`tn`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- htable ocidblk: invalid caller IDs. htable ocidallow: the allow list plus
-- every inbound DID routed here (dr_rules group 9000, +1 and 10 digits).
CREATE OR REPLACE SQL SECURITY INVOKER VIEW `dsip_outbound_cid_block_h` AS
  SELECT r.`tn` AS `tn`, r.`reason` AS `reason`
  FROM `dsip_cid_routing` r
  WHERE r.`verdict` = 'invalid'
    AND NOT EXISTS (SELECT 1 FROM `dsip_outbound_cid_allow` a WHERE a.`tn` = r.`tn`);

CREATE OR REPLACE SQL SECURITY INVOKER VIEW `dsip_outbound_cid_allow_h` AS
  SELECT a.`tn` AS `tn`, LEFT(a.`reason`, 64) AS `reason` FROM `dsip_outbound_cid_allow` a
  UNION
  SELECT DISTINCT SUBSTR(d.`prefix`, 2) AS `tn`, 'inbound DID' AS `reason`
  FROM `dr_rules` d
  WHERE d.`groupid` = 9000 AND d.`prefix` REGEXP '^\\+1[2-9][0-9]{2}[2-9][0-9]{6}$'
    AND NOT EXISTS (SELECT 1 FROM `dsip_outbound_cid_allow` a2 WHERE a2.`tn` = SUBSTR(d.`prefix`, 2));
