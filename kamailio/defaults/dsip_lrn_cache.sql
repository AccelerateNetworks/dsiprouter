DROP TABLE IF EXISTS `dsip_lrn_cache`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
-- One row per calling number ever dipped against BulkVS's LRN service
-- (see gui/modules/ocnfraud/lrn.py). This is the ANI's *carrier of record* --
-- who hosts the number -- which is NOT the same thing as who originated the
-- call. A number hosted on Telnyx can be presented as caller ID by an
-- originator that has nothing to do with Telnyx; that distinction is the whole
-- reason this table exists separately from dsip_shaken_log.ocn_code (the OCN
-- that actually *signed* the call).
--
-- `lectype` is BulkVS's carrier category, taken verbatim from the dip:
-- IPES / CLEC / ILEC / RBOC / WIRELESS / PCS / OTHER. IPES is the
-- interconnected-VoIP category the LRN_IPES_CHECK route keys on.
--
-- A dip that returns no OCN at all (ocn_code = '' with no dip_error) means the
-- ANI is not allocated to any carrier in the LERG -- the API answers HTTP 200
-- with nulls and echoes the input back as the LRN. That is a distinct, and
-- much stronger, spoofing signal than "hosted at a VoIP carrier"; keep the two
-- apart when reading this table.
CREATE TABLE `dsip_lrn_cache` (
    `orig_tn` varchar(16) NOT NULL COMMENT 'bare E164 with country code, no + -- e.g. 12065550101',
    `lrn` varchar(16) NOT NULL DEFAULT '' COMMENT 'location routing number; equals orig_tn when unallocated',
    `ocn_code` varchar(16) NOT NULL DEFAULT '' COMMENT 'OCN serving the LRN; empty = unallocated ANI',
    `lec_name` varchar(255) NOT NULL DEFAULT '' COMMENT 'carrier name, verbatim from the dip',
    `lec_type` varchar(16) NOT NULL DEFAULT '' COMMENT 'IPES|CLEC|ILEC|RBOC|WIRELESS|PCS|OTHER',
    `lata` varchar(16) NOT NULL DEFAULT '',
    `rate_center` varchar(64) NOT NULL DEFAULT '',
    `state` varchar(8) NOT NULL DEFAULT '',
    `dipped_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `dip_error` varchar(255) NOT NULL DEFAULT '' COMMENT 'non-empty = the dip failed; the other columns are then meaningless',
    PRIMARY KEY (`orig_tn`),
    KEY `idx_lec_type` (`lec_type`),
    KEY `idx_ocn_code` (`ocn_code`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;

DROP TABLE IF EXISTS `dsip_lrn_class_map`;
DROP VIEW IF EXISTS `dsip_lrn_class_map`;
-- Flattens dsip_lrn_cache into the single key/value shape Kamailio's htable
-- dbtable loader wants (cols='orig_tn,lrn_class'), the same way
-- dsip_dnid_lnp_mapping does for the DNID enrichment htable.
--
-- One token per caller ID, so route[LRN_IPES_CHECK] can branch without
-- re-deriving anything in config script:
--   'IPES'    -- carrier of record is an interconnected-VoIP carrier
--   'UNALLOC' -- dip succeeded, number is allocated to nobody in the LERG
--   otherwise -- the raw lectype (CLEC / ILEC / RBOC / WIRELESS / PCS / OTHER)
--
-- Rows whose dip failed are excluded entirely rather than mapped to some
-- placeholder: a failed dip tells you nothing about the caller, and a route
-- that cannot tell "dip failed" from "carrier is fine" would reject on an API
-- outage. Absent from the htable therefore always means "no usable answer",
-- which is the only safe default for an enforcement path.
CREATE VIEW `dsip_lrn_class_map` AS
SELECT `orig_tn` AS `orig_tn`,
       CASE
           WHEN `lec_type` = 'IPES' THEN 'IPES'
           WHEN `ocn_code` = '' THEN 'UNALLOC'
           ELSE `lec_type`
       END AS `lrn_class`
FROM `dsip_lrn_cache`
WHERE `dip_error` = '';
