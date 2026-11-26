DROP TABLE IF EXISTS `ocn_blocklist`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `ocn_blocklist` (
    `ocn_code` varchar(16) NOT NULL DEFAULT '',
    `value` varchar(8) NOT NULL DEFAULT '1',
    `blocked_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `blocked_by` varchar(128) NOT NULL DEFAULT '',
    `reason` varchar(255) NOT NULL DEFAULT '',
    `key_type` varchar(64) NOT NULL DEFAULT '0',
    `value_type` varchar(64) NOT NULL DEFAULT '0',
    PRIMARY KEY (`ocn_code`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;

-- Enforced OCN blocklist, loaded into the kamailio "ocnblock" htable.
-- Rows here cause route[STIRSHAKEN_INBOUND] to reject matching calls with a
-- SIP 608. This table is intentionally NOT written by any automated job --
-- only the ocn_block.py CLI (run manually) inserts here, after a human has
-- confirmed the 8-day escalation deadline passed with no adequate reply.
