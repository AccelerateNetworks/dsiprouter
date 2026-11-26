DROP TABLE IF EXISTS `dsip_shaken_log`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `dsip_shaken_log` (
    `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
    `callid` varchar(255) NOT NULL DEFAULT '',
    `from_tag` varchar(128) NOT NULL DEFAULT '',
    `to_tag` varchar(128) NOT NULL DEFAULT '',
    `orig_tn` varchar(64) NOT NULL DEFAULT '',
    `dest_tn` varchar(64) NOT NULL DEFAULT '',
    `attest` varchar(4) NOT NULL DEFAULT '',
    `ocn_code` varchar(16) NOT NULL DEFAULT '',
    `x5u` varchar(512) NOT NULL DEFAULT '',
    `identity_jwt` text,
    `verified` tinyint(1) NOT NULL DEFAULT '0',
    `created` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `dsip_shaken_log_callid_uniq` (`callid`),
    KEY `dsip_shaken_log_ocn` (`ocn_code`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;
