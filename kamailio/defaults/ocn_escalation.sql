DROP TABLE IF EXISTS `ocn_escalation`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `ocn_escalation` (
    `id` int(10) unsigned NOT NULL AUTO_INCREMENT,
    `ocn_code` varchar(16) NOT NULL DEFAULT '',
    `first_notice_sent_at` datetime DEFAULT NULL,
    `last_notice_sent_at` datetime DEFAULT NULL,
    `notice_count` int(10) unsigned NOT NULL DEFAULT '0',
    `deadline_at` datetime DEFAULT NULL,
    `status` enum('OPEN','AWAITING_REPLY','RESOLVED','READY_TO_BLOCK','BLOCKED') NOT NULL DEFAULT 'OPEN',
    `notes` varchar(1024) NOT NULL DEFAULT '',
    `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `ocn_escalation_ocn` (`ocn_code`),
    KEY `ocn_escalation_status` (`status`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;
