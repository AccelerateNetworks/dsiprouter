DROP TABLE IF EXISTS `ocn_registry`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `ocn_registry` (
    `ocn_code` varchar(16) NOT NULL,
    `carrier_name` varchar(255) NOT NULL DEFAULT '',
    `robocall_mitigation_contact_name` varchar(255) NOT NULL DEFAULT '',
    `robocall_mitigation_contact_email` varchar(255) NOT NULL DEFAULT '',
    `robocall_mitigation_contact_phone` varchar(64) NOT NULL DEFAULT '',
    `robocall_mitigation_contact_address` varchar(512) NOT NULL DEFAULT '',
    `registered_agent_email` varchar(255) NOT NULL DEFAULT '',
    `notes` varchar(1024) NOT NULL DEFAULT '',
    `updated_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`ocn_code`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;

-- Seed with the OCNs already identified as attesting fraudulent/spam traffic.
-- Contacts for 258K and 991K are unknown -- confirm via the FCC Robocall
-- Mitigation Database (https://fccprod.servicenowservices.com/rmd) filed
-- under each OCN before drafting a first-notice email for them.
-- Seed rows removed before commit: site data (phone numbers, contacts,
-- carrier decisions) lives in the database only. See docs/site-ops/DATA_SYNC.md.