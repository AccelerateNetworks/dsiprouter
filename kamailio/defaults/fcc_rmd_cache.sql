DROP TABLE IF EXISTS `fcc_rmd_cache`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `fcc_rmd_cache` (
    `id` int(10) unsigned NOT NULL AUTO_INCREMENT,
    `rmd_number` varchar(32) NOT NULL DEFAULT '',
    `frn` varchar(32) NOT NULL DEFAULT '',
    `business_name` varchar(255) NOT NULL DEFAULT '',
    `business_address` varchar(512) NOT NULL DEFAULT '',
    `other_dba_names` text,
    `previous_dba_names` text,
    `contact_name` varchar(255) NOT NULL DEFAULT '',
    `contact_email` varchar(255) NOT NULL DEFAULT '',
    `contact_title` varchar(255) NOT NULL DEFAULT '',
    `contact_department` varchar(255) NOT NULL DEFAULT '',
    `contact_address` varchar(512) NOT NULL DEFAULT '',
    `contact_phone` varchar(64) NOT NULL DEFAULT '',
    `contact_phone_ext` varchar(16) NOT NULL DEFAULT '',
    `implementation` varchar(128) NOT NULL DEFAULT '',
    `last_updated` varchar(32) NOT NULL DEFAULT '',
    `filing_url` varchar(512) NOT NULL DEFAULT '',
    `synced_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `email_fetched_at` datetime DEFAULT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `fcc_rmd_cache_rmd_number_uniq` (`rmd_number`),
    KEY `fcc_rmd_cache_business_name` (`business_name`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4;
/*!40101 SET character_set_client = @saved_cs_client */;

-- Local cache of the FCC Robocall Mitigation Database CSV export
-- (https://fccprod.servicenowservices.com/api/x_g_fmc_rmd/rmd/csv_download),
-- refreshed daily -- see modules/ocnfraud/rmd.py. Upserted (ON DUPLICATE KEY
-- UPDATE) keyed on rmd_number rather than a blind truncate+reload, because
-- contact_email is NOT part of the bulk CSV (confirmed against its columns)
-- and must survive a refresh -- see below.
--
-- contact_email/email_fetched_at are populated lazily, on demand, by
-- fetching the individual record's public Service Portal page
-- (/api/now/sp/page?id=rmd_form&table=...&sys_id=...), which exposes a
-- "Contact Email" field the bulk CSV omits. Only fetched for records a
-- search actually surfaces (a handful per search), not all ~11k rows, to
-- avoid hammering the FCC's server for data nobody asked for.
--
-- IMPORTANT: this table has no OCN column because the RMD itself has no OCN
-- field -- it's keyed by FRN (FCC Registration Number) and business name,
-- an entirely separate identifier system from OCN. There is no authoritative
-- public OCN->RMD crosswalk. The only way to connect the two here is:
-- ocn_registry.carrier_name (a name a human already associated with the OCN)
-- -> fuzzy search against business_name/other_dba_names/previous_dba_names
-- in this table. Treat matches as candidates to review, not a certain link.
