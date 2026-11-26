DROP TABLE IF EXISTS `dsip_cert_spc_cache`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `dsip_cert_spc_cache` (
    `x5u` varchar(512) NOT NULL,
    `ocn_code` varchar(64) NOT NULL DEFAULT '',
    `subject_name` varchar(255) NOT NULL DEFAULT '',
    `fetched_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `fetch_error` varchar(255) NOT NULL DEFAULT '',
    PRIMARY KEY (`x5u`(255))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;

-- Caches the Service Provider Code (SPC) pulled from the TNAuthList X.509v3
-- extension (RFC 8226, OID 1.3.6.1.5.5.7.1.26) of the certificate served at
-- a given x5u -- see modules/ocnfraud/cert_spc.py. For most US carriers the
-- SPC is the OCN (or a directly-derived code); this is the cryptographically
-- bound source of truth, not a guess from the cert URL's hostname/filename.
-- subject_name is the cert's Subject Organization (falling back to Common
-- Name) -- a human-readable carrier name pulled from the same certificate
-- fetch, used to label signers that never resolve to a known OCN/registry
-- entry. fetch_error is set (and ocn_code/subject_name left blank) when the
-- fetch/parse failed, so a broken or unreachable cert URL isn't retried
-- every single cron run -- see cert_spc.py's max_age_days cache window.
