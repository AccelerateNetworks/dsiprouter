DROP TABLE IF EXISTS `dsip_ocn_cert_map`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `dsip_ocn_cert_map` (
    `x5u` varchar(512) NOT NULL DEFAULT '',
    `ocn_code` varchar(16) NOT NULL DEFAULT '',
    `key_type` varchar(64) NOT NULL DEFAULT '0',
    `value_type` varchar(64) NOT NULL DEFAULT '0',
    PRIMARY KEY (`x5u`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;

-- Exact x5u (cert URL, as it appears in the Identity header's JOSE header)
-- -> attesting OCN code. Loaded into the kamailio "ocncertmap" htable (see
-- kamailio.cfg modparam) and looked up with an exact $sht() key match in
-- route[STIRSHAKEN_INBOUND].
--
-- Deliberately exact-match, not substring/regex: x5u comes from an
-- untrusted caller-supplied SIP header, so matching it against a live SQL
-- query or regex built from request data would be an injection/ReDoS risk.
-- An O(1) hash lookup against a curated list of cert URLs we've actually
-- observed and confirmed avoids that entirely. The tradeoff is that a
-- carrier rotating to a new cert file (new filename/hash) won't be
-- recognized until someone adds the new x5u here after seeing it in a
-- flagged call -- acceptable for a first version since it only affects
-- catching a *known-bad* OCN under a *new* cert, not false-blocking
-- anyone.
--
-- Some carriers self-host certs with the OCN visible in the path
-- (Carrier X). Others sign through a shared third-party CDN where only the
-- specific cert file -- not the domain -- identifies the carrier (Carrier Y
-- signs through the shared cdn.cnxcdn.com host used by other tenants too,
-- so a new cnxcdn.com cert must never be assumed to belong to the same
-- carrier without separately confirming it).
-- Seed rows removed before commit: site data (phone numbers, contacts,
-- carrier decisions) lives in the database only. See docs/site-ops/DATA_SYNC.md.
-- Carrier Z and Carrier W x5u values are not yet confirmed from
-- a captured Identity header -- add rows here once a real sample from each
-- is on hand (see ocn_registry.notes for the same caveat).
