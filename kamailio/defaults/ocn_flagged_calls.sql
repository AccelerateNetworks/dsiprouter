DROP TABLE IF EXISTS `ocn_flagged_calls`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `ocn_flagged_calls` (
    `callid` varchar(255) NOT NULL,
    `ocn_code` varchar(16) NOT NULL DEFAULT '',
    `reason` varchar(255) NOT NULL DEFAULT '',
    `flagged_by` varchar(128) NOT NULL DEFAULT '',
    `flagged_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`callid`),
    KEY `ocn_flagged_calls_ocn` (`ocn_code`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8;
/*!40101 SET character_set_client = @saved_cs_client */;

-- A human-curated override for citing a call that reached a REAL inbound
-- route as escalation evidence -- normally excluded (see report.py's
-- EVIDENCE_SQL/module docstring: a call that landed on a real destination
-- is a weaker, easier-to-dispute claim than one that provably went nowhere
-- real). Flagging one here is a deliberate exception: the reason itself
-- supplies the missing evidentiary basis a human is vouching for (e.g.
-- "Invalid phone number" -- the caller ID is provably bogus regardless of
-- where the call landed). Only ever written by a human via the
-- signer-calls page (modules/ocnfraud/call_flags.py), never by any
-- automated detection.
