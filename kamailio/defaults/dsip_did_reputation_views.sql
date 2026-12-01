-- Objects Kamailio's didrep/didname/didrepallow htables load, plus the indexes
-- the didrepinbound cron job's query needs. Idempotent; apply before the sbc
-- role starts with real-time reputation on (kamailio.cfg: WITH_DID_REPUTATION,
-- on unless WITHOUT_DID_REPUTATION is defined in kamailio_local.cfg), e.g.
--   mysql kamailio < kamailio/defaults/dsip_did_reputation_views.sql
-- Not part of resources/schema/fork_schema.sql, which is generated from host
-- dumps (resources/schema/generate.py) and is not edited by hand.
-- Requires dsip_did_reputation_cache, acc and missed_calls.

-- didrep: caller IDs worth acting on. 'dno' outranks the derived risk: a
-- Do-Not-Originate number never places calls, so a call from it is spoofed.
-- Failed lookups (lookup_error) are never a verdict. 'caution' is not loaded:
-- nothing acts on it. Rows older than 90 days age out of enforcement, so a
-- stale listing cannot lock a number in indefinitely (the cron job re-reads a
-- number that calls again once its row is past the cache's freshness window).
CREATE OR REPLACE SQL SECURITY INVOKER VIEW `dsip_did_reputation_h` AS
  SELECT `orig_tn`,
         IF(`dno_listed` = 1, 'dno', `risk`) AS `verdict`
  FROM `dsip_did_reputation_cache`
  WHERE `lookup_error` = ''
    AND `looked_up_at` >= NOW() - INTERVAL 90 DAY
    AND (`dno_listed` = 1 OR `risk` = 'spam');

-- didname: Hiya's display name, used ahead of a CNAM dip. Hiya's category and
-- reputation labels are not names, so those fall through to the CNAM dip.
-- Third-party text lands in a SIP From header: restricted to a safe charset,
-- sanitized first and then tested for emptiness, trimmed after truncation.
CREATE OR REPLACE SQL SECURITY INVOKER VIEW `dsip_did_name_h` AS
  SELECT `orig_tn`, `name`
  FROM (
    SELECT `orig_tn`,
           TRIM(LEFT(TRIM(REGEXP_REPLACE(`hiya_display_name`, '[^A-Za-z0-9 .,&''-]', '')), 32)) AS `name`,
           `hiya_display_name`
    FROM `dsip_did_reputation_cache`
    WHERE `lookup_error` = ''
      AND `looked_up_at` >= NOW() - INTERVAL 90 DAY
  ) AS `n`
  WHERE `name` <> ''
    AND LOWER(TRIM(`hiya_display_name`)) NOT IN (
        'no name available', 'business line', 'personal line', 'call center',
        'unknown', 'unknown caller', 'wireless caller', 'unavailable', 'private',
        'private number', 'anonymous', 'restricted', 'out of area', 'toll free',
        'toll-free', 'scam likely', 'potential spam', 'spam risk', 'spam',
        'telemarketer', 'fraud', 'robocall', 'suspected spam', 'unidentified',
        'not available', 'blocked');

-- didrepallow: numbers an operator has cleared (e.g. after a redress request).
-- Checked before any action, and the cron job never looks these up again.
CREATE TABLE IF NOT EXISTS `dsip_did_reputation_allow` (
  `orig_tn` varchar(16) NOT NULL COMMENT 'bare E164 with country code, no + -- same key as dsip_did_reputation_cache',
  `reason` varchar(255) NOT NULL DEFAULT '',
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`orig_tn`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- The cron job's recent-callers query (did_reputation.recent_inbound_callers)
-- filters method/calltype by equality and ranges on time; acc's existing
-- indexes put cdr_id between method and time, so without these it scans every
-- INVITE row each minute. Online, non-blocking.
ALTER TABLE `acc`
  ADD INDEX IF NOT EXISTS `idx_didrep_recent` (`calltype`, `method`, `time`),
  ALGORITHM=INPLACE, LOCK=NONE;
ALTER TABLE `missed_calls`
  ADD INDEX IF NOT EXISTS `idx_didrep_recent` (`calltype`, `method`, `time`),
  ALGORITHM=INPLACE, LOCK=NONE;
