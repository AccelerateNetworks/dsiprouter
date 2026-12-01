-- Views Kamailio's htables load from dsip_did_reputation_cache
-- (gui/modules/ocnfraud/did_reputation.py). htable loads strings only.
-- Requires dsip_did_reputation_cache. Idempotent; both must exist at startup.

-- didrep: caller IDs worth acting on. 'dno' outranks the derived risk: a
-- Do-Not-Originate number never places calls, so a call from it is spoofed.
-- Failed lookups (lookup_error) are never a verdict.
CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS `dsip_did_reputation_h` AS
  SELECT `orig_tn`,
         IF(`dno_listed` = 1, 'dno', `risk`) AS `verdict`
  FROM `dsip_did_reputation_cache`
  WHERE `lookup_error` = ''
    AND (`dno_listed` = 1 OR `risk` IN ('spam', 'caution'));

-- didname: Hiya's display name, used ahead of a CNAM dip. Hiya's category
-- labels are not names, so those fall through to the CNAM dip instead.
-- Third-party text lands in a SIP From header: restricted to a safe charset.
CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS `dsip_did_name_h` AS
  SELECT `orig_tn`,
         LEFT(TRIM(REGEXP_REPLACE(`hiya_display_name`, '[^A-Za-z0-9 .,&''-]', '')), 32) AS `name`
  FROM `dsip_did_reputation_cache`
  WHERE `lookup_error` = ''
    AND `hiya_display_name` <> ''
    AND `hiya_display_name` NOT IN ('No name available', 'Business Line', 'Personal Line',
                                    'Call Center', 'Unknown', 'Unknown Caller', 'Wireless Caller');
