-- AI Call Screening (Kamailio/dSIPRouter side) -- Stage 1 CPU-only triage
-- schema. Applied by hand: mysql kamailio < schema.sql
-- Idempotent (CREATE TABLE IF NOT EXISTS / INSERT IGNORE) so it's safe to
-- re-run.

-- Keyed on dr_gateways.gwid, NOT dr_rules.ruleid. This build's drouting module
-- (kamailio 5.8.3, see src/modules/drouting/drouting.c's param table) only
-- exposes ruri_avp and attrs_avp -- there is no rule_id_avp, so a matched
-- dr_rules row's ruleid is never available post-do_routing() without an
-- extra blocking DB lookup. $avp(dr_attrs)'s first field (the matched
-- GATEWAY's gwid) IS already populated for free by do_routing(), and is the
-- exact mechanism CNAM_LOOKUP_PBX_SINCH already keys off of (gwid 58). Each
-- customer's inbound DID(s) normally resolve to that customer's own PBX
-- gateway, so gwid is a faithful per-route/per-tenant boundary for the
-- filter_mode / caller-list config below.
-- gwid is VARCHAR, not INT, even though it's numeric (dr_gateways.gwid) --
-- Kamailio's htable module requires a dbtable-backed htable's KEY column to
-- be a string type (confirmed the hard way: ht_db_load_table() refuses to
-- load a table whose key column is a true integer type, "key type must be
-- string"). Every other dbtable-backed htable in kamailio.cfg already
-- follows this (e.g. dsip_tn_attest_cache.orig_tn is varchar(64) despite
-- holding phone numbers) -- this just matches that existing convention.
-- escalation_enabled is per-gwid, matching filter_mode's granularity --
-- added after the global-only ai_screening_settings.escalation_enabled
-- toggle turned out too coarse in practice (turning it on affected every
-- gwid with filter_mode enabled, not just the one route being tested).
-- The global key stays as a master kill-switch (both must be '1'/1 for a
-- given call to actually escalate) -- see route[AI_TRIAGE].
CREATE TABLE IF NOT EXISTS route_filter_config (
    gwid                VARCHAR(16) NOT NULL PRIMARY KEY,   -- dr_gateways.gwid, as a string
    filter_mode         ENUM('none','all_unknown','caller_list') NOT NULL DEFAULT 'none',
    escalation_enabled  TINYINT(1) NOT NULL DEFAULT 0,
    notes               VARCHAR(255) NOT NULL DEFAULT '',
    updated_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3 COLLATE=utf8mb3_general_ci;

-- lookup_key is a generated column, not a second "real" field: the htable
-- module requires the FIRST `cols` entry to be a unique per-row key when
-- loading a dbtable into an htable (see htable_admin.xml), but gwid alone
-- repeats across many callers here. A composite "gwid|e164" key lets this
-- still load as one O(1) in-memory htable lookup instead of a per-call SQL
-- query. This means e164_pattern is matched EXACTLY (a specific caller ID),
-- not as a leading-digits prefix -- prefix matching would need multiple
-- lookups per call (one per possible prefix length) or a real DB query, and
-- exact-match already covers "screen everyone except these known numbers".
CREATE TABLE IF NOT EXISTS route_caller_list (
    id           INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    gwid         INT UNSIGNED NOT NULL,
    e164_pattern VARCHAR(32) NOT NULL,   -- exact caller E.164, bare digits (e.g. 12065550100)
    list_type    ENUM('allow','deny') NOT NULL,
    lookup_key   VARCHAR(48) GENERATED ALWAYS AS (CONCAT(gwid, '|', e164_pattern)) STORED,
    UNIQUE KEY lookup_key_uniq (lookup_key),
    KEY gwid_idx (gwid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3 COLLATE=utf8mb3_general_ci;

-- consent_invalid is NOT a per-gwid property: gwid 58 (pbx.example.net) is
-- BOTH the real PBX destination for that tenant's ordinary inbound traffic
-- AND where dr_rules.ruleid=68 (prefix +12065550199, the "Rule 67" canary)
-- happens to route. A gwid-level flag would have wrongly marked every real
-- call to pbx.example.net as consent-invalid. This is keyed on the DIALED
-- E.164 instead -- the same thing kamailio.cfg's ATTEST_DOWNGRADE_CHECK
-- already checks via its hardcoded $var(is_rule67) three-form string
-- compare -- so any number known to be unassigned to a real subscriber can
-- be added here without a cfg edit.
CREATE TABLE IF NOT EXISTS unassigned_numbers (
    e164   VARCHAR(32) NOT NULL PRIMARY KEY,   -- bare-digits E.164, e.g. 12065550199
    notes  VARCHAR(255) NOT NULL DEFAULT ''
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3 COLLATE=utf8mb3_general_ci;

CREATE TABLE IF NOT EXISTS ai_screening_result (
    id                       BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    call_id                  VARCHAR(255) NOT NULL,
    e164                     VARCHAR(32) NOT NULL,
    gwid                     INT UNSIGNED,
    stage1_classification    ENUM('ALLOW','REJECT','AMBIGUOUS') NOT NULL,
    stage2_classification    VARCHAR(32) DEFAULT NULL,   -- populated later by the GPU-side
                                                          -- orchestrator (gpu.example.net);
                                                          -- NULL here means stage 2 never ran
    transcript               MEDIUMTEXT DEFAULT NULL,
    compliance_flags         JSON DEFAULT NULL,
    consent_invalid_override TINYINT(1) NOT NULL DEFAULT 0,   -- dialed number was in unassigned_numbers
    created_at               TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY call_id_idx (call_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3 COLLATE=utf8mb3_general_ci;

-- Single-row-per-key settings table backing the ai_screening_settings htable
-- (same dbtable-backed-htable pattern already used by dsip_maintmode / dsip_lcr
-- -- see kamailio.cfg's existing modparam("htable","htable","maintmode=>...")).
CREATE TABLE IF NOT EXISTS ai_screening_settings (
    setting_key   VARCHAR(64) NOT NULL PRIMARY KEY,
    setting_value VARCHAR(255) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3 COLLATE=utf8mb3_general_ci;

-- gpu_slots_url is deliberately an invalid placeholder (port 0), not a
-- guessed real-looking port -- slots_poller.py fails loudly/obviously on
-- it rather than silently polling the wrong endpoint. Set the real value
-- via: ai_screening_cli.py set-gpu-slots-url http://gpu.example.net:<port>/slots
INSERT IGNORE INTO ai_screening_settings (setting_key, setting_value) VALUES
    ('escalation_enabled', '0'),
    ('gpu_target_host', 'gpu.example.net'),
    ('gpu_slots_available', '1'),
    ('gpu_slots_url', 'http://gpu.example.net:0/slots');

-- Seed: pbx.example.net's PBX (gwid 58) gets a route_filter_config row so
-- an admin can turn screening on for it later; filter_mode starts at 'none'
-- (Phase 1 ships inert by default -- see kamailio.cfg's escalation_enabled).
-- Seed rows removed before commit: site data (phone numbers, contacts,
-- carrier decisions) lives in the database only. See docs/site-ops/DATA_SYNC.md.
-- Seed: +12065550199 ("Rule 67") is the number kamailio.cfg's
-- ATTEST_DOWNGRADE_CHECK already treats as unassigned to any real
-- subscriber ($var(is_rule67)) -- any claimed prior consent/business
-- relationship for a call dialed to this number is automatically invalid.
-- Seed rows removed before commit: site data (phone numbers, contacts,
-- carrier decisions) lives in the database only. See docs/site-ops/DATA_SYNC.md.