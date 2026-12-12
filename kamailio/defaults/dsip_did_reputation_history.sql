-- Append-only history of every live CallerAPI DID reputation lookup
-- (see gui/modules/ocnfraud/did_reputation.py).
-- dsip_did_reputation_cache holds only the latest reading per number (PRIMARY KEY orig_tn);
-- this table preserves every prior verdict so reputation changes (e.g. before/after
-- Hiya redress) remain auditable permanently.
-- Not pruned: one row per paid lookup (~1-2 KB with the payload). With no
-- lookup cap (DID_REPUTATION_MONTHLY_BUDGET) it grows with lookups; if it must
-- be trimmed, delete by looked_up_at (indexed) in batches, keeping what an open
-- redress case still needs.
CREATE TABLE IF NOT EXISTS `dsip_did_reputation_history` (
    `id` bigint unsigned NOT NULL AUTO_INCREMENT,
    `orig_tn` varchar(16) NOT NULL COMMENT 'bare E164 with country code, no +',
    `risk` varchar(16) NOT NULL DEFAULT '' COMMENT 'derived verdict: spam|caution|clean|unknown',
    `hiya_display_name` varchar(255) NOT NULL DEFAULT '',
    `hiya_reputation_level` varchar(32) NOT NULL DEFAULT '',
    `hiya_profile_tag` varchar(64) NOT NULL DEFAULT '',
    `hiya_profile_icon` varchar(32) NOT NULL DEFAULT '',
    `hiya_line_type` varchar(64) NOT NULL DEFAULT '',
    `hiya_entity_type` varchar(32) NOT NULL DEFAULT '',
    `hiya_location` varchar(64) NOT NULL DEFAULT '',
    `callerapi_complaints` int NOT NULL DEFAULT 0,
    `callerapi_last_complaint` datetime DEFAULT NULL,
    `youmail_listed` tinyint NOT NULL DEFAULT 0,
    `ba_listed` tinyint NOT NULL DEFAULT 0,
    `ba_codes` varchar(255) NOT NULL DEFAULT '',
    `dno_listed` tinyint NOT NULL DEFAULT 0,
    `dno_type` varchar(16) NOT NULL DEFAULT '',
    `payload` mediumtext COMMENT 'full JSON response from CallerAPI',
    `looked_up_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `lookup_error` varchar(255) NOT NULL DEFAULT '',
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_tn_looked_up_at` (`orig_tn`, `looked_up_at`),
    KEY `idx_looked_up_at` (`looked_up_at`),
    KEY `idx_risk` (`risk`)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_general_ci;
