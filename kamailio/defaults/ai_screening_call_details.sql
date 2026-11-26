-- Per-call details the AI screening orchestrator (gpu.example.net)
-- tracks beyond ai_screening_result's verdict/transcript: who called, how long
-- screening took, whether the call was handed back to this SBC, and where.
-- Keyed on the same call_id as ai_screening_result (the inbound leg's
-- FreeSWITCH channel UUID on the GPU VM), which is also the value the
-- orchestrator sends as X-AI-Call-Id on the bridge-back INVITE (captured in
-- acc.x_ai_call_id).
--
-- A sibling table rather than new ai_screening_result columns: that table's
-- existing writer can't be inspected from here, and adding columns would break
-- it if its INSERT is positional. Nothing about ai_screening_result changes.
--
-- Written by the orchestrator (grant below), read by the dSIPRouter GUI's
-- AI Screening outcomes page (gui/modules/ai_screening/outcomes.py).
CREATE TABLE IF NOT EXISTS `ai_screening_call_details` (
    `call_id` varchar(255) NOT NULL,
    `caller_number` varchar(32) DEFAULT NULL,
    `caller_name` varchar(128) DEFAULT NULL,
    `duration_s` decimal(8,2) DEFAULT NULL COMMENT 'seconds spent in AI screening',
    `diverted_to_sbc` tinyint(1) DEFAULT NULL COMMENT '1 = bridged back toward sbc.example.net',
    `real_target` varchar(255) DEFAULT NULL COMMENT 'the SIP URI it was bridged back to',
    `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
    PRIMARY KEY (`call_id`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8;

GRANT SELECT, INSERT, UPDATE ON `kamailio`.`ai_screening_call_details` TO 'ai_screening'@'192.0.2.63';
