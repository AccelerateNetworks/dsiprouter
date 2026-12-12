SET @saved_sql_mode = @@sql_mode;
SET sql_mode = 'STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION';
DELIMITER ;;
-- Turns acc rows into cdrs rows. Kamailio runs it from an rtimer every 300 s.
-- Copies LRN, LATA, carrier, OCN, dialed number, final SIP code and PDD from
-- the acc INVITE row. Failed calls get a 0-second row with their code; answered
-- calls get a row once a BYE for the dialog is in acc.
-- Only one run at a time (GET_LOCK): a run that outlives Kamailio's db timeout
-- is retried on a new connection, and two runs would insert the same calls.
-- Each call's INSERT + acc UPDATE is one transaction; an error there rolls that
-- call back (tried again next run) and the loop goes on. Any other error ends
-- the run and releases the lock.
-- CREATE OR REPLACE: no window where the procedure is missing, and a failed
-- create leaves the old one in place
CREATE OR REPLACE PROCEDURE `kamailio_cdrs`()
proc: BEGIN
  DECLARE done        INT DEFAULT 0;
  DECLARE bye_record  INT DEFAULT 0;
  DECLARE v_id            INT UNSIGNED;
  DECLARE v_src_user      VARCHAR(255);
  DECLARE v_src_domain    VARCHAR(255);
  DECLARE v_dst_user      VARCHAR(255);
  DECLARE v_dst_domain    VARCHAR(255);
  DECLARE v_callid        VARCHAR(255);
  DECLARE v_from_tag      VARCHAR(255);
  DECLARE v_to_tag        VARCHAR(255);
  DECLARE v_src_ip        VARCHAR(255);
  DECLARE v_calltype      VARCHAR(255);
  DECLARE v_lrn           VARCHAR(255);
  DECLARE v_lata          VARCHAR(255);
  DECLARE v_lcr_carrier   VARCHAR(255);
  DECLARE v_lcr_ocn       VARCHAR(255);
  DECLARE v_media_ip      VARCHAR(255);
  DECLARE v_src_gwgroupid VARCHAR(10);
  DECLARE v_dst_gwgroupid VARCHAR(10);
  DECLARE v_inv_time      DATETIME;
  DECLARE v_bye_time      DATETIME;
  DECLARE v_sip_code      CHAR(3);
  DECLARE v_invite_ts     INT;
  DECLARE v_ring_ts       INT;
  DECLARE v_pdd           SMALLINT UNSIGNED;
  DECLARE v_duration      INT;
  DECLARE v_cdr_id        INT UNSIGNED;
  DECLARE v_lock          INT;
  DECLARE v_stamped       INT UNSIGNED;

  DECLARE inv_cursor CURSOR FOR
    SELECT id, src_user, src_domain, dst_user, dst_domain, time, callid,
           from_tag, to_tag, src_ip, calltype, src_gwgroupid, dst_gwgroupid,
           lrn, lata, lcr_carrier, lcr_ocn, sip_code, invite_ts, ring_ts,
           media_ip
    FROM acc
    WHERE method = 'INVITE'
      AND cdr_id = '0'
      -- nothing older than 2 days ever gains a BYE; rescanning those made runs
      -- slow enough to hit Kamailio's db timeout
      AND time >= NOW() - INTERVAL 2 DAY;

  DECLARE CONTINUE HANDLER FOR SQLSTATE '02000' SET done = 1;
  DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
      DO RELEASE_LOCK('kamailio_cdrs');
      RESIGNAL;
    END;

  SET v_lock = GET_LOCK('kamailio_cdrs', 0);
  IF v_lock IS NULL OR v_lock <> 1 THEN
    LEAVE proc;
  END IF;

  OPEN inv_cursor;
  fetch_loop: LOOP
    SET done = 0;
    FETCH inv_cursor INTO v_id, v_src_user, v_src_domain, v_dst_user, v_dst_domain,
      v_inv_time, v_callid, v_from_tag, v_to_tag, v_src_ip, v_calltype,
      v_src_gwgroupid, v_dst_gwgroupid,
      v_lrn, v_lata, v_lcr_carrier, v_lcr_ocn,
      v_sip_code, v_invite_ts, v_ring_ts,
      v_media_ip;
    IF done THEN
      LEAVE fetch_loop;
    END IF;

    -- the cursor was read at OPEN: skip a row an earlier call of this run
    -- already stamped (an in-dialog INVITE of a dialog just turned into a cdr)
    SET v_stamped = NULL;
    SELECT cdr_id INTO v_stamped FROM acc WHERE id = v_id;
    SET done = 0;
    IF v_stamped IS NULL OR v_stamped <> 0 THEN
      ITERATE fetch_loop;
    END IF;

    IF v_ring_ts > 0 AND v_invite_ts > 0 AND v_ring_ts >= v_invite_ts THEN
      SET v_pdd = LEAST(65535, v_ring_ts - v_invite_ts);
    ELSE
      SET v_pdd = 0;
    END IF;

    IF v_sip_code LIKE '2%' OR v_sip_code = '' THEN
      SET bye_record = 0;
      -- first BYE of the dialog from either side, preferring one that got 200
      SELECT 1, time
      INTO bye_record, v_bye_time
      FROM acc
      WHERE method = 'BYE'
        AND callid = v_callid
        AND ((from_tag = v_from_tag AND to_tag = v_to_tag)
             OR (from_tag = v_to_tag AND to_tag = v_from_tag))
      ORDER BY (sip_code = '200') DESC, time ASC
      LIMIT 1;
      SET done = 0;

      IF bye_record = 1 THEN
        SET v_duration = GREATEST(0, UNIX_TIMESTAMP(v_bye_time) - UNIX_TIMESTAMP(v_inv_time));
        call_tx: BEGIN
          DECLARE EXIT HANDLER FOR SQLEXCEPTION ROLLBACK;
          START TRANSACTION;
          INSERT INTO cdrs (src_username, src_domain, dst_username, dst_domain,
                            call_start_time, duration, sip_call_id, sip_from_tag,
                            sip_to_tag, src_ip, created, calltype,
                            src_gwgroupid, dst_gwgroupid,
                            lrn, lata, lcr_carrier, lcr_ocn, orig_dst_user,
                            sip_code, pdd, media_ip)
          VALUES (v_src_user, v_src_domain, v_dst_user, v_dst_domain,
                  v_inv_time, v_duration,
                  v_callid, v_from_tag, v_to_tag, v_src_ip, NOW(),
                  v_calltype, v_src_gwgroupid, v_dst_gwgroupid,
                  v_lrn, v_lata, v_lcr_carrier, v_lcr_ocn, v_dst_user,
                  '200', v_pdd, COALESCE(v_media_ip, ''));
          SET v_cdr_id = LAST_INSERT_ID();
          -- the INVITE and BYE rows of this dialog; a BYE or re-INVITE sent
          -- by the called party carries the tags swapped
          UPDATE acc
          SET cdr_id = v_cdr_id
          WHERE callid = v_callid
            AND ((from_tag = v_from_tag AND to_tag = v_to_tag)
                 OR (from_tag = v_to_tag AND to_tag = v_from_tag));
          COMMIT;
        END call_tx;
      END IF;

    ELSE
      call_tx_failed: BEGIN
        DECLARE EXIT HANDLER FOR SQLEXCEPTION ROLLBACK;
        START TRANSACTION;
        INSERT INTO cdrs (src_username, src_domain, dst_username, dst_domain,
                          call_start_time, duration, sip_call_id, sip_from_tag,
                          sip_to_tag, src_ip, created, calltype,
                          src_gwgroupid, dst_gwgroupid,
                          lrn, lata, lcr_carrier, lcr_ocn, orig_dst_user,
                          sip_code, pdd, media_ip)
        VALUES (v_src_user, v_src_domain, v_dst_user, v_dst_domain,
                v_inv_time, 0,
                v_callid, v_from_tag, v_to_tag, v_src_ip, NOW(),
                v_calltype, v_src_gwgroupid, v_dst_gwgroupid,
                v_lrn, v_lata, v_lcr_carrier, v_lcr_ocn, v_dst_user,
                v_sip_code, v_pdd, COALESCE(v_media_ip, ''));
        SET v_cdr_id = LAST_INSERT_ID();
        -- by row id: sibling attempts of the same call share callid and tags
        UPDATE acc SET cdr_id = v_cdr_id WHERE id = v_id;
        COMMIT;
      END call_tx_failed;
    END IF;
  END LOOP fetch_loop;
  CLOSE inv_cursor;
  DO RELEASE_LOCK('kamailio_cdrs');
END ;;
DELIMITER ;
SET sql_mode = @saved_sql_mode;
