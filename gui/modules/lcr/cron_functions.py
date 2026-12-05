import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from sqlalchemy.sql import text
from shared import debugException
from database import startSession, DummySession


def activatePendingRatedecks():
    """
    Activate pending ratedeck batches whose effective_date has passed and
    trigger a full LCR sync if any batches were activated.
    Runs via dsiprouter_cron.py every 15 minutes.
    """
    db = DummySession()
    try:
        db = startSession()

        from modules.lcr.routes import _activate_pending_ratedecks, _ensure_tables
        _ensure_tables(db)
        activated, _ = _activate_pending_ratedecks(db)

        if not activated:
            return

        # Full LCR sync so Kamailio drouting + htables reflect the new rates.
        # We use a Flask test_request_context so sync_to_kamailio() can run
        # outside a real HTTP request without calling initApp() (which would
        # delete the dsiprouter unix socket and block on the UltraDict semaphore).
        try:
            sys.path.insert(0, '/opt/dsiprouter/gui')
            sys.path.insert(0, '/etc/dsiprouter/gui')
            from dsiprouter import app
            from flask import session as flask_session
            with app.test_request_context('/lcr/sync', method='POST'):
                flask_session['logged_in'] = True
                flask_session['username']  = 'cron'
                from modules.lcr.routes import sync_to_kamailio
                sync_to_kamailio()
        except Exception as sync_ex:
            # Batches are already activated in the DB — routing will stay on old
            # rates until the next manual sync or cron restart.
            debugException(sync_ex)

    except Exception as ex:
        debugException(ex)
        try:
            db.rollback()
            db.flush()
        except Exception:
            pass
    finally:
        db.close()


# First id an SBC writes into dsip_lcr_carrier_quality; rows below it there are
# replicated from the LCR host and belong to it.
SBC_QUALITY_ID_FLOOR = 900000000


def ownedQualityIdFloor(db):
    """Lowest dsip_lcr_carrier_quality id this host wrote: 0 on the LCR host
    (it owns every row), SBC_QUALITY_ID_FLOOR where the table's AUTO_INCREMENT
    was raised past it (the SBC, which also holds the LCR host's rows)."""
    row = db.execute(text(
        "SELECT AUTO_INCREMENT FROM information_schema.TABLES "
        "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'dsip_lcr_carrier_quality'"
    )).first()
    nxt = int(row[0]) if row and row[0] is not None else 0
    return SBC_QUALITY_ID_FLOOR if nxt >= SBC_QUALITY_ID_FLOOR else 0


def archiveStaleQualityFlags():
    """
    Auto-disable active flags older than 24 hours, then archive flags that have
    been disabled (enabled=0) for at least 30 minutes.
    Runs via dsiprouter_cron.py every 30 minutes.

    dsip_lcr_carrier_quality replicates from the LCR host to the SBC, and the
    SBC also writes its own flags into it from ids 900000000 up (its
    AUTO_INCREMENT is raised there). Each host may only age out the rows it
    wrote: the LCR host's later UPDATE/DELETE of a row the SBC already moved
    stops replication (1032), and archive ids written on both hosts collide
    (1062). The archive table is therefore per host and not replicated.
    """
    db = DummySession()
    try:
        db = startSession()
        floor = ownedQualityIdFloor(db)

        # Disable active flags older than 24 hours.
        # updated_at = updated_at preserves the original timestamp so the row
        # immediately qualifies for the 30-minute archive window below without
        # triggering ON UPDATE CURRENT_TIMESTAMP.
        db.execute(text(
            "UPDATE dsip_lcr_carrier_quality "
            "SET enabled = 0, updated_at = updated_at "
            "WHERE enabled = 1 AND updated_at < NOW() - INTERVAL 24 HOUR "
            "  AND id >= :floor"
        ), {'floor': floor})
        db.commit()

        db.execute(text(
            "INSERT INTO dsip_lcr_carrier_quality_archive "
            "  (original_id, lrn, phone_number, carrier_id, reason_code, "
            "   description, call_id, flag_count, created_at, updated_at, enabled, "
            "   media_ip, advertised_ip, actual_ip) "
            "SELECT id, lrn, phone_number, carrier_id, reason_code, "
            "       description, call_id, flag_count, created_at, updated_at, enabled, "
            "       media_ip, advertised_ip, actual_ip "
            "FROM dsip_lcr_carrier_quality "
            "WHERE enabled = 0 AND updated_at < NOW() - INTERVAL 30 MINUTE "
            "  AND id >= :floor"
        ), {'floor': floor})

        db.execute(text(
            "DELETE FROM dsip_lcr_carrier_quality "
            "WHERE enabled = 0 AND updated_at < NOW() - INTERVAL 30 MINUTE "
            "  AND id >= :floor"
        ), {'floor': floor})

        db.commit()

    except Exception as ex:
        debugException(ex)
        try:
            db.rollback()
            db.flush()
        except Exception:
            pass
    finally:
        db.close()
