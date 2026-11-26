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


def archiveStaleQualityFlags():
    """
    Auto-disable active flags older than 24 hours, then archive flags that have
    been disabled (enabled=0) for at least 30 minutes.
    Runs via dsiprouter_cron.py every 30 minutes.
    """
    db = DummySession()
    try:
        db = startSession()

        # Disable active flags older than 24 hours.
        # updated_at = updated_at preserves the original timestamp so the row
        # immediately qualifies for the 30-minute archive window below without
        # triggering ON UPDATE CURRENT_TIMESTAMP.
        db.execute(text(
            "UPDATE dsip_lcr_carrier_quality "
            "SET enabled = 0, updated_at = updated_at "
            "WHERE enabled = 1 AND updated_at < NOW() - INTERVAL 24 HOUR"
        ))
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
            "WHERE enabled = 0 AND updated_at < NOW() - INTERVAL 30 MINUTE"
        ))

        db.execute(text(
            "DELETE FROM dsip_lcr_carrier_quality "
            "WHERE enabled = 0 AND updated_at < NOW() - INTERVAL 30 MINUTE"
        ))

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
