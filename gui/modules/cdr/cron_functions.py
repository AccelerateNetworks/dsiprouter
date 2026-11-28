from datetime import datetime, timedelta
from shared import debugException
from database import startSession, DummySession, dSIPCDRInfo
from modules.api.api_routes import generateCDRS

# how far back the first report of an endpoint group goes (no last_sent yet)
FIRST_REPORT_LOOKBACK = timedelta(days=1)


def sendCdrReport(gwgroupid):
    db = DummySession()

    try:
        db = startSession()

        cdr_info = db.query(dSIPCDRInfo).filter(dSIPCDRInfo.gwgroupid == gwgroupid).first()
        if cdr_info is None:
            return

        # Whole seconds: last_sent is stored without fractions, so a fractional
        # `now` would be rounded and the boundary second sent twice.
        now = datetime.now().replace(microsecond=0)
        dt_from = cdr_info.last_sent or (now - FIRST_REPORT_LOOKBACK)
        if dt_from >= now:
            return

        # Completed calls, by when their CDR row was written, in [last_sent, now).
        # Windowing on call_start_time lost calls: kamailio_cdrs() folds a call
        # into cdrs only after it ends (and runs every 5 minutes), so a call
        # still up at `now` got a start time before the next window.
        # generateCDRS() takes dt_from/dt_to since upstream bb337d4a; the old
        # dtfilter= keyword raised TypeError and no report was sent.
        sent = generateCDRS(gwgroupid=gwgroupid, report_type='csv', send_email=True,
                            dt_from=dt_from, dt_to=now, nonCompletedCalls=False,
                            run_standalone=True, window='created')
        if sent is True:
            cdr_info.last_sent = now
            db.commit()

    except Exception as ex:
        debugException(ex)
        db.rollback()
        db.flush()
    finally:
        db.close()
