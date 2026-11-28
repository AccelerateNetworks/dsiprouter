from datetime import datetime
from shared import debugException
from database import startSession, DummySession, dSIPCDRInfo
from modules.api.api_routes import generateCDRS

def sendCdrReport(gwgroupid):
    db = DummySession()

    try:
        db = startSession()

        now = datetime.now()
        cdr_info = db.query(dSIPCDRInfo).filter(dSIPCDRInfo.gwgroupid == gwgroupid).first()
        # generateCDRS() takes dt_from/dt_to since upstream bb337d4a; the old
        # dtfilter= keyword raised TypeError and the report email never went out.
        # The window ends at `now`, which becomes last_sent, so calls are neither
        # skipped nor sent twice between runs.
        generateCDRS(gwgroupid=gwgroupid, report_type='csv', send_email=True,
                     dt_from=cdr_info.last_sent, dt_to=now, run_standalone=True)
        cdr_info.last_sent = now
        db.commit()

    except Exception as ex:
        debugException(ex)
        db.rollback()
        db.flush()
    finally:
        db.close()
