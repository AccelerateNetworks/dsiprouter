"""
Shared reconciliation utilities for carrier CDR comparison.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import math
from datetime import datetime, timedelta
from sqlalchemy.sql import text

from shared import IO, debugException
from database import startSession, DummySession
import settings


LOCAL_IP = settings.CARRIER_LOCAL_IP


def billed_minutes(duration_secs):
    """6-second billing increment, returns minutes."""
    if not duration_secs or duration_secs <= 0:
        return 0.0
    return math.ceil(duration_secs / 6.0) * 6.0 / 60.0


def date_range(days=None):
    """Return (start, end) datetime covering the last N days (defaults to CARRIER_RECON_DAYS)."""
    if days is None:
        days = settings.CARRIER_RECON_DAYS
    end = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    start = end - timedelta(days=days)
    return start, end


def get_our_cdrs(db, carrier_name, start, end):
    """Return {sip_call_id: row} for our CDR records for a carrier in the date range."""
    rows = db.execute(text("""
        SELECT sip_call_id, duration, lrn, src_username, lcr_carrier, call_start_time
        FROM cdrs
        WHERE lcr_carrier = :carrier
          AND call_start_time >= :start
          AND call_start_time < :end
          AND duration > 0
    """), {'carrier': carrier_name, 'start': start, 'end': end}).all()

    cdrs = {}
    for r in rows:
        cdrs[r.sip_call_id] = r
    return cdrs


def get_ratedeck_for_carrier(db, carrier_name):
    """Return [(dest_code, intra_rate, inter_rate), ...] sorted longest-prefix first."""
    rows = db.execute(text("""
        SELECT rd.dest_code, rd.intra_rate, rd.inter_rate
        FROM dsip_lcr_carriers lc
        JOIN dsip_lcr_ratedeck rd ON rd.carrier_id = lc.id AND rd.enabled = 1
        WHERE lc.name = :carrier
        ORDER BY LENGTH(rd.dest_code) DESC
    """), {'carrier': carrier_name}).all()
    return [(r.dest_code, float(r.intra_rate or 0), float(r.inter_rate or 0)) for r in rows]


def lookup_rate(rates, lrn, src=''):
    """Longest-prefix rate lookup. Returns rate-per-minute or 0.0."""
    lrn_s = str(lrn or '').replace('+', '')
    src_s = str(src or '').replace('+', '')
    lrn_npa = lrn_s[1:4] if len(lrn_s) >= 4 else ''
    src_npa = src_s[1:4] if len(src_s) >= 4 else ''
    is_intra = bool(lrn_npa and src_npa and lrn_npa == src_npa)
    for dest_code, intra, inter in rates:
        if lrn_s.startswith(dest_code):
            return intra if is_intra else inter
    return 0.0


def store_reconciliation(db, carrier, period_start, period_end,
                         our_cost, carrier_cost, call_count,
                         matched, unmatched, source_file=None):
    """Insert a reconciliation result row. Returns (status, discrepancy)."""
    discrepancy = round(carrier_cost - our_cost, 6)
    status = 'flagged' if abs(discrepancy) >= settings.CARRIER_RECON_ALERT_THRESHOLD else 'ok'
    db.execute(text("""
        INSERT INTO dsip_carrier_reconciliation
          (carrier, period_start, period_end, our_cost, carrier_cost, discrepancy,
           call_count, matched_calls, unmatched_calls, status, source_file)
        VALUES
          (:carrier, :ps, :pe, :oc, :cc, :disc,
           :cnt, :matched, :unmatched, :status, :src)
    """), {
        'carrier': carrier,
        'ps': period_start,
        'pe': period_end,
        'oc': round(our_cost, 6),
        'cc': round(carrier_cost, 6),
        'disc': discrepancy,
        'cnt': call_count,
        'matched': matched,
        'unmatched': unmatched,
        'status': status,
        'src': source_file,
    })
    db.commit()
    return status, discrepancy


def send_discrepancy_alert(carrier, period_start, period_end,
                           our_cost, carrier_cost, discrepancy,
                           call_count, matched, unmatched, source_file=None):
    """Email the internal alert address when a discrepancy exceeds the alert threshold."""
    try:
        from util.notifications import sendEmail
        direction = 'overcharging us' if discrepancy > 0 else 'undercharging us'
        body = (
            f"Carrier CDR Reconciliation Alert\n"
            f"{'='*40}\n"
            f"Carrier:      {carrier}\n"
            f"Period:       {period_start.date()} to {period_end.date()}\n"
            f"Source:       {source_file or 'API'}\n\n"
            f"Our cost:     ${our_cost:,.4f}\n"
            f"Carrier cost: ${carrier_cost:,.4f}\n"
            f"Discrepancy:  ${abs(discrepancy):,.4f} ({direction})\n\n"
            f"Calls total:  {call_count}\n"
            f"Matched:      {matched}\n"
            f"Unmatched:    {unmatched} (carrier billed, no local record)\n\n"
            f"Review dsip_carrier_reconciliation table for details."
        )
        sendEmail(
            recipients=[settings.CARRIER_FORWARD_EMAIL],
            text_body=body,
            subject=f"CDR Discrepancy: {carrier} ${abs(discrepancy):,.2f}",
            sender=f"dSIPRouter <{settings.CARRIER_SMTP_USER}>",
        )
    except Exception as ex:
        debugException(ex)
