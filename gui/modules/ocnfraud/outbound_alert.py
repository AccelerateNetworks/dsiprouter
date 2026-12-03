"""
Outbound caller-ID reputation alerts for customer trunks.

A customer's outbound calls can be busied out or rejected by terminating
carriers (or their analytics) when the caller ID is labelled spam, while the
same call through another carrier goes through: the customer sees an odd 486
or a dead call and nothing on our side explains it. This job looks up the
caller IDs a configured customer trunk (PBX gwgroup) used recently in
CallerAPI (did_reputation.lookup(): cached 90 days, 1 credit per new number)
and emails that customer's contacts about the numbers that come back flagged,
once per number and verdict.

Site configuration (settings.py, never in the repo -- customer contacts are
site data):

  DID_REPUTATION_OUTBOUND_ALERTS = {'<gwgroupid>': ['ops@example.net'], ...}
  DID_REPUTATION_OUTBOUND_RISKS = ('spam',)          # add 'caution' to include
                                                     # complaint-only numbers
  DID_REPUTATION_OUTBOUND_MONTHLY_BUDGET = 6000      # CallerAPI credits this
                                                     # host may spend per month
  DID_REPUTATION_OUTBOUND_PER_RUN = 150              # credits per run at most
  DID_REPUTATION_OUTBOUND_BCC = 'noc@example.net'    # optional internal copy
  DID_REPUTATION_OUTBOUND_REALERT_DAYS = 7           # quiet period per number

Mail goes out through the carrier mailbox (CARRIER_SMTP_*), the account the
carrier_email module already sends with.

Run from cron on the host carrying the trunks (lcr):
  cd /opt/dsiprouter/gui && /opt/dsiprouter/venv/bin/python -m modules.ocnfraud.outbound_alert run
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import argparse
import smtplib
from datetime import datetime, timedelta
from email.mime.text import MIMEText

import settings

from .db import connection
from . import did_reputation as rep

LOOKBACK_MINUTES = 30
REALERT_DAYS = 7

CREATE_SQL = """
CREATE TABLE IF NOT EXISTS dsip_did_reputation_outbound_alert (
  orig_tn     VARCHAR(20)  NOT NULL,
  gwgroupid   VARCHAR(10)  NOT NULL,
  risk        VARCHAR(16)  NOT NULL,
  detail      VARCHAR(255) NOT NULL DEFAULT '',
  alerted_at  DATETIME     NOT NULL,
  PRIMARY KEY (orig_tn, gwgroupid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
COMMENT='Outbound caller IDs already reported to a customer trunk as flagged by CallerAPI (gui/modules/ocnfraud/outbound_alert.py)'
"""

# Distinct caller IDs per configured trunk, most recent first: answered rows in
# acc and failed attempts in missed_calls.
RECENT_SQL = """
SELECT src_user, MAX(time) AS last_seen FROM (
  SELECT src_user, time FROM acc
   WHERE method = 'INVITE' AND src_gwgroupid = %(gwg)s AND time >= NOW() - INTERVAL %(mins)s MINUTE
  UNION ALL
  SELECT src_user, time FROM missed_calls
   WHERE method = 'INVITE' AND src_gwgroupid = %(gwg)s AND time >= NOW() - INTERVAL %(mins)s MINUTE
) x GROUP BY src_user ORDER BY last_seen DESC
"""

CALLS_SQL = """
SELECT time, dst_ouser, lcr_carrier, sip_code, sip_reason FROM (
  SELECT time, dst_ouser, lcr_carrier, sip_code, sip_reason FROM acc
   WHERE method = 'INVITE' AND src_gwgroupid = %(gwg)s AND src_user IN %(users)s
     AND time >= NOW() - INTERVAL 1 DAY
  UNION ALL
  SELECT time, dst_ouser, lcr_carrier, sip_code, sip_reason FROM missed_calls
   WHERE method = 'INVITE' AND src_gwgroupid = %(gwg)s AND src_user IN %(users)s
     AND time >= NOW() - INTERVAL 1 DAY
) x ORDER BY time DESC LIMIT 8
"""


def _setting(name, default):
    return getattr(settings, name, default)


def _spent_this_month(cur):
    cur.execute("SELECT COUNT(*) AS n FROM dsip_did_reputation_cache "
                "WHERE looked_up_at >= DATE_FORMAT(NOW(), '%%Y-%%m-01')")
    return int(cur.fetchone()['n'])


def _variants(orig_tn):
    """The forms a caller ID appears in as src_user."""
    ten = orig_tn[1:] if len(orig_tn) == 11 and orig_tn.startswith('1') else orig_tn
    return (orig_tn, '+' + orig_tn, ten)


def _flags(row):
    out = []
    if row.get('dno_listed'):
        out.append('Do-Not-Originate list' + (f" ({row['dno_type']})" if row.get('dno_type') else ''))
    if (row.get('hiya_reputation_level') or '').upper() == 'SPAM':
        out.append('Hiya: SPAM' + (f" (shown as \"{row['hiya_display_name']}\")" if row.get('hiya_display_name') else ''))
    elif (row.get('hiya_profile_icon') or '').upper() == 'WARN':
        out.append('Hiya: warning icon')
    if row.get('youmail_listed'):
        out.append('YouMail spam list')
    if row.get('ba_listed'):
        out.append('Blacklist Alliance' + (f" ({row['ba_codes']})" if row.get('ba_codes') else ''))
    if row.get('callerapi_complaints'):
        out.append(f"{row['callerapi_complaints']} complaint(s)"
                   + (f", last {row['callerapi_last_complaint']}" if row.get('callerapi_last_complaint') else ''))
    return out


def _fmt_number(orig_tn):
    return '+' + orig_tn if len(orig_tn) == 11 else orig_tn


def _compose(gwg, flagged, calls_by_tn):
    n = len(flagged)
    subject = (f"Caller ID reputation: {n} outbound number{'s' if n != 1 else ''} "
               f"flagged as spam")
    lines = [
        "Hello,",
        "",
        ("The caller ID below was" if n == 1 else f"These {n} caller IDs were") +
        " used on your outbound calls through us and" +
        (" is" if n == 1 else " are") + " currently flagged by the reputation sources CallerAPI checks.",
        "Terminating carriers and phone apps act on these labels: calls from a flagged",
        "number can be shown as \"Spam Likely\", sent to voicemail, rejected or answered",
        "with a busy signal (486) on some routes while the same call completes on others.",
        "",
    ]
    for row in flagged:
        tn = row['orig_tn']
        lines.append(f"{_fmt_number(tn)}  ({row['risk']})")
        for f in _flags(row):
            lines.append(f"    - {f}")
        calls = calls_by_tn.get(tn) or []
        if calls:
            lines.append("    Recent calls (last 24 h, newest first):")
            for c in calls:
                lines.append(f"      {c['time']:%Y-%m-%d %H:%M}  to {c['dst_ouser']}  "
                             f"{c['sip_code']} {c['sip_reason']}".rstrip())
        lines.append("")
    lines += [
        "Labels like these usually clear after the number's owner registers it with the",
        "analytics providers (for example through the Free Caller Registry, freecallerregistry.com)",
        "or disputes the label with the listing party.",
        "",
        f"Checked {datetime.now():%Y-%m-%d %H:%M %Z}".rstrip() + "; a number is reported again at most once a week.",
    ]
    return subject, "\n".join(lines) + "\n"


def _send(recipients, subject, body):
    msg = MIMEText(body, 'plain', 'utf-8')
    sender = settings.CARRIER_SMTP_USER
    msg['From'] = sender
    msg['To'] = ', '.join(recipients)
    msg['Subject'] = subject
    bcc = _setting('DID_REPUTATION_OUTBOUND_BCC', '') or getattr(settings, 'CARRIER_FORWARD_EMAIL', '')
    rcpts = list(recipients) + ([bcc] if bcc and bcc not in recipients else [])
    with smtplib.SMTP(settings.CARRIER_SMTP_SERVER, int(settings.CARRIER_SMTP_PORT), timeout=30) as s:
        s.ehlo()
        s.starttls()
        s.ehlo()
        s.login(settings.CARRIER_SMTP_USER, settings.CARRIER_SMTP_PASS)
        s.sendmail(sender, rcpts, msg.as_string())


def run(dry_run=False, lookback_minutes=LOOKBACK_MINUTES):
    targets = _setting('DID_REPUTATION_OUTBOUND_ALERTS', {}) or {}
    if not targets:
        print('outbound_alert: DID_REPUTATION_OUTBOUND_ALERTS not set, nothing to do')
        return 0
    risks = set(_setting('DID_REPUTATION_OUTBOUND_RISKS', ('spam',)))
    budget = int(_setting('DID_REPUTATION_OUTBOUND_MONTHLY_BUDGET', 6000))
    per_run = int(_setting('DID_REPUTATION_OUTBOUND_PER_RUN', 150))

    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(CREATE_SQL)
            remaining = max(0, min(per_run, budget - _spent_this_month(cur)))

    sent = 0
    for gwg, recipients in targets.items():
        gwg = str(gwg)
        recipients = [recipients] if isinstance(recipients, str) else list(recipients)
        with connection() as conn:
            with conn.cursor() as cur:
                cur.execute(RECENT_SQL, {'gwg': gwg, 'mins': int(lookback_minutes)})
                users = [r['src_user'] for r in cur.fetchall()]
        tns = list(dict.fromkeys(t for t in (rep.normalize_tn(u) for u in users) if t))
        if not tns:
            continue

        cached = rep.get_cached_many(tns)
        rows = {}
        for tn in tns:
            row = cached.get(tn)
            fresh = row is not None and not row.get('lookup_error') and row['looked_up_at'] is not None \
                and (datetime.now() - row['looked_up_at']).days < rep.CACHE_MAX_AGE_DAYS
            if not fresh:
                if remaining <= 0 or not rep.configured():
                    continue
                row = rep.lookup(tn)
                remaining -= 1
                if row is None or row.get('global_error'):
                    # bad key or no credits: every further lookup would fail the same way
                    remaining = 0
                    continue
            if row and not row.get('lookup_error'):
                rows[tn] = row

        flagged_all = [r for r in rows.values() if r['risk'] in risks]
        if not flagged_all:
            continue

        with connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT orig_tn, risk, alerted_at FROM dsip_did_reputation_outbound_alert "
                            "WHERE gwgroupid = %(gwg)s AND orig_tn IN %(tns)s",
                            {'gwg': gwg, 'tns': tuple(r['orig_tn'] for r in flagged_all)})
                done = {r['orig_tn']: r for r in cur.fetchall()}
        # a number is reported at most once per quiet period, whatever its verdict does
        quiet = int(_setting('DID_REPUTATION_OUTBOUND_REALERT_DAYS', REALERT_DAYS))
        flagged = [r for r in flagged_all
                   if r['orig_tn'] not in done
                   or datetime.now() - done[r['orig_tn']]['alerted_at'] >= timedelta(days=quiet)]
        if not flagged:
            continue

        calls_by_tn = {}
        with connection() as conn:
            with conn.cursor() as cur:
                for r in flagged:
                    cur.execute(CALLS_SQL, {'gwg': gwg, 'users': _variants(r['orig_tn'])})
                    calls_by_tn[r['orig_tn']] = cur.fetchall()

        subject, body = _compose(gwg, flagged, calls_by_tn)
        if dry_run:
            print(f'--- gwgroup {gwg} -> {", ".join(recipients)} (dry run, not sent)')
            print('Subject: ' + subject)
            print(body)
            continue
        _send(recipients, subject, body)
        sent += 1
        with connection() as conn:
            with conn.cursor() as cur:
                for r in flagged:
                    cur.execute(
                        "INSERT INTO dsip_did_reputation_outbound_alert (orig_tn, gwgroupid, risk, detail, alerted_at) "
                        "VALUES (%(tn)s, %(gwg)s, %(risk)s, %(detail)s, NOW()) "
                        "ON DUPLICATE KEY UPDATE risk = VALUES(risk), detail = VALUES(detail), alerted_at = NOW()",
                        {'tn': r['orig_tn'], 'gwg': gwg, 'risk': r['risk'],
                         'detail': '; '.join(_flags(r))[:255]})
        print(f'outbound_alert: gwgroup {gwg}: reported {len(flagged)} number(s)')
    return sent


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='cmd', required=True)
    p_run = sub.add_parser('run', help='look up recent outbound caller IDs and email the flagged ones')
    p_run.add_argument('--dry-run', action='store_true', help='print the emails instead of sending (lookups still happen)')
    p_run.add_argument('--lookback', type=int, default=LOOKBACK_MINUTES, help='minutes of calls to consider')
    args = parser.parse_args()
    run(dry_run=args.dry_run, lookback_minutes=args.lookback)
