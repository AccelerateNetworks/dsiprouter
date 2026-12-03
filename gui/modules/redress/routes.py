"""
Public redress form for callers whose calls we blocked.

A call blocked on caller-ID reputation gets a 603+ (ATIS-1000099) whose Reason
header carries a redress URL and an id (route[SEND_603PLUS] in
stir-shaken.cfg). That URL leads here: a public page, no login, where the
caller (or their carrier) asks for a review. Each request is stored in
dsip_redress_requests and emailed to the site's support address.

Site settings (settings.py):
  DID_REP_REDRESS_NOTIFY = 'support@example.net'   # who gets the requests
  DID_REP_REDRESS_COMPANY = 'Example Telecom'       # name shown on the page
  Mail goes out through the carrier mailbox (CARRIER_SMTP_*).

Abuse limits: CSRF token, a hidden honeypot field, a minimum fill time, and
per-IP / per-number caps over the stored requests.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import re
import smtplib
import time
from email.mime.text import MIMEText
from email.utils import formataddr

from flask import Blueprint, render_template, request
from sqlalchemy.sql import text

import settings
from database import DummySession, startSession
from shared import IO, debugException

redress = Blueprint('redress', __name__)

MAX_PER_IP_HOUR = 3
MAX_PER_NUMBER_DAY = 3
MIN_FILL_SECONDS = 3

_DDL = """
CREATE TABLE IF NOT EXISTS dsip_redress_requests (
  id            INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  phone_number  VARCHAR(20)  NOT NULL,
  name          VARCHAR(128) NOT NULL DEFAULT '',
  email         VARCHAR(254) NOT NULL,
  callback      VARCHAR(32)  NOT NULL DEFAULT '',
  called_number VARCHAR(32)  NOT NULL DEFAULT '',
  call_time     VARCHAR(64)  NOT NULL DEFAULT '',
  ref_id        VARCHAR(32)  NOT NULL DEFAULT '',
  message       TEXT         NOT NULL,
  src_ip        VARCHAR(64)  NOT NULL DEFAULT '',
  user_agent    VARCHAR(255) NOT NULL DEFAULT '',
  notified      TINYINT(1)   NOT NULL DEFAULT 0,
  created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_rr_phone (phone_number, created_at),
  KEY idx_rr_ip (src_ip, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
COMMENT='Public redress requests for blocked calls (gui/modules/redress/routes.py)'
"""

EMAIL_RE = re.compile(r'^[^@\s<>"\',;]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$')
REF_RE = re.compile(r'^[a-f0-9]{16}$')


def normalize_nanp(raw):
    """Bare 11-digit NANP number, or None."""
    digits = re.sub(r'\D', '', raw or '')
    if len(digits) == 10:
        digits = '1' + digits
    return digits if re.fullmatch(r'1[2-9][0-9]{2}[2-9][0-9]{6}', digits) else None


def clean_line(value, limit):
    """One line of user text: no control characters (header and log safety)."""
    return re.sub(r'[\x00-\x1f\x7f]+', ' ', (value or '')).strip()[:limit]


def clean_text(value, limit):
    value = re.sub(r'\r\n?', '\n', value or '')
    return re.sub(r'[\x00-\x08\x0b-\x1f\x7f]+', ' ', value).strip()[:limit]


def validate(form):
    """Returns (fields, errors)."""
    errors = []
    phone = normalize_nanp(form.get('phone_number'))
    if not phone:
        errors.append('Enter the 10-digit phone number your calls were made from.')
    email = clean_line(form.get('email'), 254)
    if not EMAIL_RE.match(email):
        errors.append('Enter a valid email address so we can reply.')
    message = clean_text(form.get('message'), 4000)
    if len(message) < 10:
        errors.append('Tell us a little about the calls (at least a sentence).')
    ref = clean_line(form.get('ref_id'), 32).lower()
    if ref and not REF_RE.match(ref):
        ref = ''
    fields = {
        'phone_number': phone or '',
        'name': clean_line(form.get('name'), 128),
        'email': email,
        'callback': clean_line(form.get('callback'), 32),
        'called_number': clean_line(form.get('called_number'), 32),
        'call_time': clean_line(form.get('call_time'), 64),
        'ref_id': ref,
        'message': message,
    }
    return fields, errors


def is_bot(form, now=None):
    """Honeypot filled in, or the form came back faster than a person types."""
    if (form.get('website') or '').strip():
        return True
    try:
        started = float(form.get('ts', '0'))
    except ValueError:
        return True
    now = time.time() if now is None else now
    return now - started < MIN_FILL_SECONDS or now - started > 86400


def client_ip():
    # behind nginx on 147l.us: the proxy sets X-Real-IP; anything else is the socket peer
    return clean_line(request.headers.get('X-Real-IP') or request.remote_addr, 64)


def compose(req_id, f, ip):
    subject = f"Blocked-call review request #{req_id}: +{f['phone_number']}"
    lines = [
        "A caller asked for a review of blocked calls through the public redress form.",
        "",
        f"Calling number:   +{f['phone_number']}",
        f"Name:             {f['name'] or '-'}",
        f"Email:            {f['email']}",
        f"Callback number:  {f['callback'] or '-'}",
        f"Number called:    {f['called_number'] or '-'}",
        f"When:             {f['call_time'] or '-'}",
        f"Reference id:     {f['ref_id'] or '-'}",
        f"Submitted from:   {ip}",
        "",
        "Message:",
        f['message'],
        "",
        "To check: the number's reputation in the GUI (OCN Fraud > spam list / reputation lookup on sbc);",
    ]
    if f['ref_id']:
        lines.append(f"the blocked call: grep 'blk_id={f['ref_id']}' /var/log/kamailio.log on sbc.")
    lines += [
        "To stop blocking the number, add it to dsip_did_reputation_allow on sbc",
        "(kamcmd htable.reload didrepallow afterwards).",
        "",
        "Reply-To is set to the caller's address.",
    ]
    return subject, "\n".join(lines) + "\n"


def send(to_addr, reply_to, subject, body):
    msg = MIMEText(body, 'plain', 'utf-8')
    msg['From'] = formataddr(('Blocked-call review', settings.CARRIER_SMTP_USER))
    msg['To'] = to_addr
    msg['Reply-To'] = reply_to
    msg['Subject'] = subject
    with smtplib.SMTP(settings.CARRIER_SMTP_SERVER, int(settings.CARRIER_SMTP_PORT), timeout=30) as s:
        s.ehlo()
        s.starttls()
        s.ehlo()
        s.login(settings.CARRIER_SMTP_USER, settings.CARRIER_SMTP_PASS)
        s.sendmail(settings.CARRIER_SMTP_USER, [to_addr], msg.as_string())


def _page(**kw):
    kw.setdefault('values', {})
    kw.setdefault('errors', [])
    kw.setdefault('done', False)
    kw.setdefault('ts', time.time())
    kw.setdefault('ref_id', '')
    kw.setdefault('company', getattr(settings, 'DID_REP_REDRESS_COMPANY', '') or 'Our network')
    return render_template('redress.html', **kw)


@redress.route('/redress', methods=['GET'])
def form():
    ref = clean_line(request.args.get('id'), 32).lower()
    return _page(ref_id=ref if REF_RE.match(ref) else '')


@redress.route('/redress', methods=['POST'])
def submit():
    if is_bot(request.form):
        # look successful: nothing to learn for a bot
        return _page(done=True)
    fields, errors = validate(request.form)
    if errors:
        return _page(values=request.form, errors=errors, ref_id=fields['ref_id']), 400

    ip = client_ip()
    db = DummySession()
    try:
        db = startSession()
        db.execute(text(_DDL))
        n_ip = db.execute(text(
            "SELECT COUNT(*) FROM dsip_redress_requests WHERE src_ip = :ip AND created_at > NOW() - INTERVAL 1 HOUR"
        ), {'ip': ip}).scalar()
        n_tn = db.execute(text(
            "SELECT COUNT(*) FROM dsip_redress_requests WHERE phone_number = :tn AND created_at > NOW() - INTERVAL 1 DAY"
        ), {'tn': fields['phone_number']}).scalar()
        if n_ip >= MAX_PER_IP_HOUR or n_tn >= MAX_PER_NUMBER_DAY:
            return _page(values=request.form, errors=[
                'We already have recent requests for this number. Our team will reply by email; '
                'please wait for that before sending another.'], ref_id=fields['ref_id']), 429
        res = db.execute(text(
            "INSERT INTO dsip_redress_requests (phone_number, name, email, callback, called_number, call_time, "
            "ref_id, message, src_ip, user_agent) VALUES (:phone_number, :name, :email, :callback, :called_number, "
            ":call_time, :ref_id, :message, :ip, :ua)"
        ), dict(fields, ip=ip, ua=clean_line(request.headers.get('User-Agent'), 255)))
        db.commit()
        req_id = res.lastrowid

        to_addr = getattr(settings, 'DID_REP_REDRESS_NOTIFY', '') or ''
        if to_addr:
            try:
                subject, body = compose(req_id, fields, ip)
                send(to_addr, fields['email'], subject, body)
                db.execute(text("UPDATE dsip_redress_requests SET notified = 1 WHERE id = :id"), {'id': req_id})
                db.commit()
            except Exception as ex:
                # stored either way; the request is not lost when mail fails
                IO.printerr(f'[redress] notifying {to_addr} about request {req_id} failed: {ex}')
        return _page(done=True)
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return _page(values=request.form, errors=['Something went wrong saving your request. Please try again later.'],
                     ref_id=fields['ref_id']), 500
    finally:
        db.close()
