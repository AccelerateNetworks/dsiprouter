import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import imaplib
import smtplib
import email
import re
from email.utils import parseaddr
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders

from shared import IO, debugException
import settings

# --- routing patterns ---
_SINCH_TO_PATTERN = re.compile(r'sinchcdrs@', re.IGNORECASE)
_SINCH_SUBJ_PATTERN = re.compile(
    r'Inteliquent\s+(LD_DAILY|CDR_INT|INT_EMI|TSA_AUR|OSA_AUR)\s+Files\s+to:\s+'
    + (re.escape(getattr(settings, 'SINCH_SFTP_ACCOUNT', '') or '') or r'\d+'),
    re.IGNORECASE
)
_IDT_RATEDECK_FROM = 'idtexpress@idt.net'
_IDT_RATEDECK_SUBJ = re.compile(r'New Voice Rates from IDT Express', re.IGNORECASE)
_IDT_DOMAIN_RE = r'(?:[a-z0-9-]+\.)*idt\.net'
_IDT_DKIM_PASS = re.compile(r'\bdkim=pass\b[^;]*\bheader\.[di]=@?' + _IDT_DOMAIN_RE + r'\b')
_IDT_DMARC_PASS = re.compile(r'\bdmarc=pass\b[^;]*\bheader\.from=' + _IDT_DOMAIN_RE + r'\b')


def _idt_sender_verified(parsed):
    """True only for mail really sent by IDT.

    A rate deck from this inbox goes straight into live LCR routing, so the
    Subject alone is not enough: anyone can send that. Require the IDT From
    address AND a DKIM or DMARC pass for idt.net in the topmost
    Authentication-Results header, the one our own mail server added (a
    sender can include forged ones further down). If
    CARRIER_IMAP_AUTHSERV_ID is set, that header must also carry our
    server's authserv-id.
    """
    if parseaddr(parsed['from'])[1].strip().lower() != _IDT_RATEDECK_FROM:
        return False
    results = parsed['msg'].get_all('Authentication-Results') or []
    if not results:
        return False
    top = ' '.join(str(results[0]).split()).lower()
    authserv_id = (getattr(settings, 'CARRIER_IMAP_AUTHSERV_ID', '') or '').strip().lower()
    if authserv_id and top.split(';', 1)[0].strip() != authserv_id:
        return False
    return bool(_IDT_DKIM_PASS.search(top) or _IDT_DMARC_PASS.search(top))


def _imap_connect():
    mail = imaplib.IMAP4_SSL(settings.CARRIER_IMAP_SERVER, settings.CARRIER_IMAP_PORT)
    # Dovecot on mail.example.net advertises AUTH=PLAIN but not LOGIN;
    # use authenticate() with PLAIN mechanism so credentials travel correctly.
    user = settings.CARRIER_IMAP_USER
    passwd = settings.CARRIER_IMAP_PASS
    mail.authenticate('PLAIN', lambda _: b'\x00' + user.encode() + b'\x00' + passwd.encode())
    return mail


def _ensure_archive_folder(mail):
    status, folders = mail.list()
    folder_names = [f.decode() if isinstance(f, bytes) else f for f in folders if f]
    exists = any('"Archive"' in fn or ' Archive' in fn for fn in folder_names)
    if not exists:
        mail.create('Archive')


def _move_to_archive(mail, uid):
    mail.uid('COPY', uid, 'Archive')
    mail.uid('STORE', uid, '+FLAGS', r'(\Deleted)')
    mail.expunge()


def _parse_message(raw):
    msg = email.message_from_bytes(raw)
    to_addr = msg.get('To', '')
    from_addr = msg.get('From', '')
    subject = msg.get('Subject', '')

    body = ''
    attachments = []
    for part in msg.walk():
        ct = part.get_content_type()
        cd = str(part.get('Content-Disposition', ''))
        if 'attachment' in cd:
            fname = part.get_filename() or 'attachment'
            attachments.append((fname, part.get_payload(decode=True)))
        elif ct == 'text/plain' and 'attachment' not in cd:
            charset = part.get_content_charset() or 'utf-8'
            try:
                body += part.get_payload(decode=True).decode(charset, errors='replace')
            except Exception:
                pass

    return {
        'raw': raw,
        'msg': msg,
        'to': to_addr,
        'from': from_addr,
        'subject': subject,
        'body': body,
        'attachments': attachments,
    }


def _route(parsed):
    to_ = parsed['to']
    from_ = parsed['from']
    subj = parsed['subject']

    if _SINCH_TO_PATTERN.search(to_) or _SINCH_SUBJ_PATTERN.search(subj):
        return 'sinch'
    if _IDT_RATEDECK_SUBJ.search(subj):
        if _idt_sender_verified(parsed):
            return 'idt_ratedeck'
        # Unverified: hand it to a person instead of importing the rates.
        IO.printwarn(f"[carrier_email] IDT rate deck from unverified sender {from_!r}: forwarding, not importing")
        return None
    return None


def _forward(parsed):
    try:
        orig = parsed['msg']
        fwd = MIMEMultipart()
        fwd['From'] = settings.CARRIER_SMTP_USER
        fwd['To'] = settings.CARRIER_FORWARD_EMAIL
        fwd['Subject'] = 'Fwd: ' + parsed['subject']

        note = MIMEText(
            f"--- Forwarded from {parsed['from']} ---\n\n{parsed['body']}",
            'plain'
        )
        fwd.attach(note)

        for fname, fdata in parsed['attachments']:
            att = MIMEBase('application', 'octet-stream')
            att.set_payload(fdata)
            encoders.encode_base64(att)
            att.add_header('Content-Disposition', 'attachment', filename=fname)
            fwd.attach(att)

        with smtplib.SMTP(settings.CARRIER_SMTP_SERVER, settings.CARRIER_SMTP_PORT) as s:
            s.ehlo()
            s.starttls()
            s.ehlo()
            s.login(settings.CARRIER_SMTP_USER, settings.CARRIER_SMTP_PASS)
            s.sendmail(settings.CARRIER_SMTP_USER, [settings.CARRIER_FORWARD_EMAIL], fwd.as_string())
        IO.printinfo(f"[carrier_email] forwarded '{parsed['subject']}' to {settings.CARRIER_FORWARD_EMAIL}")
    except Exception as ex:
        debugException(ex)


def process_inbox():
    from modules.carrier_email.handlers.sinch import handle_email as sinch_handle
    from modules.carrier_email.handlers.idt import handle_ratedeck_email as idt_handle

    mail = _imap_connect()
    try:
        _ensure_archive_folder(mail)
        mail.select('INBOX')
        status, data = mail.uid('SEARCH', None, 'UNSEEN')
        if status != 'OK' or not data[0]:
            return

        uids = data[0].split()
        IO.printinfo(f"[carrier_email] {len(uids)} unseen message(s)")

        for uid in uids:
            try:
                status, msg_data = mail.uid('FETCH', uid, '(RFC822)')
                if status != 'OK':
                    continue
                raw = msg_data[0][1]
                parsed = _parse_message(raw)
                route = _route(parsed)

                if route == 'sinch':
                    IO.printinfo(f"[carrier_email] sinch handler: {parsed['subject']}")
                    sinch_handle(parsed)
                elif route == 'idt_ratedeck':
                    IO.printinfo(f"[carrier_email] idt ratedeck handler: {parsed['subject']}")
                    idt_handle(parsed)
                else:
                    IO.printinfo(f"[carrier_email] forwarding: {parsed['subject']}")
                    _forward(parsed)

                _move_to_archive(mail, uid)
            except Exception as ex:
                IO.printerr(f"[carrier_email] error processing uid {uid}")
                debugException(ex)
    finally:
        try:
            mail.logout()
        except Exception:
            pass
