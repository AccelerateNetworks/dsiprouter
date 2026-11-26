# make sure the generated source files are imported instead of the template ones
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import os, smtplib
from datetime import datetime
from email import encoders
from email.mime.base import MIMEBase
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from util.pyasync import thread
from util.security import AES_CTR
from shared import debugException
import settings

# Where a skipped email's full content goes when MAIL_SERVER isn't
# configured, so the alert itself isn't lost the way it silently was before
# (see below) -- /var/lib/dsiprouter is writable by the dsiprouter user (the
# cron jobs' own user), unlike /var/log/dsiprouter.log, which is root:root
# and not writable by a cron-invoked script (confirmed: appending as
# dsiprouter fails with Permission denied).
MAIL_FALLBACK_LOG_PATH = '/var/lib/dsiprouter/mail_fallback.log'


def _log_skipped_email(recipients, subject, text_body, data=None):
    """
    Records what would have been sent, in full, when sendEmail() skips due
    to no MAIL_SERVER being configured. Best-effort: a failure here must
    never raise past sendEmail() and mask the fact that the original alert
    already didn't go out.
    """
    try:
        os.makedirs(os.path.dirname(MAIL_FALLBACK_LOG_PATH), exist_ok=True)
        lines = [
            f"=== {datetime.now().isoformat()} -- sendEmail() skipped (MAIL_SERVER not configured) ===",
            f"To: {', '.join(recipients)}",
            f"Subject: {subject}",
        ]
        if data:
            lines.append("Data: " + ", ".join(f"{k}={v}" for k, v in data.items()))
        lines.append(text_body)
        lines.append("")
        with open(MAIL_FALLBACK_LOG_PATH, 'a') as f:
            f.write("\n".join(lines) + "\n")
    except Exception:
        pass


@thread
def sendEmail(recipients, text_body, html_body=None, subject=settings.MAIL_DEFAULT_SUBJECT,
               sender=settings.MAIL_DEFAULT_SENDER, data=None, attachments=[]):
    """
    Send an Email asynchronously to recipients.

    Skips cleanly (no connection attempt) and logs the full message to
    MAIL_FALLBACK_LOG_PATH instead when MAIL_SERVER is unconfigured (blank)
    -- previously this still attempted a real connection every time (first
    to a stale Gmail default, then to an empty host after that was removed),
    failing with a different exception each time but always silently: no
    local MTA, no FileHandler configured for cron-invoked scripts, so the
    failure -- and the alert content along with it -- went nowhere anyone
    would ever see, for every internal ocnfraud alert (staleness, rapid
    signer-flip, new fraud-signer match, TN mismatch, escalation deadline)
    that tried to fire.

    :param recipients:      email addresses we are sending to
    :type recipients:       list|tuple
    :param text_body:       email plain text message to send
    :type text_body:        str
    :param html_body:       email html message to send
    :type html_body:        str
    :param subject:         subject of the email
    :type subject:          str
    :param sender:          email address we are sending from
    :type sender:           str
    :param data:            key, value pairs to add to message
    :type data:             dict
    :param attachments:     list|tuple
    :type attachments:      files to attach to email
    :return:                no return value
    :rtype:                 None
    """

    if not settings.MAIL_SERVER:
        _log_skipped_email(recipients, subject, text_body, data)
        return

    try:
        if data is not None:
            text_body += "\r\n\n"
            for key, value in data.items():
                text_body += "{}: {}\n".format(str(key),str(value))
            text_body += "\n"

        # print("Creating email")
        msg_root = MIMEMultipart('alternative')
        msg_root['From'] = sender
        msg_root['To'] = ", ".join(recipients)
        msg_root['Subject'] = subject
        msg_root.preamble = "|-------------------MULTIPART_BOUNDARY-------------------|\n"

        # print("Adding text body to email")
        msg_root.attach(MIMEText(text_body, 'plain'))

        if html_body is not None and html_body != "":
            # print("Adding html body to email")
            msg_root.attach(MIMEText(html_body, 'html'))

        if len(attachments) > 0:
            # print("Adding attachments to email")
            for file in attachments:
                with open(file, 'rb') as fp:
                    msg_attachments = MIMEBase('application', "octet-stream")
                    msg_attachments.set_payload(fp.read())
                encoders.encode_base64(msg_attachments)
                msg_attachments.add_header('Content-Disposition', 'attachment', filename=os.path.basename(file))
                msg_root.attach(msg_attachments)

        # check environ vars if in debug mode
        if settings.DEBUG:
            settings.MAIL_USERNAME = os.getenv('MAIL_USERNAME', settings.MAIL_USERNAME)
            settings.MAIL_PASSWORD = os.getenv('MAIL_PASSWORD', settings.MAIL_PASSWORD)

        # need to decrypt password
        if isinstance(settings.MAIL_PASSWORD, bytes):
            mailpass = AES_CTR.decrypt(settings.MAIL_PASSWORD)
        else:
            mailpass = settings.MAIL_PASSWORD

        # print("sending email")
        with smtplib.SMTP(settings.MAIL_SERVER, settings.MAIL_PORT) as server:
            server.connect(settings.MAIL_SERVER, settings.MAIL_PORT)
            server.ehlo()
            if settings.MAIL_USE_TLS:
                server.starttls()
                server.ehlo()
            server.login(settings.MAIL_USERNAME, mailpass)
            msg_root_str = msg_root.as_string()
            server.sendmail(sender, recipients, msg_root_str)
            server.quit()

    except Exception as ex:
        debugException(ex)
