"""
Generates the evidence table + a draft escalation email for one OCN, in the
same format Trust & Safety has been building by hand. Writes the draft to a
file for a human to review and send -- does NOT call sendEmail(). See
email_template.py for the wording and util/notifications.py:sendEmail for
the function this would be wired to later if auto-send is ever wanted.

Both evidence queries are restricted to calls that were actually hard-
forwarded to Rule 67's target (see detect.py's RULE67_TN) -- i.e. calls that
provably never reached a real, assigned destination. A call that reached a
real customer's line, however suspicious otherwise, is weaker evidence to
put in front of a carrier; only citing calls that went nowhere real keeps
every email's claims unambiguous and hard to dispute.

The one exception is ocn_flagged_calls (see call_flags.py): a human can
manually cite a real-route call anyway, with a supplied reason (e.g.
"Invalid phone number") that itself supplies the missing evidentiary basis
-- used from the signer-calls page when a low-volume OCN has no (or no
recent) Rule 67-forwarded traffic to point to otherwise. Flagged calls are
never time-windowed -- a human already vouched for them, so their age
doesn't gate inclusion the way it does for the automatic evidence above.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import argparse
import os
from datetime import datetime

from .db import connection
from .detect import RULE67_TN
from .tn_mismatch import _normalize_tn_sql, format_tn10
from .email_template import render_email, render_mismatch_email, CC_ADDRESS, SIGNATURE_PHONE
from .registry import EXEMPT_OCNS

# Effectively "since data collection began" -- this system hasn't been
# capturing STIR/SHAKEN traffic for anywhere near this long, so this is a
# practical stand-in for an unbounded lookback rather than a real 10-year
# limit. Was a hard 7-day (unsolicited) / 30-day (mismatch) window before --
# too short for a low-volume OCN to ever accumulate enough evidence to draft
# an escalation at all. See generate()/generate_mismatch_report().
ALL_TIME_WINDOW_HOURS = 24 * 3650

# Evidence sent to a carrier is limited to calls that actually got hard-
# forwarded to Rule 67's target (+12065550199) -- i.e. calls that never
# reached a real, assigned destination. A call that landed on a real
# customer's line, however suspicious-looking otherwise, is a weaker/riskier
# claim to put in front of a carrier (harder to prove, easier to dispute);
# one that provably went nowhere real is unambiguous.
#
# Stays on ocn_dedup_cdrs (not _full) deliberately -- every row here comes
# from ocn_tn_mismatch_log, which tn_mismatch.py only ever populates by
# comparing the attested caller ID against a CDR's real src_username. A
# missed_calls row has no src_username, so it can never have produced a
# mismatch-log row in the first place; there is nothing this join would ever
# pick up from ocn_dedup_cdrs_full that isn't already excluded upstream.
MISMATCH_EVIDENCE_SQL = f"""
    SELECT m.attested_tn, m.actual_tn, m.dest_tn, m.duration, m.call_start_time, m.identity_jwt
    FROM ocn_tn_mismatch_log m
    JOIN ocn_dedup_cdrs c ON c.sip_call_id = m.callid
    WHERE m.ocn_code = %(ocn_code)s
      AND m.detected_at >= NOW() - INTERVAL %(window_hours)s HOUR
      AND {_normalize_tn_sql('c.dst_username')} = %(rule67_tn)s
    ORDER BY m.call_start_time DESC
    LIMIT %(limit)s
"""

# On ocn_dedup_cdrs_full, unlike MISMATCH_EVIDENCE_SQL above -- a call this
# signer's caller ID had 503'd before ever reaching a real dialog is, if
# anything, stronger evidence than one that got through: it proves the call
# never reached a real, assigned destination just as unambiguously, without
# even needing the destination to have been real in the first place.
EVIDENCE_SQL = f"""
    SELECT
        s.callid, s.orig_tn, s.dest_tn, s.attest, s.ocn_code, s.x5u, s.identity_jwt,
        c.call_start_time, c.duration
    FROM dsip_shaken_log s
    JOIN ocn_dedup_cdrs_full c ON c.sip_call_id = s.callid
    WHERE s.ocn_code = %(ocn_code)s
      AND s.created >= NOW() - INTERVAL %(window_hours)s HOUR
      AND {_normalize_tn_sql('c.dst_username')} = %(rule67_tn)s
    ORDER BY c.call_start_time DESC
    LIMIT %(limit)s
"""

# Human-flagged calls (see call_flags.py) -- deliberately NOT time-windowed,
# NOT restricted to Rule 67 destinations, and NOT capped: every flagged call
# for the OCN is always cited (a human already vouched for each with a reason,
# which is what makes citing a real-route call defensible despite the general
# rule above). LEFT JOIN so a flagged call with no CDR/missed_calls row (e.g.
# 503'd statelessly at the SBC) still appears, falling back to the capture
# row's own time; ocn_dedup_cdrs_full can carry a callid more than once, so
# generate() dedupes on callid.
FLAGGED_EVIDENCE_SQL = """
    SELECT
        s.callid, s.orig_tn, s.dest_tn, s.attest, s.ocn_code, s.x5u, s.identity_jwt,
        COALESCE(c.call_start_time, s.created) AS call_start_time, COALESCE(c.duration, 0) AS duration,
        f.reason
    FROM ocn_flagged_calls f
    JOIN dsip_shaken_log s ON s.callid = f.callid
    LEFT JOIN ocn_dedup_cdrs_full c ON c.sip_call_id = s.callid
    WHERE f.ocn_code = %(ocn_code)s
    ORDER BY call_start_time DESC
"""

REGISTRY_SQL = "SELECT * FROM ocn_registry WHERE ocn_code = %(ocn_code)s"


def _to_evidence_row(db_row, note=None):
    started = db_row['call_start_time']
    return {
        'caller_number': db_row['orig_tn'],
        # every row here is either restricted to Rule 67-forwarded calls, or
        # a human-flagged exception (see EVIDENCE_SQL/FLAGGED_EVIDENCE_SQL/
        # module docstring) -- showing the actual destination makes the
        # "went nowhere real" claim (or the flagged reason) concrete in the
        # evidence itself, rather than asking the carrier to take it on faith
        'to_number': db_row['dest_tn'],
        'date': started.strftime('%d %b %Y') if started else '',
        'time': started.strftime('%-I:%M:%S %p').lower() if started else '',
        # TTA (time-to-answer) isn't tracked anywhere in this cdrs pipeline
        # (only INVITE-to-BYE duration is) -- blank for the same reason.
        'tta': '',
        'duration': f"{db_row['duration']}s",
        'note': note or f"Unsolicited signed {db_row['attest']} by {db_row['ocn_code']}",
        'jwt': db_row['identity_jwt'],
    }


def generate(ocn_code, window_hours=ALL_TIME_WINDOW_HOURS, limit=50, rule67_tn=RULE67_TN):
    if ocn_code in EXEMPT_OCNS:
        raise ValueError(f"OCN {ocn_code} is exempt from escalation drafting -- see registry.EXEMPT_OCNS")

    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(REGISTRY_SQL, {'ocn_code': ocn_code})
            registry_row = cur.fetchone()
            if registry_row is None:
                raise ValueError(
                    f"OCN {ocn_code} is not in ocn_registry -- add a row (carrier name + "
                    f"robocall mitigation contact) before drafting an escalation email"
                )

            cur.execute(EVIDENCE_SQL, {
                'ocn_code': ocn_code, 'window_hours': window_hours, 'limit': limit, 'rule67_tn': rule67_tn,
            })
            db_rows = cur.fetchall()

            cur.execute(FLAGGED_EVIDENCE_SQL, {'ocn_code': ocn_code})
            flagged_rows = cur.fetchall()

    if not db_rows and not flagged_rows:
        raise ValueError(
            f"No Rule 67-forwarded calls found for OCN {ocn_code} -- this OCN may have captured calls, "
            f"but none that were hard-forwarded (i.e. none that provably failed to reach a real "
            f"destination), so there's no defensible evidence to cite. If a specific call to a real "
            f"route is still worth citing (e.g. an invalid caller ID), flag it from that signer's call "
            f"list instead -- see the signer-calls page."
        )

    # Every flagged call is always cited; `limit` caps only the automatic
    # Rule 67 evidence. A call that is both Rule 67-forwarded and flagged is
    # cited once, under the human's reason. Sorted on the raw call_start_time
    # (not the formatted date/time strings _to_evidence_row produces, which
    # don't sort correctly as plain text -- "2:30:00 pm" vs "11:00:00 am").
    flagged_by_callid = {}
    for r in flagged_rows:
        flagged_by_callid.setdefault(r['callid'], r)
    combined = list(flagged_by_callid.values()) + [r for r in db_rows if r['callid'] not in flagged_by_callid]
    combined.sort(key=lambda r: r['call_start_time'] or datetime.min, reverse=True)

    evidence_rows = [_to_evidence_row(r, note=r.get('reason')) for r in combined]

    contact_name = registry_row['robocall_mitigation_contact_name']
    email = render_email(
        ocn_code=ocn_code,
        carrier_name=registry_row['carrier_name'],
        contact_name=contact_name,
        evidence_rows=evidence_rows,
    )
    return {
        'ocn_code': ocn_code,
        'carrier_name': registry_row['carrier_name'],
        'to': registry_row['robocall_mitigation_contact_email'] or None,
        'cc': CC_ADDRESS,
        'signature_phone': SIGNATURE_PHONE,
        'subject': email['subject'],
        'text_body': email['text_body'],
        # separate, shorter body specifically for the mailto: link -- see
        # email_template.MAILTO_EVIDENCE_PLACEHOLDER for why it can't just
        # reuse text_body's grid
        'mailto_body': email['mailto_body'],
        # for the GUI's HTML preview
        'contact_first_name': (contact_name or '').split(' ')[0] or 'Trust & Safety Contact',
        'evidence_rows': evidence_rows,
        'columns': email['columns'],
        'call_count': len(evidence_rows),
        'kind': 'unsolicited',
    }


def _to_mismatch_evidence_row(db_row):
    started = db_row['call_start_time']
    return {
        'attested_tn': format_tn10(db_row['attested_tn']),
        'actual_tn': format_tn10(db_row['actual_tn']),
        'dest_tn': format_tn10(db_row['dest_tn']),
        'date': started.strftime('%d %b %Y') if started else '',
        'time': started.strftime('%-I:%M:%S %p').lower() if started else '',
        'duration': f"{db_row['duration']}s",
        'jwt': db_row['identity_jwt'],
    }


def generate_mismatch_report(ocn_code, window_hours=ALL_TIME_WINDOW_HOURS, limit=10, rule67_tn=RULE67_TN):
    """
    Same shape/purpose as generate(), but pulls pre-detected caller ID
    mismatches from ocn_tn_mismatch_log (see tn_mismatch.py) instead of raw
    captured calls, and uses the dedicated mismatch email wording.
    """
    if ocn_code in EXEMPT_OCNS:
        raise ValueError(f"OCN {ocn_code} is exempt from escalation drafting -- see registry.EXEMPT_OCNS")

    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(REGISTRY_SQL, {'ocn_code': ocn_code})
            registry_row = cur.fetchone()
            if registry_row is None:
                raise ValueError(
                    f"OCN {ocn_code} is not in ocn_registry -- add a row (carrier name + "
                    f"robocall mitigation contact) before drafting an escalation email"
                )

            cur.execute(MISMATCH_EVIDENCE_SQL, {
                'ocn_code': ocn_code, 'window_hours': window_hours, 'limit': limit, 'rule67_tn': rule67_tn,
            })
            db_rows = cur.fetchall()

    if not db_rows:
        raise ValueError(
            f"No Rule 67-forwarded caller ID mismatches found for OCN {ocn_code} in the last {window_hours}h -- "
            f"this OCN may have mismatches on record, but none where the call was also hard-forwarded (i.e. "
            f"provably failed to reach a real destination), so there's no defensible evidence to cite"
        )

    evidence_rows = [_to_mismatch_evidence_row(r) for r in db_rows]
    contact_name = registry_row['robocall_mitigation_contact_name']
    email = render_mismatch_email(
        ocn_code=ocn_code,
        carrier_name=registry_row['carrier_name'],
        contact_name=contact_name,
        evidence_rows=evidence_rows,
    )
    return {
        'ocn_code': ocn_code,
        'carrier_name': registry_row['carrier_name'],
        'to': registry_row['robocall_mitigation_contact_email'] or None,
        'cc': CC_ADDRESS,
        'signature_phone': SIGNATURE_PHONE,
        'subject': email['subject'],
        'text_body': email['text_body'],
        'mailto_body': email['mailto_body'],
        'contact_first_name': (contact_name or '').split(' ')[0] or 'Trust & Safety Contact',
        'evidence_rows': evidence_rows,
        'columns': email['columns'],
        'call_count': len(evidence_rows),
        'kind': 'mismatch',
    }


def write_draft(ocn_code, out_dir='/var/lib/dsiprouter/ocn_escalation_drafts', kind='unsolicited', **kwargs):
    generator = generate_mismatch_report if kind == 'mismatch' else generate
    draft = generator(ocn_code, **kwargs)
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"{ocn_code}.{kind}.eml.txt")
    with open(path, 'w') as f:
        f.write(f"To: {draft['to'] or '(unknown -- look up via FCC RMD)'}\n")
        f.write(f"Cc: {draft['cc']}\n")
        f.write(f"Subject: {draft['subject']}\n\n")
        f.write(draft['text_body'])
    return path, draft


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ocn_code')
    parser.add_argument('--kind', choices=['unsolicited', 'mismatch'], default='unsolicited',
                         help='"unsolicited" is the general escalation template; "mismatch" is for '
                              'attested-vs-actual caller ID mismatches (see tn_mismatch.py)')
    parser.add_argument('--window-hours', type=int, default=ALL_TIME_WINDOW_HOURS)
    parser.add_argument('--limit', type=int, default=50)
    args = parser.parse_args()

    path, draft = write_draft(args.ocn_code, kind=args.kind, window_hours=args.window_hours, limit=args.limit)
    print(f"Draft written to {path} ({draft['call_count']} calls, to={draft['to']})")
