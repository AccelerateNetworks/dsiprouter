"""
Escalation email template, matching the wording Trust & Safety has already
been sending by hand (see the Carrier X example this module is modeled
on). report.py fills this in and writes it to a file for a human to review
and send -- nothing in this module calls sendEmail().
"""

# Site values live in the host's /etc/dsiprouter/gui/settings.py, never in git
# (docs/site-ops/SECRETS.md). The defaults are placeholders: a draft showing
# them means the host's settings.py is missing these two entries.
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')
try:
    import settings
except ImportError:  # unit tests import this module without a site settings.py
    settings = None

SIGNATURE_PHONE = getattr(settings, 'OCNFRAUD_SIGNATURE_PHONE', None) or '206-555-0105'

SIGNATURE = (
    "--\n"
    "Sincerely,\n"
    "Accelerate Networks Trust & Safety\n"
    f"{SIGNATURE_PHONE} (call/text)"
)

CC_ADDRESS = getattr(settings, 'OCNFRAUD_CC_ADDRESS', None) or 'kyc@example.com'

SUBJECT_TEMPLATE = "Unsolicited calls attested by {ocn_code} ({carrier_name})"

BODY_TEMPLATE = """Hello {contact_first_name},

We have identified the following unsolicited calls that were attested by {carrier_name} ({ocn_code}).

Please advise:
- Contact information for the originator (name, email address, phone number, mailing address)
- If this traffic was not sent by your direct customer, please advise these same details for the originating carrier

If we do not hear back from you, we will have to mitigate this traffic and we will refer this matter upstream.

{evidence_table}
{signature}
"""

# What lands in a mailto: link's body instead of the real grid. mailto:
# bodies are always plain text (RFC 6068 has no way to mark up HTML), and a
# mail client composing in HTML mode (Thunderbird's default) collapses
# whitespace runs to a single space *and* renders in a proportional font --
# so no amount of space-padding in a plain-text table survives that trip
# looking like a grid, no matter how it's built. Rather than hand over
# something that looks broken and inconsistent with what the page showed,
# the mailto body says so directly and points at the real fix: "Copy
# Formatted Email" on the page copies an actual HTML <table>, which pastes
# into an HTML-compose window as a real table, unaffected by any of this.
MAILTO_EVIDENCE_PLACEHOLDER = (
    "[[ Call evidence table goes here. mailto: links can't carry a formatted table --\n"
    "   click \"Copy Formatted Email\" on the OCN Fraud page, then select this line and\n"
    "   paste (Ctrl+V) to replace it with the real table. ]]"
)

EVIDENCE_COLUMNS = [
    ("Caller #", "caller_number"), ("To", "to_number"), ("Date", "date"), ("Time", "time"), ("TTA", "tta"),
    ("Duration", "duration"), ("Note", "note"), ("JWT", "jwt"),
]


def _render_grid(columns, rows):
    """
    columns: list of (header_label, row_key) pairs. rows: list of dicts.
    Missing values render as blank.

    Renders as a pipe-delimited, space-padded ASCII grid rather than
    tab-separated columns. Tabs don't survive a mailto: link into a mail
    client composing in HTML mode (Thunderbird's default) -- HTML collapses
    runs of whitespace to a single space, so a tab-separated table lands as
    one run-together line. The "|" separators are real characters that
    survive that collapsing, so the grid structure stays legible even if the
    space-padding itself gets squashed.

    The last column is deliberately left unpadded: it's expected to be JWT
    (long and highly variable in length), and padding every row out to the
    longest one seen would make every other row's line pointlessly long.
    """
    headers = [label for label, _key in columns]
    keys = [key for _label, key in columns]
    data_rows = [[str(row.get(key, "") or "") for key in keys] for row in rows]

    widths = [len(h) for h in headers[:-1]]
    for data_row in data_rows:
        for i, val in enumerate(data_row[:-1]):
            widths[i] = max(widths[i], len(val))

    def format_row(cells):
        padded = [cell.ljust(widths[i]) for i, cell in enumerate(cells[:-1])]
        return "| " + " | ".join(padded) + " | " + cells[-1] + " |"

    lines = [format_row(headers)]
    lines.append("|-" + "-|-".join("-" * w for w in widths) + "-|" + "-" * 3 + "|")
    for data_row in data_rows:
        lines.append(format_row(data_row))

    return "\n".join(lines)


def render_evidence_table(rows):
    """rows: list of dicts with keys matching EVIDENCE_COLUMNS (see report.py:_to_evidence_row)."""
    return _render_grid(EVIDENCE_COLUMNS, rows)


def render_email(ocn_code, carrier_name, contact_name, evidence_rows):
    contact_first_name = (contact_name or "").split(" ")[0] or "Trust & Safety Contact"
    common = dict(contact_first_name=contact_first_name, carrier_name=carrier_name, ocn_code=ocn_code, signature=SIGNATURE)
    return {
        'subject': SUBJECT_TEMPLATE.format(ocn_code=ocn_code, carrier_name=carrier_name),
        # full grid -- for the plain-text copy/paste fallback and the CLI
        'text_body': BODY_TEMPLATE.format(evidence_table=render_evidence_table(evidence_rows), **common),
        # placeholder -- for the mailto: link specifically, see MAILTO_EVIDENCE_PLACEHOLDER
        'mailto_body': BODY_TEMPLATE.format(evidence_table=MAILTO_EVIDENCE_PLACEHOLDER, **common),
        'columns': EVIDENCE_COLUMNS,
    }


# --- Attested/actual caller ID mismatch template -- a distinct, more specific
# claim than the generic "unsolicited calls" template above, so it gets its
# own wording rather than reusing that one with different evidence rows. See
# tn_mismatch.py for how these are detected.

MISMATCH_SUBJECT_TEMPLATE = "Caller ID does not match STIR/SHAKEN attestation -- OCN {ocn_code} ({carrier_name})"

MISMATCH_BODY_TEMPLATE = """Hello {contact_first_name},

We have identified calls attested by {carrier_name} ({ocn_code}) where the calling number cryptographically signed \
in the STIR/SHAKEN Identity header does not match the calling number actually delivered to the called party. For \
legitimately attested traffic these must always agree -- attestation exists specifically to vouch that the signed \
number is the real, authorized caller. A mismatch here means either the Identity header was reused from a different \
call, the caller ID was altered after signing without re-signing, or the attestation itself does not describe the \
traffic it was attached to.

Please advise:
- Why the attested and delivered calling numbers differ for the calls below
- Contact information for the originator (name, email address, phone number, mailing address)
- If this traffic was not sent by your direct customer, please advise these same details for the originating carrier

If we do not hear back from you, we will have to mitigate this traffic and we will refer this matter upstream.

{evidence_table}
{signature}
"""

MISMATCH_EVIDENCE_COLUMNS = [
    ("Attested #", "attested_tn"), ("Actual #", "actual_tn"), ("Callee #", "dest_tn"),
    ("Date", "date"), ("Time", "time"), ("Duration", "duration"), ("JWT", "jwt"),
]

MISMATCH_MAILTO_PLACEHOLDER = (
    "[[ Call evidence table goes here. mailto: links can't carry a formatted table --\n"
    "   click \"Copy Formatted Email\" on the OCN Fraud page, then select this line and\n"
    "   paste (Ctrl+V) to replace it with the real table. ]]"
)


def render_mismatch_evidence_table(rows):
    """rows: list of dicts with keys matching MISMATCH_EVIDENCE_COLUMNS (see report.py:_to_mismatch_evidence_row)."""
    return _render_grid(MISMATCH_EVIDENCE_COLUMNS, rows)


def render_mismatch_email(ocn_code, carrier_name, contact_name, evidence_rows):
    contact_first_name = (contact_name or "").split(" ")[0] or "Trust & Safety Contact"
    common = dict(contact_first_name=contact_first_name, carrier_name=carrier_name, ocn_code=ocn_code, signature=SIGNATURE)
    return {
        'subject': MISMATCH_SUBJECT_TEMPLATE.format(ocn_code=ocn_code, carrier_name=carrier_name),
        'text_body': MISMATCH_BODY_TEMPLATE.format(evidence_table=render_mismatch_evidence_table(evidence_rows), **common),
        'mailto_body': MISMATCH_BODY_TEMPLATE.format(evidence_table=MISMATCH_MAILTO_PLACEHOLDER, **common),
        'columns': MISMATCH_EVIDENCE_COLUMNS,
    }
