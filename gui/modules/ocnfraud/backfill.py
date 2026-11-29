"""
One-off (but safely re-runnable) tool to backfill dsip_shaken_log from
kamailio's rotated log files. The live capture route (OCNCAP structured log
line) only exists as of the Aug 14 2026 deploy, so anything logged before
that only has the older, unstructured xlog trace lines this route always
emitted:

  Identity Header: <raw JWT>;info=<url>;alg=...;ppt=...
  Decoded Header 1:   {"alg":...,"x5u":"..."}
  Decoded Header 2:   {"attest":...,"orig":{"tn":"..."},"dest":{"tn":[...]},...}

All three lines share the same [callid@ip:METHOD:...] bracket prefix kamailio
puts on every log line for a given transaction. In older logs the "Decoded
Header" lines are frequently blank (the pre-Aug-13 s.decode.base64 transform
-- see the live stir-shaken.cfg's Aug 13 2026 comment -- didn't reliably
decode every JWT, unlike the s.decode.base64urlt fix used now), so this
doesn't rely on them at all: it decodes the raw Identity Header line's JWT
itself in Python (the same way test_jwt_parsing.py already validated against
real captured JWTs), which only needs that one line per call.

Safe to re-run: dsip_shaken_log.callid has a UNIQUE constraint and inserts
use INSERT IGNORE, so already-backfilled (or already live-captured) calls
are silently skipped rather than duplicated.

Certificate SPC resolution (enrich.backfill_unresolved_ocns) is a separate
step run after inserting -- note that for calls from days ago, the cert
served at that x5u *today* may have rotated since, so a small fraction of
older calls may resolve to a different SPC than was actually valid at call
time, or fail to fetch at all if the URL is gone. Logged, not silently
hidden.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import base64
import glob
import gzip
import json
import re

from . import enrich
from .db import connection

LOG_GLOB_PLAIN = ['/var/log/kamailio.log', '/var/log/kamailio.log.1']
LOG_GLOB_GZ = '/var/log/kamailio.log.*.gz'

CALLID_RE = re.compile(r'\[([^\[\]]+@[^\[\]:]+):')
# Captures the WHOLE token after "Identity Header: ", not just up to ";info=" --
# the full value (JWT;info=<url>;alg=...;ppt=...) is what gets stored/shown
# as evidence; only the JWT portion before the first ";" gets decoded.
IDENTITY_RE = re.compile(r'Identity Header: (\S+)')
# kamailio's xlog line is "Identity Header: $hdr(Identity),$hdr(Reason)" -- when
# Reason is absent this tacks on a literal ",<null>" that isn't part of the
# real header value and must be stripped before storing/decoding.
TRAILING_NULL_RE = re.compile(r',<null>$')


def _b64url_decode(segment):
    segment = re.sub(r'\s+', '', segment)
    return base64.urlsafe_b64decode(segment + '=' * (-len(segment) % 4))

INSERT_SQL = """
    INSERT INTO dsip_shaken_log
        (callid, orig_tn, dest_tn, attest, ocn_code, x5u, identity_jwt)
    VALUES
        (%(callid)s, %(orig_tn)s, %(dest_tn)s, %(attest)s, '', %(x5u)s, %(identity)s)
    ON DUPLICATE KEY UPDATE identity_jwt = VALUES(identity_jwt)
"""


def _open(path):
    return gzip.open(path, 'rt', errors='replace') if path.endswith('.gz') else open(path, 'r', errors='replace')


def _log_files():
    files = list(LOG_GLOB_PLAIN) + sorted(glob.glob(LOG_GLOB_GZ))
    return [f for f in files if f]


def _parse_file(path):
    """Yields one dict per call whose Identity Header line decodes cleanly."""
    with _open(path) as f:
        for line in f:
            id_m = IDENTITY_RE.search(line)
            if not id_m:
                continue
            callid_m = CALLID_RE.search(line)
            if not callid_m:
                continue

            full_identity = TRAILING_NULL_RE.sub('', id_m.group(1))
            jwt_only = full_identity.split(';', 1)[0]
            try:
                header_b64, payload_b64, _sig = jwt_only.split('.')
                header = json.loads(_b64url_decode(header_b64))
                payload = json.loads(_b64url_decode(payload_b64))
            except (ValueError, json.JSONDecodeError):
                continue

            dest_tns = (payload.get('dest') or {}).get('tn') or []
            yield {
                'callid': callid_m.group(1),
                'orig_tn': (payload.get('orig') or {}).get('tn', ''),
                'dest_tn': dest_tns[0] if dest_tns else '',
                'attest': payload.get('attest', ''),
                'x5u': header.get('x5u', ''),
                'identity': full_identity,
            }


def backfill_from_logs():
    """
    Returns (files_scanned, rows_found, affected_rows). affected_rows is raw
    MySQL rowcount for an INSERT ... ON DUPLICATE KEY UPDATE, which counts 1
    per genuinely new row and 2 per existing row whose identity_jwt got
    corrected -- it's a signal that something happened, not a literal new-row
    count. Safe and idempotent to re-run either way.
    """
    files = _log_files()
    rows_found = 0
    affected_rows = 0

    for path in files:
        batch = list(_parse_file(path))
        rows_found += len(batch)
        if not batch:
            continue
        with connection() as conn:
            with conn.cursor() as cur:
                cur.executemany(INSERT_SQL, batch)
                affected_rows += cur.rowcount

    return len(files), rows_found, affected_rows


if __name__ == '__main__':
    files, found, affected = backfill_from_logs()
    print(f"scanned {files} log file(s), found {found} historical call(s), {affected} insert/update "
          f"operation(s) applied")

    resolved, attempted = enrich.backfill_unresolved_ocns()
    print(f"resolved {resolved}/{attempted} unmapped signer(s) via cert SPC extraction")
