"""
Tails the live kamailio log for the "OCNCAP {...}" lines emitted by
route[STIRSHAKEN_INBOUND] (kamailio/configs/stir-shaken.cfg) and inserts one
row per call into dsip_shaken_log.

Deliberately does NOT build SQL from the JSON fields via string
concatenation -- every value came from a caller-controlled SIP header, so
this uses a parameterized query (DB-API placeholder substitution, not
config-level string building) to insert them safely regardless of content.

Meant to run on a short interval via cron (see cron_functions.py). Tracks
both a byte offset AND the tracked file's inode across runs (see
_read_state/_write_state). This used to track only the byte offset, on the
theory that a daily logrotate would only ever cost "a handful of lines right
at the rotation boundary" -- in practice, a single failed run (for any
reason -- a transient DB error, a permission problem, anything that raises
before _write_state()) that isn't retried before the NEXT rotation loses
everything written since the last successful run, permanently, since this
only ever reads the live log path and never looks at a rotated-away file.
That's exactly what happened 2026-08-14/15: one still-unexplained failure
that day, still-broken permissions on the file recreated by the next
rotation (see kamailio's logrotate config -- fixed separately), and about a
full day of captures were gone until manually recovered from the still-
present kamailio.log.1.

Now, if the inode of log_path has changed since the last run (i.e. it's been
rotated since we last read it), this finishes reading whatever was left in
the OLD file (found via the conventional "log_path + .1" rotation target)
from the saved offset to its end, before moving on to the new file. This
only recovers one rotation cycle's worth of gap -- if ingestion is down
across MORE than one rotation, the file two rotations back has already
moved to ".2" (or been compressed to ".2.gz") and this won't find it. See
cron_functions.py's staleness check for the backstop that's supposed to
catch that before it gets that far.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import json
import os
import re

from .db import connection

LOG_PATH = '/var/log/kamailio.log'
OFFSET_PATH = '/var/lib/dsiprouter/ocnfraud_ingest.offset'
CAPTURE_RE = re.compile(r'OCNCAP (\{.*\})\s*$')

INSERT_SQL = """
    INSERT IGNORE INTO dsip_shaken_log
        (callid, orig_tn, dest_tn, attest, ocn_code, x5u, identity_jwt)
    VALUES
        (%(callid)s, %(orig_tn)s, %(dest_tn)s, %(attest)s, %(ocn_code)s, %(x5u)s, %(identity)s)
"""


def _read_state(offset_path):
    """
    Returns (inode, offset) for the file we tracked last run. inode is None
    if there's no prior state, OR if the prior state predates this module's
    inode-tracking (a bare integer byte offset, no JSON) -- either way, that
    means "we don't know what file this offset belongs to", so the rotation
    check in run() is skipped for one run rather than guessing.
    """
    try:
        with open(offset_path) as f:
            raw = f.read().strip()
    except FileNotFoundError:
        return None, 0

    try:
        state = json.loads(raw)
    except json.JSONDecodeError:
        state = None

    # A bare integer (e.g. "218887") is itself valid JSON, so json.loads()
    # above succeeds on the OLD pre-inode-tracking format too -- only treat
    # it as the new {inode, offset} shape if it actually decoded to a dict.
    if isinstance(state, dict):
        return state.get('inode'), state.get('offset', 0)

    try:
        return None, int(raw)
    except ValueError:
        return None, 0


def _write_state(offset_path, inode, offset):
    os.makedirs(os.path.dirname(offset_path), exist_ok=True)
    with open(offset_path, 'w') as f:
        json.dump({'inode': inode, 'offset': offset}, f)


def _parse_captures(path, start_offset):
    captures = []
    size = os.path.getsize(path)
    offset = start_offset if start_offset <= size else 0

    with open(path, 'r', errors='replace') as f:
        f.seek(offset)
        for line in f:
            m = CAPTURE_RE.search(line)
            if not m:
                continue
            try:
                captures.append(json.loads(m.group(1)))
            except json.JSONDecodeError:
                continue
        offset = f.tell()

    return captures, offset


def run(log_path=LOG_PATH, offset_path=OFFSET_PATH):
    last_inode, start_offset = _read_state(offset_path)
    all_captures = []

    if last_inode is not None and os.path.exists(log_path):
        current_inode = os.stat(log_path).st_ino
        if current_inode != last_inode:
            # log_path has been rotated since our last read -- finish
            # reading whatever was left in the file we were actually
            # tracking (now renamed) before moving on to the new one, so a
            # slow/failed run right before a rotation doesn't lose that gap
            # permanently. See module docstring.
            rotated_path = f"{log_path}.1"
            if os.path.exists(rotated_path) and os.stat(rotated_path).st_ino == last_inode:
                rotated_captures, _ = _parse_captures(rotated_path, start_offset)
                all_captures.extend(rotated_captures)
            start_offset = 0

    if os.path.exists(log_path):
        captures, new_offset = _parse_captures(log_path, start_offset)
        all_captures.extend(captures)
        new_inode = os.stat(log_path).st_ino
        _write_state(offset_path, new_inode, new_offset)
    else:
        # log_path itself is gone (shouldn't happen in practice -- kamailio
        # always has something to log to) -- still persist whatever we
        # recovered from the rotated file above rather than dropping it.
        _write_state(offset_path, None, 0)

    if all_captures:
        with connection() as conn:
            with conn.cursor() as cur:
                cur.executemany(INSERT_SQL, all_captures)

    return len(all_captures)


if __name__ == '__main__':
    inserted = run()
    print(f'ingested {inserted} STIR/SHAKEN capture rows')
