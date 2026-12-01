#!/usr/bin/env python3
"""
Populate kamailio.dsip_stirshaken_verification from the rotated-cert-URL
prototype (see /etc/dsiprouter/kamailio/stir-shaken.cfg STIRSHAKEN_OUTBOUND
and /etc/nginx/sites-enabled/certs.example.net.conf).

Tracks a persistent byte offset per log file (STATE_FILE) instead of
re-parsing a trailing time window on every run. Each line is read exactly
once, ever, which is what actually fixes correctness here -- two earlier
approaches both undercounted in different ways:

  1. A single rolling summary row with fetch_count=GREATEST(old, seen-this-run)
     undercounted whenever two fetches for the same token landed more than one
     window apart (the second run's window no longer contained the first
     fetch line, so GREATEST(1, 1) never became 2).
  2. Recomputing fetch_count from a permanent child table keyed on
     (token, fetch_at, fetch_ip) fixed that, but fetch_at only has one-second
     resolution (nginx's default $time_local has no sub-second field), so two
     *genuinely separate* requests from the same IP in the same second are
     indistinguishable by content and collapse into one row.

     (Since 2026-10-21 fetch_at is DATETIME(3), taken from the precise_147l
     log format's msec= field, so same-second fetches now also order
     correctly -- first_ip/fetch_delay_ms used to pick an arbitrary one.)

Offset tracking sidesteps the whole class of bug: nothing needs to be
"recognized" by its parsed fields to avoid double-counting, because a line is
simply never read a second time. Two byte-identical log lines are still two
distinct file positions, so both get processed.

A flock keeps two overlapping cron ticks (e.g. a slow run bleeding into the
next minute) from reading the same new bytes twice.

Intended to run once a minute via cron:
  * * * * *  /usr/bin/python3 /opt/dsiprouter/scripts/stirshaken_verification_ingest.py
"""
import fcntl
import json
import os
import re
import subprocess
import sys
from datetime import datetime

KAMAILIO_LOG = "/var/log/kamailio.log"
NGINX_LOG = os.environ.get("STIRSHAKEN_NGINX_LOG", "/var/log/nginx/certs.example.net/access.log")
# State lives with the host's data, not in the code tree: /opt/dsiprouter is
# root-owned code (and audited), and a checkout must not touch it.
STATE_FILE = os.environ.get("STIRSHAKEN_INGEST_STATE", "/var/lib/dsiprouter/stirshaken_ingest_state.json")
# where older versions kept it: read once, so the move keeps the offsets
OLD_STATE_FILE = "/opt/dsiprouter/scripts/.stirshaken_ingest_state.json"
LOCK_FILE = "/tmp/.stirshaken_ingest.lock"

# Bound the size of any single mysql invocation, regardless of how large a
# backlog gets. Before this, one monolithic `mysql` call handled the whole
# run's INSERTs -- fine at normal per-minute volume, but a run that can't
# advance the offset (any cause; the >255-char-UA bug below was one trigger,
# an unrelated one-off DB hiccup at 11:02:49 on 2026-09-25 was another) keeps
# re-reading and re-attempting the SAME ever-growing backlog every tick
# forever, since a failed run never shrinks it. That incident piled up to
# 160k+ unprocessed access-log lines and 6.5M+ dsip_stirshaken_fetches rows
# before a single `mysql` call had any chance of finishing inside a sane
# timeout. Chunking keeps each invocation's size bounded no matter how large
# the backlog grows, so it can always make forward progress.
CHUNK_SIZE = 2000
SUBPROC_TIMEOUT = 60

SIGN_RE = re.compile(
    r"^(?P<mon>\w+)\s+(?P<day>\d+)\s+(?P<time>\d\d:\d\d:\d\d)\s+\S+\s+\S+:\s+.*"
    r"\[STIRSHAKEN_SIGN\]\s+callid=(?P<callid>\S+)\s+token=(?P<token>[a-f0-9]{10})\s+"
    r"gw=(?P<gw>\S+)\s+dest=(?P<dest>\S+)\s+from=\S+\s+x5u=\S+\s+ts=(?P<ts>\d+)"
)
ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) /(?P<path>[a-f0-9]{10}) \S+" (?P<status>\d+) \d+ '
    r'"(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
    # precise_147l log format (/etc/nginx/conf.d/147l-log-format.conf);
    # optional so a line in the default format still parses at 1s resolution.
    r'(?: msec=(?P<msec_s>\d+)\.(?P<msec_ms>\d{3}))?'
)

_MONTHS = {m: i + 1 for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


def _load_state():
    for path in (STATE_FILE, OLD_STATE_FILE):
        try:
            with open(path) as f:
                return json.load(f)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            return {}
    return {}


def _save_state(state):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, STATE_FILE)
    # the new file now holds the offsets: drop the copy in the code tree
    if os.path.exists(OLD_STATE_FILE):
        try:
            os.remove(OLD_STATE_FILE)
        except OSError:
            pass


def _chunks(seq, size):
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


def _run_sql(sql, timeout=SUBPROC_TIMEOUT):
    """Run one script against `mysql kamailio`. Raises on any failure --
    caller must not save state afterward, so a failed run gets retried
    (re-reading the same bytes) next tick instead of silently skipping the
    lines it failed to insert."""
    proc = subprocess.run(
        ["mysql", "kamailio"], input=sql, capture_output=True, text=True, timeout=timeout
    )
    if proc.returncode != 0:
        raise RuntimeError(f"mysql exited {proc.returncode}: {proc.stderr}")


def _read_new_lines(path, state, key):
    """Return (new_complete_lines, updated_state_entry) for one log file.

    Detects rotation (inode change, or a stored offset past the current file
    size -- e.g. logrotate's copytruncate zeroing the file in place) and
    restarts from 0 in that case. Never consumes a trailing partial line
    (one not yet terminated by \\n), since that may still be mid-write.
    """
    try:
        st = os.stat(path)
    except OSError:
        return [], state.get(key)

    entry = state.get(key)
    if entry is None or entry.get("inode") != st.st_ino or entry.get("offset", 0) > st.st_size:
        offset = 0
    else:
        offset = entry["offset"]

    try:
        with open(path, "rb") as f:
            f.seek(offset)
            data = f.read()
    except OSError:
        return [], entry

    last_newline = data.rfind(b"\n")
    if last_newline == -1:
        # no complete line since last offset
        return [], {"inode": st.st_ino, "offset": offset}

    complete = data[:last_newline]
    new_offset = offset + last_newline + 1
    lines = complete.decode("utf-8", errors="replace").split("\n")
    return lines, {"inode": st.st_ino, "offset": new_offset}


def _parse_signs(lines):
    year = datetime.now().year
    rows = []
    for line in lines:
        m = SIGN_RE.match(line)
        if not m:
            continue
        d = m.groupdict()
        try:
            mon = _MONTHS[d["mon"]]
            ts = datetime.strptime(f"{year}-{mon:02d}-{int(d['day']):02d} {d['time']}",
                                    "%Y-%m-%d %H:%M:%S")
        except (KeyError, ValueError):
            continue
        # kamailio.log has no year; a box that's down over a Dec31->Jan1
        # rollover and catches up afterward would misdate any straggling
        # Dec 31 lines to the new year. Processing runs every minute in
        # normal operation, so this is not a practical concern.
        rows.append({
            "call_id": d["callid"], "token": d["token"], "gw": d["gw"],
            "dest_tn": d["dest"], "signed_at": ts,
        })
    return rows


def _parse_fetches(lines):
    events = []
    for line in lines:
        m = ACCESS_RE.match(line)
        if not m:
            continue
        d = m.groupdict()
        try:
            if d["msec_s"]:
                # Local naive time, same as $time_local minus its offset
                # (verified identical to the second on 927k lines), plus ms.
                ts = datetime.fromtimestamp(int(d["msec_s"])).replace(
                    microsecond=int(d["msec_ms"]) * 1000)
            else:
                ts = datetime.strptime(d["time"].split()[0], "%d/%b/%Y:%H:%M:%S")
        except (ValueError, OverflowError, OSError):
            continue
        # fetch_ua is an unauthenticated, attacker-controlled HTTP header with
        # no length limit -- truncate defensively so one pathological request
        # (seen in practice: a >255-char UA wedged the whole batch insert and,
        # because a failed run doesn't advance the offset, kept getting
        # retried and duplicated every minute) can't ever break ingestion.
        ua = d["ua"][:512] if d["ua"] else d["ua"]
        events.append({"token": d["path"], "fetch_at": ts, "fetch_ip": d["ip"], "fetch_ua": ua})
    return events


def main():
    lock_fd = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return  # another run is still in progress; skip this tick

    state = _load_state()
    first_run = not state

    kam_lines, kam_entry = _read_new_lines(KAMAILIO_LOG, state, "kamailio")
    nginx_lines, nginx_entry = _read_new_lines(NGINX_LOG, state, "nginx")
    if kam_entry is not None:
        state["kamailio"] = kam_entry
    if nginx_entry is not None:
        state["nginx"] = nginx_entry

    if first_run:
        # Seed the checkpoint to current EOF and stop -- the existing table
        # was already populated by the previous (window-based) ingester, so
        # catching up on the full historical backlog through this new
        # offset-based path would just re-derive (and potentially conflict
        # with) data we already have. Everything from this point forward is
        # tracked exactly once.
        _save_state(state)
        return

    signs = _parse_signs(kam_lines)
    fetch_events = _parse_fetches(nginx_lines)

    if not signs and not fetch_events:
        _save_state(state)
        return

    sign_stmts = [
        "INSERT INTO dsip_stirshaken_verification "
        "(call_id, token, gw, dest_tn, signed_at) VALUES "
        f"({_q(s['call_id'])}, {_q(s['token'])}, {_q(s['gw'])}, {_q(s['dest_tn'])}, "
        f"{_q(s['signed_at'].strftime('%Y-%m-%d %H:%M:%S'))}) "
        "ON DUPLICATE KEY UPDATE gw=VALUES(gw), dest_tn=VALUES(dest_tn);"
        for s in signs
    ]

    # Every event gets its own auto-increment row now -- no natural-key
    # uniqueness to rely on (or lose information to), since offset tracking
    # already guarantees each line is only ever seen once.
    fetch_stmts = [
        "INSERT INTO dsip_stirshaken_fetches (token, fetch_at, fetch_ip, fetch_ua) VALUES "
        f"({_q(f['token'])}, {_q(f['fetch_at'].strftime('%Y-%m-%d %H:%M:%S.%f')[:-3])}, "
        f"{_q(f['fetch_ip'])}, {_q(f['fetch_ua'])});"
        for f in fetch_events
    ]

    touched_tokens = sorted({s["token"] for s in signs} | {f["token"] for f in fetch_events})

    try:
        # Wrapped in one transaction per chunk: innodb_flush_log_at_trx_commit=1
        # on this box means every autocommit statement fsyncs individually --
        # 2000 unwrapped single-row INSERTs was 2000 fsyncs and took minutes,
        # not the sub-second it should. This is very likely also why the
        # *original*, unchunked script could time out at 30s from an ordinary
        # per-minute batch in the first place, not just under a huge backlog.
        for chunk in _chunks(sign_stmts, CHUNK_SIZE):
            _run_sql("START TRANSACTION;\n" + "\n".join(chunk) + "\nCOMMIT;")
        for chunk in _chunks(fetch_stmts, CHUNK_SIZE):
            _run_sql("START TRANSACTION;\n" + "\n".join(chunk) + "\nCOMMIT;")

        # Chunked by token too -- the JOIN's cost scales with how many tokens
        # it aggregates over, so don't assume touched_tokens is always small.
        for tok_chunk in _chunks(touched_tokens, CHUNK_SIZE):
            token_list = ", ".join(_q(t) for t in tok_chunk)
            _run_sql(f"""
                UPDATE dsip_stirshaken_verification v
                JOIN (
                    SELECT token,
                           MIN(fetch_at) AS first_fetch_at,
                           COUNT(*) AS cnt,
                           SUBSTRING_INDEX(GROUP_CONCAT(fetch_ip ORDER BY fetch_at, id SEPARATOR ','), ',', 1) AS first_ip,
                           SUBSTRING_INDEX(GROUP_CONCAT(fetch_ua ORDER BY fetch_at, id SEPARATOR '\x01'), '\x01', 1) AS first_ua
                    FROM dsip_stirshaken_fetches
                    WHERE token IN ({token_list})
                    GROUP BY token
                ) f ON f.token = v.token
                SET v.fetched = 1,
                    v.fetch_at = f.first_fetch_at,
                    v.fetch_ip = f.first_ip,
                    v.fetch_ua = LEFT(f.first_ua, 255),
                    v.fetch_count = f.cnt,
                    -- signed_at is still whole-second (kamailio.log), so
                    -- this reads up to 999ms high; fetch side is exact.
                    v.fetch_delay_ms = GREATEST(0, TIMESTAMPDIFF(MICROSECOND, v.signed_at, f.first_fetch_at) DIV 1000)
                WHERE v.token IN ({token_list});
            """)
    except (subprocess.TimeoutExpired, RuntimeError) as ex:
        sys.stderr.write(f"{ex}\n")
        sys.exit(1)

    # Only persist the new offsets after every chunk above has succeeded, so a
    # failed run gets retried (re-reading the same bytes) next tick instead of
    # silently skipping the lines it failed to insert.
    _save_state(state)


def _q(val):
    """Quote a value for inline SQL. Trusted input only (regex-validated log fields)."""
    if val is None:
        return "NULL"
    escaped = str(val).replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


if __name__ == "__main__":
    main()
