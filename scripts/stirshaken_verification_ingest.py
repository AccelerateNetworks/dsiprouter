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
import stat
import subprocess
import sys
import tempfile
from datetime import datetime

KAMAILIO_LOG = "/var/log/kamailio.log"
NGINX_LOG = os.environ.get("STIRSHAKEN_NGINX_LOG", "/var/log/nginx/certs.example.net/access.log")
# State lives with the host's data, not in the code tree: /opt/dsiprouter is
# root-owned code (and audited), and a checkout must not touch it. The
# directory is root:root 0700 and checked on every run: this runs as root, and
# /var/lib/dsiprouter is writable by the unprivileged dsiprouter user on some
# hosts, so nothing root reads or writes may live there.
STATE_DIR_DEFAULT = "/var/lib/dsiprouter-ingest"
_STATE_ENV = os.environ.get("STIRSHAKEN_INGEST_STATE")
STATE_FILE = _STATE_ENV or os.path.join(STATE_DIR_DEFAULT, "stirshaken_ingest_state.json")
# an explicit override (tests, odd hosts) turns off all legacy migration
STATE_OVERRIDDEN = bool(_STATE_ENV)
STATE_OWNER_UID = 0          # tests patch this to os.getuid()
STATE_MAX_BYTES = 1024 * 1024
# where older versions kept it: read once, so the move keeps the offsets,
# then removed after the first successful save
LEGACY_STATE_FILES = (
    "/var/lib/dsiprouter/stirshaken_ingest_state.json",
    "/opt/dsiprouter/scripts/.stirshaken_ingest_state.json",
)
# the lock lives in the root-only state directory: a fixed name in /tmp,
# opened by root, is a symlink target for anyone who can write there
LOCK_NAME = ".stirshaken_ingest.lock"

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

# scripts/sip_health_check.py's stir_cert probe fetches a real token-shaped
# x5u URL with this User-Agent prefix (sip_health_check.STIR_UA). It is our
# own monitoring, not a verifier: never record it as a fetch.
HEALTH_PROBE_UA_PREFIX = "callpipe-health/"

_MONTHS = {m: i + 1 for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


class StateError(Exception):
    """State dir/file unusable; the run must stop before touching the DB."""


def _warn(msg):
    sys.stderr.write(f"stirshaken_ingest: {msg}\n")


def _state_dir():
    return os.path.dirname(os.path.abspath(STATE_FILE))


def _ensure_state_dir():
    """Create (0700) if missing, then require a real directory owned by
    STATE_OWNER_UID that nobody else can write. Raises StateError."""
    d = _state_dir()
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        st = os.lstat(d)
    except OSError as ex:
        raise StateError(f"state directory {d} unusable: {ex}")
    if not stat.S_ISDIR(st.st_mode):
        raise StateError(f"state directory {d} is not a real directory (symlink?)")
    if st.st_uid != STATE_OWNER_UID:
        raise StateError(f"state directory {d} not owned by uid {STATE_OWNER_UID}")
    if st.st_mode & 0o022:
        raise StateError(f"state directory {d} is group/world-writable")
    return d


def _read_regular(path):
    """Read a small regular file without following a symlink or blocking on a
    FIFO. FileNotFoundError if absent, StateError if unsafe."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise
    except OSError as ex:
        raise StateError(f"cannot open {path}: {ex}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise StateError(f"{path} is not a regular file")
        # root reads this: only trust what root wrote and nobody else can
        # rewrite (the dsiprouter user can write /var/lib/dsiprouter)
        if st.st_uid != STATE_OWNER_UID:
            raise StateError(f"{path} not owned by uid {STATE_OWNER_UID}")
        if st.st_mode & 0o022:
            raise StateError(f"{path} is group/world-writable")
        if st.st_size > STATE_MAX_BYTES:
            raise StateError(f"{path} is larger than {STATE_MAX_BYTES} bytes")
        with os.fdopen(fd, "rb", closefd=False) as f:
            data = f.read(STATE_MAX_BYTES + 1)
        if len(data) > STATE_MAX_BYTES:
            raise StateError(f"{path} is larger than {STATE_MAX_BYTES} bytes")
        return data
    except OSError as ex:
        raise StateError(f"cannot read {path}: {ex}")
    finally:
        os.close(fd)


def _parse_state(data, path):
    try:
        obj = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as ex:
        raise StateError(f"{path} is not valid JSON: {ex}")
    if not isinstance(obj, dict):
        raise StateError(f"{path} does not hold a JSON object")
    state = {}
    for key, ent in obj.items():
        ino = ent.get("inode") if isinstance(ent, dict) else None
        off = ent.get("offset") if isinstance(ent, dict) else None
        if (isinstance(ino, int) and not isinstance(ino, bool)
                and isinstance(off, int) and not isinstance(off, bool) and off >= 0):
            state[key] = {"inode": ino, "offset": off}
        else:
            # a dropped entry would restart that log at offset 0 and
            # re-insert it all; stop (active file) or ignore the whole file
            # (legacy, see _load_state) instead of partially trusting it
            raise StateError(f"{path}: malformed entry {key!r}")
    return state


def _same_file(a, b):
    return os.path.realpath(a) == os.path.realpath(b)


def _load_state():
    """Return the saved state dict, or None for a genuine first run (no state
    file, no usable legacy file). Raises StateError if STATE_FILE exists but
    is unsafe or corrupt: that must not be mistaken for a first run."""
    try:
        return _parse_state(_read_regular(STATE_FILE), STATE_FILE)
    except FileNotFoundError:
        pass
    if STATE_OVERRIDDEN:
        return None
    for path in LEGACY_STATE_FILES:
        if _same_file(path, STATE_FILE):
            continue
        try:
            return _parse_state(_read_regular(path), path)
        except FileNotFoundError:
            continue
        except StateError as ex:
            _warn(f"ignoring legacy state: {ex}")
    return None


def _save_state(state):
    d = _ensure_state_dir()
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(
                "w", dir=d, prefix=".stirshaken_ingest_state.", delete=False) as f:
            tmp = f.name
            json.dump(state, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, STATE_FILE)
        tmp = None
        dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except BaseException:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise
    # the new file now holds the offsets: drop the legacy copies
    if not STATE_OVERRIDDEN:
        for path in LEGACY_STATE_FILES:
            if os.path.lexists(path) and not _same_file(path, STATE_FILE):
                try:
                    os.remove(path)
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
    # Open first, then fstat the open handle: no stat-vs-open rotation race.
    # Any OSError (missing, unreadable, I/O error) propagates to _main, which
    # exits 1 without saving state.
    # O_NONBLOCK so a FIFO planted at the path can't hang the open; no
    # O_NOFOLLOW, since a log may legitimately be a symlink.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{path}: not a regular file")
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as f:
        entry = state.get(key)
        if entry is None or entry.get("inode") != st.st_ino or entry.get("offset", 0) > st.st_size:
            offset = 0
        else:
            offset = entry["offset"]
        f.seek(offset)
        data = f.read()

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
        if (d["ua"] or "").startswith(HEALTH_PROBE_UA_PREFIX):
            continue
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
    try:
        _main()
    except StateError as ex:
        _warn(str(ex))
        sys.exit(1)


def _main():
    # Before any SQL: an unusable state dir/file must stop the run here, not
    # after rows were inserted that could never be recorded (and would then be
    # re-inserted every minute).
    try:
        state_dir = _ensure_state_dir()
    except StateError as ex:
        _warn(str(ex))
        sys.exit(1)
    lock_fd = os.open(os.path.join(state_dir, LOCK_NAME),
                      os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(lock_fd)
        return  # another run is still in progress; skip this tick

    try:
        state = _load_state()
    except StateError as ex:
        _warn(str(ex))
        sys.exit(1)
    first_run = state is None
    if first_run:
        state = {}

    # A missing/unreadable log stops the run without saving state. Saving
    # anyway kept the state file fresh while nothing was read (2026-11-30: a
    # wrong log path for 16 hours), so the route monitor's stalled-ingest guard
    # never tripped and it judged every call with no fetch data. Exiting lets
    # that guard work. NOTE: this relies on logrotate using `create` (or
    # `copytruncate`) for both logs; `nocreate` leaves the file absent until
    # the next log write, stalling ingest (and the route monitor) meanwhile.
    try:
        kam_lines, kam_entry = _read_new_lines(KAMAILIO_LOG, state, "kamailio")
        nginx_lines, nginx_entry = _read_new_lines(NGINX_LOG, state, "nginx")
    except OSError as ex:
        _warn(f"log file missing or unreadable, state not saved: {ex}")
        sys.exit(1)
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
