#!/usr/bin/env python3
"""Health checks for a dSIPRouter SIP host (LCR or SBC).

Checks (stdlib only, read-only against the local host):
  kamailio   kamcmd core.uptime, core.shmmem (free ratio), version reachable
  dispatcher kamcmd dispatcher.list: per set active/inactive/probing/disabled
             destinations, per-flag counts (e.g. AX), a set with none active fails
  rtpengine  NG protocol "ping" on the control socket from rtpengine.conf
  mariadb    SELECT 1 over the local socket, thread usage
  replication SHOW ALL SLAVES STATUS: IO/SQL threads and lag per connection
  systemd    services in the failed state (--ignore-units for known ones)
  gui        GET the GUI login page over HTTPS (certificate not verified: local).
             This is the management website, NOT the call path: it exports
             callpipe_admin_web_up and a failure reason (timeout = the single
             bjoern worker is busy, refused/bad_gateway = GUI process down)
  gui_db     connections and longest running statement of the GUI's own
             MariaDB account (--gui-db-user) from the processlist
  gui_unit   systemd state of the GUI unit (active, restarts, memory vs
             MemoryMax) and the accept backlog on its unix socket: bjoern
             serves one request at a time, so a backlog means requests are
             queued behind a long-running one
  stir_cert  GET the STIR/SHAKEN certificate URL Kamailio signs with (x5u
             base from kamcmd cfg.get, TLS verified), parse every PEM cert,
             export the leaf's expiry and whether it matches the local signing
             key. Remote carriers fetch this URL to verify our calls. Successes
             are cached for --stir-interval seconds (failures re-probe every
             run). The probe fetches a token-shaped x5u like the ones Kamailio
             signs with (STIR_PROBE_TOKEN) with User-Agent STIR_UA, which the
             verification ingest skips. Signing state (stir_shaken_enabled, key,
             x5u set) is always exported and checked against
             --stir-signing-expected
  sip        SIP OPTIONS to every kamailio listening socket (inbound path:
             the same sockets carriers and customers hit); TLS ports use TLS,
             other TCP ports a connect only. Any 2xx-4xx answer counts as alive.

Outbound health comes from the dispatcher check (Kamailio's own OPTIONS
pings to every carrier gateway, with latency) so no call is ever needed.

Output: Prometheus textfile-collector metrics (written atomically) and exit
status 0 (all good), 1 (a check failed), 2 (usage error / refused).

Synthetic call (OFF unless explicitly asked, may be billed):
  --place-test-call --i-understand-this-may-be-billed --call-to NUMBER
  --call-via HOST[:PORT] [--call-from USER] [--call-direction inbound|outbound]
  Sends one INVITE, and CANCELs as soon as the far end rings (not answered,
  so normally not billed). If the call is answered anyway it is ACKed and
  hung up at once. Carrier billing rules differ: pick a test number you are
  allowed to dial. Digest credentials, if the router challenges, come from
  the HEALTH_SIP_USER / HEALTH_SIP_PASS environment variables.
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_TEXTFILE_DIR = '/var/lib/prometheus/node-exporter'   # Debian node-exporter default
PROM_NAME = 'callpipe_health.prom'
RTPENGINE_CONF = '/etc/rtpengine/rtpengine.conf'

# --------------------------------------------------------------- metrics


class Metrics:
    """Collects samples, renders the text exposition format."""

    def __init__(self):
        self._help = {}
        self._samples = []

    def add(self, name, value, labels=None, help_text=None, mtype='gauge'):
        if help_text and name not in self._help:
            self._help[name] = (mtype, help_text)
        self._samples.append((name, labels or {}, value))

    @staticmethod
    def _esc(v):
        return str(v).replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')

    def render(self):
        out, seen, series = [], set(), set()
        for name, labels, value in sorted(self._samples, key=lambda s: s[0]):
            key = (name, tuple(sorted(labels.items())))
            if key in series:      # node_exporter rejects the whole file on a duplicate series
                continue
            series.add(key)
            if name not in seen:
                seen.add(name)
                if name in self._help:
                    out.append(f'# HELP {name} {self._help[name][1]}')
                    out.append(f'# TYPE {name} {self._help[name][0]}')
            lab = ''
            if labels:
                lab = '{' + ','.join(f'{k}="{self._esc(v)}"' for k, v in sorted(labels.items())) + '}'
            out.append(f'{name}{lab} {value}')
        return '\n'.join(out) + '\n'


def write_textfile(path, text):
    """Atomic: node_exporter must never read a half-written file."""
    d = os.path.dirname(path) or '.'
    fd, tmp = tempfile.mkstemp(prefix='.' + os.path.basename(path), dir=d)
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# monotonic time by which every check must be done (main() sets it from
# --run-budget): the unit's TimeoutStartSec kills the run otherwise, before the
# textfile is written, and stale metrics stay on disk. Subprocess timeouts are
# capped by what is left, and checks not started in time are reported failed.
DEADLINE = None


def time_left(default):
    if DEADLINE is None:
        return default
    return max(0.5, min(default, DEADLINE - time.monotonic()))


def run(cmd, timeout=10, inp=None):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=time_left(timeout), input=inp)
    return p.returncode, p.stdout, p.stderr


# --------------------------------------------------------------- kamailio

def parse_kamcmd_kv(text):
    """kamcmd prints '{\\n\\tkey: value\\n ...}' blocks."""
    kv = {}
    for line in text.splitlines():
        m = re.match(r'^\s*([A-Za-z_]+):\s*(.*?)\s*$', line)
        if m:
            kv[m.group(1)] = m.group(2)
    return kv


def parse_dispatcher_list(text):
    """-> [{'set': int, 'uri': str, 'flags': str, 'latency_avg': int|None, 'timeout': int|None}]"""
    dests, setid, cur = [], None, None
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r'^ID:\s*(-?\d+)$', s)
        if m:
            setid = int(m.group(1))
        elif s.startswith('DEST:'):
            cur = {'set': setid, 'uri': '', 'flags': '', 'latency_avg': None, 'timeout': None}
            dests.append(cur)
        elif cur is not None:
            m = re.match(r'^(URI|FLAGS|AVG|TIMEOUT):\s*(.*)$', s)
            if m:
                k, v = m.groups()
                if k == 'URI':
                    cur['uri'] = v
                elif k == 'FLAGS':
                    cur['flags'] = v
                elif k == 'AVG' and v.lstrip('-').isdigit():
                    cur['latency_avg'] = int(v)
                elif k == 'TIMEOUT' and v.isdigit():
                    cur['timeout'] = int(v)
    return dests


def dest_state(flags):
    """Primary state is the FIRST flag: A active, I inactive, T trying (failing, not yet
    inactive), D disabled, P probing. The rest are modifiers: with ds_probing_mode 3 a
    healthy keepalive gateway reads AP (or AX), so a trailing P/X must not change it."""
    f = flags.upper()[:1]
    return {'A': 'active', 'D': 'disabled', 'I': 'inactive', 'T': 'probing', 'P': 'probing'}.get(f, 'inactive')


def uri_host(uri):
    m = re.match(r'^sips?:(?:[^@]*@)?(\[[^\]]+\]|[^:;>]+)', uri)
    return m.group(1) if m else uri


def check_kamailio(args, m):
    rc, out, err = run([args.kamcmd, 'core.uptime'])
    if rc != 0:
        return False, 'kamcmd core.uptime failed: ' + (err.strip() or out.strip())[:120]
    up = parse_kamcmd_kv(out)
    uptime = int(up.get('uptime', '0') or 0)
    m.add('callpipe_kamailio_uptime_seconds', uptime, help_text='Kamailio uptime from kamcmd core.uptime')
    ok, msg = True, f'uptime {uptime}s'
    rc, out, _ = run([args.kamcmd, 'core.shmmem'])
    if rc == 0:
        sh = parse_kamcmd_kv(out)
        total, free = int(sh.get('total', '0') or 0), int(sh.get('free', '0') or 0)
        if total:
            ratio = free / total
            m.add('callpipe_kamailio_shm_free_bytes', free, help_text='Free shared memory')
            m.add('callpipe_kamailio_shm_total_bytes', total, help_text='Total shared memory')
            m.add('callpipe_kamailio_shm_free_ratio', round(ratio, 4), help_text='Free/total shared memory')
            if ratio * 100 < args.shm_min_free_pct:
                ok, msg = False, f'shm free {ratio * 100:.1f}% < {args.shm_min_free_pct}%'
    else:
        ok, msg = False, 'kamcmd core.shmmem failed'
    return ok, msg


def check_dispatcher(args, m):
    rc, out, err = run([args.kamcmd, 'dispatcher.list'])
    if rc != 0:
        return False, 'kamcmd dispatcher.list failed: ' + (err.strip() or out.strip())[:120]
    dests = parse_dispatcher_list(out)
    if not dests:
        return False, 'dispatcher has no destinations'
    ignore = {int(x) for x in args.ds_ignore_sets.split(',') if x.strip()}
    sets, flagcount = {}, {}
    for d in dests:
        st = dest_state(d['flags'])
        sets.setdefault(d['set'], {'active': 0, 'inactive': 0, 'probing': 0, 'disabled': 0})[st] += 1
        flagcount[d['flags']] = flagcount.get(d['flags'], 0) + 1
        lab = {'set': d['set'], 'dest': d['uri']}   # full URI: two ports/transports on one host stay distinct
        if d['latency_avg'] is not None:
            m.add('callpipe_dispatcher_latency_avg_ms', d['latency_avg'], lab,
                  'Average OPTIONS ping latency to the destination (ds_ping_latency_stats)')
        if d['timeout'] is not None:
            m.add('callpipe_dispatcher_ping_timeouts', d['timeout'], lab, 'Ping timeouts counted by dispatcher')
    bad = []
    for sid, c in sorted(sets.items()):
        for st, n in c.items():
            m.add('callpipe_dispatcher_destinations', n, {'set': sid, 'state': st},
                  'Dispatcher destinations by set and state')
        if c['active'] == 0 and sid not in ignore and sum(c.values()) > c['disabled']:
            bad.append(sid)
    for fl, n in sorted(flagcount.items()):
        m.add('callpipe_dispatcher_flags', n, {'flags': fl}, 'Dispatcher destinations by raw flags (A* = active)')
    total_active = sum(c['active'] for c in sets.values())
    msg = f'{total_active}/{len(dests)} active in {len(sets)} sets'
    if bad:
        return False, msg + '; no active destination in set(s) ' + ','.join(map(str, bad))
    return True, msg


# --------------------------------------------------------------- rtpengine

def rtpengine_ng_addr(conf_path):
    """-> (host, port) of listen-ng from rtpengine.conf (udp/tcp prefixes tolerated)."""
    try:
        text = open(conf_path).read()
    except OSError:
        return None
    m = re.search(r'^\s*listen-ng\s*=\s*(?:(?:udp|tcp):)?(\[[^\]]+\]|[^:\s]+):(\d+)', text, re.M)
    if not m:
        return None
    return m.group(1).strip('[]'), int(m.group(2))


def ng_ping(host, port, timeout=2.0):
    """bencode 'ping' over UDP; returns round trip seconds or raises."""
    fam = socket.AF_INET6 if ':' in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    cookie = secrets.token_hex(4).encode()
    try:
        t0 = time.monotonic()
        s.sendto(cookie + b' d7:command4:pinge', (host, port))
        data, _ = s.recvfrom(512)
        rtt = time.monotonic() - t0
    finally:
        s.close()
    if not data.startswith(cookie + b' ') or b'4:pong' not in data:
        raise ValueError('unexpected NG reply %r' % data[:40])
    return rtt


def check_rtpengine(args, m):
    if args.rtpengine_addr:
        h, _, p = args.rtpengine_addr.rpartition(':')
        addr = (h.strip('[]'), int(p))
    else:
        addr = rtpengine_ng_addr(args.rtpengine_conf)
    if not addr:
        return False, f'no listen-ng in {args.rtpengine_conf}'
    try:
        rtt = ng_ping(addr[0], addr[1])
    except (OSError, ValueError) as e:
        return False, f'ng ping {addr[0]}:{addr[1]} failed: {e}'
    m.add('callpipe_rtpengine_ng_ping_seconds', round(rtt, 5), help_text='RTPEngine NG ping round trip')
    return True, f'pong in {rtt * 1000:.1f}ms'


# --------------------------------------------------------------- mariadb

def mysql_cmd(args, sql, names=False):
    """names=True keeps column names (needed to parse \\G output; -N would drop them)."""
    cmd = [args.mysql]
    if args.mysql_defaults_file:
        cmd.insert(1, f'--defaults-file={args.mysql_defaults_file}')
    return cmd + ([] if names else ['-N']) + ['-B', '-e', sql]


def parse_slaves_status(text):
    """SHOW ALL SLAVES STATUS\\G -> list of dicts keyed by field name."""
    rows, cur = [], None
    for line in text.splitlines():
        if line.startswith('*****'):
            cur = {}
            rows.append(cur)
            continue
        m = re.match(r'^\s*([A-Za-z_]+):\s?(.*)$', line)
        if m and cur is not None:
            cur[m.group(1)] = m.group(2).strip()
    return rows


def check_mariadb(args, m):
    try:
        rc, out, err = run(mysql_cmd(args, 'SELECT 1'))
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f'mysql client failed: {e}'
    if rc != 0 or out.strip() != '1':
        return False, 'SELECT 1 failed: ' + err.strip()[:120]
    rc, out, _ = run(mysql_cmd(args, "SHOW GLOBAL STATUS WHERE Variable_name IN "
                                     "('Threads_connected','Threads_running')"))
    st = dict(l.split('\t') for l in out.splitlines() if '\t' in l)
    for k, name in (('Threads_connected', 'callpipe_mariadb_threads_connected'),
                    ('Threads_running', 'callpipe_mariadb_threads_running')):
        if k in st and st[k].isdigit():
            m.add(name, int(st[k]), help_text=f'MariaDB {k}')
    return True, f"{st.get('Threads_connected', '?')} threads"


def check_systemd(args, m):
    """Services in the failed state, minus --ignore-units. One series per failed unit."""
    try:
        rc, out, err = run(['systemctl', '--failed', '--no-legend', '--plain', '--type=service'])
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f'systemctl failed: {e}'
    if rc != 0:
        return False, 'systemctl --failed: ' + err.strip()[:120]
    ignore = {u.strip() for u in (args.ignore_units or '').split(',') if u.strip()}
    failed = sorted({ln.split()[0] for ln in out.splitlines() if ln.strip()})
    for unit in failed:
        m.add('callpipe_systemd_unit_failed', 1, {'unit': unit, 'ignored': str(int(unit in ignore))},
              'A systemd service in the failed state (ignored=1: on --ignore-units)')
    bad = [u for u in failed if u not in ignore]
    m.add('callpipe_systemd_failed_units', len(bad), help_text='Failed services not on --ignore-units')
    return (not bad, 'failed: ' + ', '.join(bad)) if bad else (True, f'no failed units ({len(failed)} ignored)')


def check_replication(args, m):
    try:
        rc, out, err = run(mysql_cmd(args, 'SHOW ALL SLAVES STATUS\\G', names=True))
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f'mysql client failed: {e}'
    if rc != 0:
        return False, 'SHOW ALL SLAVES STATUS failed: ' + err.strip()[:120]
    rows = parse_slaves_status(out)
    m.add('callpipe_mariadb_replication_connections', len(rows), help_text='Configured replication connections')
    if not rows:
        if args.require_replication:
            return False, 'no replication connection configured'
        return True, 'no replication configured'
    bad = []
    for r in rows:
        name = r.get('Connection_name', '')
        io, sql = r.get('Slave_IO_Running') == 'Yes', r.get('Slave_SQL_Running') == 'Yes'
        lag = r.get('Seconds_Behind_Master', 'NULL')
        lagv = int(lag) if lag.isdigit() else None
        lab = {'connection': name}
        m.add('callpipe_mariadb_replication_io_running', int(io), lab, 'Replica IO thread running')
        m.add('callpipe_mariadb_replication_sql_running', int(sql), lab, 'Replica SQL thread running')
        if lagv is not None:
            m.add('callpipe_mariadb_replication_lag_seconds', lagv, lab, 'Seconds_Behind_Master')
        for k in ('Last_IO_Errno', 'Last_SQL_Errno'):
            if r.get(k, '').isdigit():
                m.add('callpipe_mariadb_replication_' + k.lower(), int(r[k]), lab, f'{k} (0 = none)')
        if not (io and sql):
            bad.append(f'{name or "default"}: IO={r.get("Slave_IO_Running")} SQL={r.get("Slave_SQL_Running")}')
        elif lagv is None or lagv > args.max_repl_lag:
            bad.append(f'{name or "default"}: lag {lag}')
    if bad:
        return False, '; '.join(bad)
    return True, f'{len(rows)} connection(s) running'


# --------------------------------------------------------------- gui

def gui_failure_reason(exc=None, code=None):
    """Short reason label for a failed GUI GET. timeout: nginx accepted but the
    GUI did not answer in time (worker busy); bad_gateway: nginx up, GUI
    process gone; refused: nothing on the port (nginx down)."""
    if code is not None:
        return 'bad_gateway' if code in (502, 503, 504) else f'http_{code}'
    reason = getattr(exc, 'reason', exc)
    if isinstance(reason, (socket.timeout, TimeoutError)) or 'timed out' in str(exc):
        return 'timeout'
    if isinstance(reason, ConnectionRefusedError) or 'refused' in str(exc).lower():
        return 'refused'
    if isinstance(reason, ssl.SSLError):
        return 'tls'
    return 'error'


def check_gui(args, m):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t0 = time.monotonic()

    def down(reason, msg):
        m.add('callpipe_admin_web_up', 0, help_text='1 if the management website (GUI) answered its login page')
        m.add('callpipe_admin_web_failure', 1, {'reason': reason},
              'Why the management website check failed (timeout = worker busy, bad_gateway = GUI down)')
        return False, msg
    try:
        with urllib.request.urlopen(args.gui_url, timeout=time_left(args.timeout), context=ctx) as r:
            code, body = r.status, r.read(65536).decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        code, body = e.code, ''
    except (OSError, ValueError) as e:
        return down(gui_failure_reason(e), f'GET {args.gui_url} failed: {e}')
    dt = time.monotonic() - t0
    m.add('callpipe_gui_http_status', code, help_text='HTTP status of the GUI login page (after redirects)')
    m.add('callpipe_gui_response_seconds', round(dt, 4), help_text='GUI login page response time')
    if code != 200:
        return down(gui_failure_reason(code=code), f'HTTP {code}')
    if args.gui_marker and args.gui_marker.lower() not in body.lower():
        return down('marker', f'HTTP 200 but "{args.gui_marker}" not in page')
    m.add('callpipe_admin_web_up', 1, help_text='1 if the management website (GUI) answered its login page')
    return True, f'HTTP 200 in {dt * 1000:.0f}ms'


def parse_systemctl_show(text):
    return dict(ln.split('=', 1) for ln in text.splitlines() if '=' in ln)


def parse_unix_listen_backlog(text, path):
    """`ss -Hxl` -> accept-queue length (Recv-Q) of the listening socket at
    `path`, or None when nothing listens there."""
    for ln in text.splitlines():
        f = ln.split()
        if len(f) >= 5 and f[4] == path and f[2].isdigit():
            return int(f[2])
    return None


def check_gui_unit(args, m):
    """systemd state of the GUI unit plus the accept backlog of its socket."""
    props = 'ActiveState,SubState,NRestarts,MemoryCurrent,MemoryMax,ExecMainStartTimestamp'
    try:
        rc, out, err = run(['systemctl', 'show', args.gui_unit, '-p', props, '--timestamp=unix'])
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f'systemctl failed: {e}'
    if rc != 0:
        return False, 'systemctl show: ' + err.strip()[:120]
    p = parse_systemctl_show(out)
    lab = {'unit': args.gui_unit}
    active = p.get('ActiveState') == 'active'
    m.add('callpipe_gui_unit_active', int(active), lab, '1 if the GUI systemd unit is active')
    if p.get('NRestarts', '').isdigit():
        m.add('callpipe_gui_unit_restarts', int(p['NRestarts']), lab,
              'Automatic restarts of the GUI unit since it was last started by hand (crash loop if rising)')
    if p.get('MemoryCurrent', '').isdigit():
        m.add('callpipe_gui_unit_memory_bytes', int(p['MemoryCurrent']), lab, 'GUI unit memory use')
    if p.get('MemoryMax', '').isdigit():
        m.add('callpipe_gui_unit_memory_max_bytes', int(p['MemoryMax']), lab, 'GUI unit MemoryMax (OOM-kill limit)')
    ts = p.get('ExecMainStartTimestamp', '')
    if ts.startswith('@') and ts[1:].isdigit():
        m.add('callpipe_gui_unit_start_timestamp_seconds', int(ts[1:]), lab, 'When the GUI process started')
    if not active:
        return False, f"{args.gui_unit} is {p.get('ActiveState', '?')}/{p.get('SubState', '?')}"
    try:
        rc, out, _ = run(['ss', '-Hxl', 'src', args.gui_socket])
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f'ss failed: {e}'
    backlog = parse_unix_listen_backlog(out, args.gui_socket) if rc == 0 else None
    m.add('callpipe_gui_socket_listening', int(backlog is not None), lab,
          '1 if the GUI process listens on its unix socket')
    if backlog is None:
        return False, f'{args.gui_unit} active but nothing listens on {args.gui_socket} (dead worker)'
    m.add('callpipe_gui_socket_backlog', backlog, lab,
          'Connections waiting for the single GUI worker (>0: stuck behind a long request)')
    return True, f"active, {p.get('NRestarts', '?')} restarts, backlog {backlog}"


def check_gui_db(args, m):
    """The GUI's own MariaDB account (resources/systemd/create-gui-db-user.sh):
    its connections and its longest-running statement, from the processlist.
    Kamailio uses another account, so this is GUI load only."""
    if not args.gui_db_user:
        return True, 'no --gui-db-user (GUI shares the Kamailio account)'
    if not re.match(r'^[A-Za-z0-9_]{1,32}$', args.gui_db_user):
        return False, 'bad --gui-db-user'
    sql = ("SELECT COUNT(*), COALESCE(MAX(IF(COMMAND = 'Query', TIME_MS, 0)), 0) / 1000 "
           f"FROM information_schema.PROCESSLIST WHERE USER = '{args.gui_db_user}'")
    try:
        rc, out, err = run(mysql_cmd(args, sql))
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f'mysql client failed: {e}'
    f = out.split()
    if rc != 0 or len(f) != 2:
        return False, 'processlist query failed: ' + err.strip()[:120]
    conns, longest = int(f[0]), float(f[1])
    lab = {'user': args.gui_db_user}
    m.add('callpipe_gui_db_connections', conns, lab, "Connections open under the GUI's own DB account")
    m.add('callpipe_gui_db_longest_query_seconds', round(longest, 3), lab,
          "Longest statement now running under the GUI's DB account (0 = none)")
    return True, f'{conns} connection(s), longest query {longest:.1f}s'


# --------------------------------------------------------------- stir cert

PEM_RE = re.compile(r'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----')
STIR_UA = 'callpipe-health/1 stir-cert-probe'   # stirshaken_verification_ingest skips this prefix
# Fixed token for the probe: the request is the same shape as the x5u Kamailio
# puts in every PASSporT (cert URL + "/" + 10 hex), so it goes through the same
# nginx location carriers hit. No real call token is ever all zeros in practice.
STIR_PROBE_TOKEN = '0000000000'


def stir_probe_url(base):
    """The x5u Kamailio signs with is $ccp(stir_shaken_cert_url) + "/" + token."""
    return base.rstrip('/') + '/' + STIR_PROBE_TOKEN


KAMCMD_CFG_TIMEOUT = 3.0     # one cfg.get; a hung Kamailio costs this once (see check_stir_cert)


def kamcmd_cfg(args, group, name):
    try:
        rc, out, _ = run([args.kamcmd, 'cfg.get', group, name], timeout=min(args.timeout, KAMCMD_CFG_TIMEOUT))
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.strip() if rc == 0 else None


def openssl(argv, inp):
    rc, out, err = run(['openssl'] + argv, inp=inp)
    if rc != 0:
        raise ValueError((err.strip() or 'openssl failed')[:120])
    return out


def cert_not_after(pem):
    """notAfter of one PEM certificate as a unix timestamp (raises ValueError)."""
    out = openssl(['x509', '-noout', '-enddate'], pem).strip()
    if not out.startswith('notAfter='):
        raise ValueError('no notAfter')
    return int(ssl.cert_time_to_seconds(out[len('notAfter='):]))


def pubkey_of_cert(pem):
    return openssl(['x509', '-noout', '-pubkey'], pem).strip()


def pubkey_of_key(path):
    rc, out, err = run(['openssl', 'pkey', '-in', path, '-pubout'])
    if rc != 0:
        raise ValueError((err.strip() or 'openssl pkey failed')[:120])
    return out.strip()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A 3xx comes back as an HTTPError: verifiers fetch the x5u as signed, and
    one that does not follow redirects (or not to http://) would fail."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_stir_cert(url, timeout):
    """GET the cert URL with full TLS verification, https:// only, no redirects
    followed. -> (status, body, seconds); raises ValueError for a non-https URL."""
    if urllib.parse.urlsplit(url).scheme.lower() != 'https':
        raise ValueError('not an https:// URL (verifiers require https)')
    req = urllib.request.Request(url, headers={'User-Agent': STIR_UA})
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context()),
                                         _NoRedirect())
    t0 = time.monotonic()
    try:
        with opener.open(req, timeout=time_left(timeout)) as r:
            return r.status, r.read(65536).decode('ascii', 'replace'), time.monotonic() - t0
    except urllib.error.HTTPError as e:
        return e.code, '', time.monotonic() - t0


def probe_stir_cert(url, key_path, timeout):
    """One probe -> dict of results (never raises for network/parse errors)."""
    r = {'url': url, 'ok': False, 'status': 0, 'chain': 0, 'not_after': None, 'key_match': None,
         'seconds': None, 'error': ''}
    try:
        r['status'], body, r['seconds'] = fetch_stir_cert(stir_probe_url(url), timeout)
    except (OSError, ValueError) as e:
        r['error'] = f'GET {stir_probe_url(url)}: {e}'
        return r
    if r['status'] != 200:
        r['error'] = f'GET {stir_probe_url(url)}: HTTP {r["status"]}' + (
            ' (redirect: not followed, the x5u must serve the certificate itself)'
            if 300 <= r['status'] < 400 else '')
        return r
    pems = PEM_RE.findall(body)
    r['chain'] = len(pems)
    if not pems:
        r['error'] = 'no PEM certificate in the response'
        return r
    try:
        afters = [cert_not_after(p + '\n') for p in pems]
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        r['error'] = f'certificate does not parse: {e}'
        return r
    r['not_after'] = min(afters)     # an intermediate can expire before the leaf
    if key_path and os.path.exists(key_path):
        try:
            r['key_match'] = pubkey_of_cert(pems[0] + '\n') == pubkey_of_key(key_path)
        except (OSError, ValueError, subprocess.TimeoutExpired) as e:
            r['error'] = f'cannot compare with signing key: {e}'
            return r
    if afters[0] <= time.time():
        r['error'] = 'leaf certificate expired'
    elif min(afters) <= time.time():
        r['error'] = 'a chain certificate expired'
    elif r['key_match'] is False:
        r['error'] = 'served certificate does not match the signing key'
    else:
        r['ok'] = True
    return r


def load_stir_cache(path, url, interval, now):
    try:
        with open(path) as f:
            c = json.load(f)
    except (OSError, ValueError):
        return None
    if c.get('ok') and c.get('url') == url and 0 <= now - c.get('probed_at', 0) < interval:
        return c
    return None


def check_stir_cert(args, m):
    """Signing state (always exported, so nothing disappears when signing is
    switched off) plus the x5u certificate URL probe."""
    enabled = kamcmd_cfg(args, 'stir_shaken', 'stir_shaken_enabled')
    # kamcmd unreadable (Kamailio down or hung): no second and third wait for it
    url = args.stir_cert_url or (enabled is not None and kamcmd_cfg(args, 'stir_shaken', 'stir_shaken_cert_url')) or ''
    key = args.stir_key or (enabled is not None and kamcmd_cfg(args, 'stir_shaken', 'stir_shaken_key_path')) or ''
    expected = {'yes': 1, 'no': 0}.get(args.stir_signing_expected)
    if expected is not None:
        m.add('callpipe_stir_signing_expected', expected,
              help_text='1 if this host is meant to sign calls (--stir-signing-expected in /etc/default/callpipe-health)')
    if enabled in ('0', '1'):
        m.add('callpipe_stir_signing_enabled', int(enabled),
              help_text='kamcmd cfg.get stir_shaken stir_shaken_enabled')
    m.add('callpipe_stir_cert_url_set', int(bool(url)), help_text='1 if stir_shaken_cert_url (x5u base) is set')
    m.add('callpipe_stir_key_path_set', int(bool(key)), help_text='1 if stir_shaken_key_path is set')
    m.add('callpipe_stir_key_file_present', int(bool(key) and os.path.isfile(key)),
          help_text='1 if the STIR signing key file exists')
    problems = []
    if expected is None:
        problems.append('set --stir-signing-expected yes|no in /etc/default/callpipe-health')
    if enabled not in ('0', '1'):
        problems.append('cannot read stir_shaken_enabled from kamcmd')
    elif expected == 1 and enabled == '0':
        problems.append('STIR signing is OFF on a host expected to sign')
    signs = enabled == '1' or expected == 1
    if signs and not url:
        problems.append('stir_shaken_cert_url is empty')
    if signs and not (key and os.path.isfile(key)):
        problems.append(f'signing key {key or "(unset)"} missing')
    if not url:
        m.add('callpipe_stir_cert_url_up', 0, {'url': ''},
              '1 if the STIR/SHAKEN x5u certificate URL served a valid certificate')
        return (False, '; '.join(problems)) if problems else (True, 'signing off and no cert URL (not expected to sign)')
    now = time.time()
    r = load_stir_cache(args.stir_state_file, url, args.stir_interval, now) if args.stir_state_file else None
    cached = r is not None
    if not cached:
        r = probe_stir_cert(url, key, args.timeout)
        r['probed_at'] = int(now)
        if args.stir_state_file:
            try:
                write_textfile(args.stir_state_file, json.dumps(r))
            except OSError:
                pass
    lab = {'url': url}
    m.add('callpipe_stir_cert_url_up', int(r['ok']), lab,
          '1 if the STIR/SHAKEN x5u certificate URL served a valid certificate')
    m.add('callpipe_stir_cert_http_status', r['status'], lab, 'HTTP status of the STIR cert URL')
    m.add('callpipe_stir_cert_chain_length', r['chain'], lab, 'PEM certificates served at the STIR cert URL')
    m.add('callpipe_stir_cert_probe_timestamp_seconds', r['probed_at'], lab, 'When the STIR cert URL was last fetched')
    if r['seconds'] is not None:
        m.add('callpipe_stir_cert_fetch_seconds', round(r['seconds'], 4), lab, 'STIR cert URL fetch time')
    if r['not_after'] is not None:
        m.add('callpipe_stir_cert_expiry_timestamp_seconds', r['not_after'], lab, 'Earliest notAfter in the served chain (leaf or intermediate)')
    if r['key_match'] is not None:
        m.add('callpipe_stir_cert_key_match', int(r['key_match']), lab,
              '1 if the served leaf cert matches the local STIR signing key')
    if not r['ok'] and signs:
        problems.append(r['error'])
    if problems:
        return False, '; '.join(problems)
    if not r['ok']:
        return True, f"signing off, not expected; cert URL: {r['error']}"
    days = (r['not_after'] - now) / 86400
    return True, (('signing on, ' if enabled == '1' else 'signing off (not expected), ')
                  + f"{r['chain']} cert(s), first expiry in {days:.0f} d"
                  + ('' if r['key_match'] is None else ', matches signing key') + (' (cached)' if cached else ''))


# --------------------------------------------------------------- sip options

def parse_ss_listeners(text, proc='kamailio'):
    """`ss -H -lntup` -> sorted set of (proto, addr, port) owned by `proc`."""
    socks = set()
    for line in text.splitlines():
        if f'"{proc}"' not in line:
            continue
        f = line.split()
        if len(f) < 5:
            continue
        proto = f[0]
        if proto not in ('udp', 'tcp'):
            continue
        local = f[4]
        addr, _, port = local.rpartition(':')
        addr = addr.strip('[]').split('%')[0]
        if addr in ('*', '0.0.0.0'):
            addr = '127.0.0.1'
        elif addr == '::':
            addr = '::1'
        if port.isdigit():
            socks.add((proto, addr, int(port)))
    return sorted(socks)


def build_options(host, port, proto, local_ip, local_port):
    branch = 'z9hG4bK' + secrets.token_hex(6)
    h = f'[{host}]' if ':' in host else host
    via_proto = {'udp': 'UDP', 'tcp': 'TCP', 'tls': 'TLS'}[proto]
    lh = f'[{local_ip}]' if ':' in local_ip else local_ip
    return (f'OPTIONS sip:healthcheck@{h}:{port} SIP/2.0\r\n'
            f'Via: SIP/2.0/{via_proto} {lh}:{local_port};branch={branch};rport\r\n'
            'Max-Forwards: 5\r\n'
            f'From: <sip:healthcheck@{lh}>;tag={secrets.token_hex(4)}\r\n'
            f'To: <sip:healthcheck@{h}:{port}>\r\n'
            f'Call-ID: hc-{secrets.token_hex(8)}\r\n'
            'CSeq: 1 OPTIONS\r\n'
            'User-Agent: callpipe-health\r\n'
            'Content-Length: 0\r\n\r\n').encode()


def parse_status(data):
    m = re.match(rb'SIP/2\.0 (\d{3})', data)
    return int(m.group(1)) if m else None


TLS_PEER_REJECT = ('CERTIFICATE_REQUIRED', 'certificate required', 'BAD_CERTIFICATE', 'bad certificate',
                   'UNKNOWN_CA', 'unknown ca', 'HANDSHAKE_FAILURE')


def is_ip_literal(host):
    try:
        socket.inet_pton(socket.AF_INET6 if ':' in host else socket.AF_INET, host)
        return True
    except OSError:
        return False


def split_hostport(text, default_port):
    """'host', 'host:port', '[v6]', '[v6]:port', bare 'v6::addr' -> (host, port)."""
    m = re.match(r'^\[([^\]]+)\](?::(\d+))?$', text)
    if m:
        return m.group(1), int(m.group(2) or default_port)
    if text.count(':') == 1:
        h, _, p = text.partition(':')
        return h, int(p)
    return text, default_port


def tls_peer_rejected(exc):
    """True if the TLS peer is alive but refused us (e.g. mandatory client cert)."""
    return isinstance(exc, ssl.SSLError) and any(t in str(exc) for t in TLS_PEER_REJECT)


def sip_options(proto, host, port, timeout=3.0, tls_cert=None, tls_key=None):
    """-> (status_code, rtt_seconds). Raises OSError/ssl.SSLError/ValueError.

    A TLS listener that demands a client certificate we do not have answers with
    an alert (TLS 1.3 delivers it on the first read); see tls_peer_rejected()."""
    fam = socket.AF_INET6 if ':' in host else socket.AF_INET
    t0 = time.monotonic()
    if proto == 'udp':
        s = socket.socket(fam, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.connect((host, port))
            lip, lport = s.getsockname()[:2]
            s.send(build_options(host, port, 'udp', lip, lport))
            while True:
                data = s.recv(65535)
                code = parse_status(data)
                if code is not None and code >= 200:
                    return code, time.monotonic() - t0
        finally:
            s.close()
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        if proto == 'tls':
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            if tls_cert:
                ctx.load_cert_chain(tls_cert, tls_key or None)
            s = ctx.wrap_socket(s, server_hostname=None if is_ip_literal(host) else host)
        lip, lport = s.getsockname()[:2]
        s.sendall(build_options(host, port, proto, lip, lport))
        buf = b''
        while True:
            while b'\r\n\r\n' not in buf:
                chunk = s.recv(65535)
                if not chunk:
                    raise ValueError('connection closed before a final response')
                buf += chunk
            code = parse_status(buf)
            if code is None:
                raise ValueError('no SIP status line')
            if code >= 200:
                return code, time.monotonic() - t0
            # 1xx: drop it (headers + Content-Length body) and wait for the final answer
            head, _, rest = buf.partition(b'\r\n\r\n')
            cl = re.search(rb'(?im)^(?:Content-Length|l):\s*(\d+)', head)
            buf = rest[int(cl.group(1)) if cl else 0:]
    finally:
        s.close()


def check_sip(args, m):
    try:
        rc, out, err = run(['ss', '-H', '-lntup'])
    except OSError as e:
        return False, f'ss failed: {e}'
    skip = {int(x) for x in args.skip_ports.split(',') if x.strip()}
    tls_ports = {int(x) for x in args.tls_ports.split(',') if x.strip()}
    plain_tcp = {int(x) for x in args.connect_only_ports.split(',') if x.strip()}
    socks = [s for s in parse_ss_listeners(out) if s[2] not in skip]
    if not socks:
        return False, 'no kamailio listening sockets found'
    bad = []
    for n, (proto, addr, port) in enumerate(socks):
        if DEADLINE is not None and time.monotonic() >= DEADLINE:
            bad.append(f'{len(socks) - n} socket(s) not probed: run budget used up')
            break
        lab = {'proto': 'tls' if (proto == 'tcp' and port in tls_ports) else proto, 'addr': addr, 'port': port}
        try:
            if proto == 'tcp' and port in plain_tcp:
                t0 = time.monotonic()
                socket.create_connection((addr, port), timeout=time_left(args.timeout)).close()
                code, rtt = 0, time.monotonic() - t0
            else:
                code, rtt = sip_options(lab['proto'], addr, port, time_left(args.options_timeout),
                                        args.tls_client_cert, args.tls_client_key)
            ok = code == 0 or 200 <= code < 500
        except (OSError, ssl.SSLError, ValueError, socket.timeout) as e:
            if lab['proto'] == 'tls' and not args.tls_client_cert and tls_peer_rejected(e):
                code, rtt, ok = 0, 0.0, True      # listener alive, wants a client cert
            else:
                code, rtt, ok = -1, 0.0, False
                err_s = str(e)[:60]
        m.add('callpipe_sip_listener_up', int(ok), lab, 'Listening socket answered SIP OPTIONS (or connect for non-SIP ports)')
        m.add('callpipe_sip_listener_status_code', code, lab, 'SIP status of the OPTIONS probe (0 connect only, -1 none)')
        if ok:
            m.add('callpipe_sip_listener_rtt_seconds', round(rtt, 5), lab, 'OPTIONS probe round trip')
        else:
            bad.append(f"{lab['proto']}:{addr}:{port}" + (f' ({err_s})' if code == -1 else f' (SIP {code})'))
    if bad:
        return False, f'{len(bad)}/{len(socks)} sockets not answering: ' + ', '.join(bad)
    return True, f'{len(socks)} sockets answering'


# --------------------------------------------------------------- synthetic call

def digest_header(user, pw, method, uri, challenge):
    """RFC 2617 MD5 digest from a 401/407 challenge line value."""
    p = dict(re.findall(r'(\w+)="?([^",]*)"?', challenge))
    if not p.get('nonce'):
        raise ValueError('digest challenge without a nonce')
    ha1 = hashlib.md5(f'{user}:{p.get("realm", "")}:{pw}'.encode()).hexdigest()
    ha2 = hashlib.md5(f'{method}:{uri}'.encode()).hexdigest()
    if 'qop' in p:
        nc, cn = '00000001', secrets.token_hex(4)
        resp = hashlib.md5(f'{ha1}:{p["nonce"]}:{nc}:{cn}:auth:{ha2}'.encode()).hexdigest()
        return (f'Digest username="{user}", realm="{p.get("realm", "")}", nonce="{p["nonce"]}", uri="{uri}", '
                f'response="{resp}", algorithm=MD5, qop=auth, nc={nc}, cnonce="{cn}"')
    resp = hashlib.md5(f'{ha1}:{p["nonce"]}:{ha2}'.encode()).hexdigest()
    return (f'Digest username="{user}", realm="{p.get("realm", "")}", nonce="{p["nonce"]}", uri="{uri}", '
            f'response="{resp}", algorithm=MD5')


def _hdr(data, name):
    m = re.search(rb'(?im)^' + name + rb':\s*(.+?)\r?$', data)
    return m.group(1).decode() if m else ''


def _all_hdrs(data, name):
    return [m.decode().strip() for m in re.findall(rb'(?im)^' + name + rb':\s*(.+?)\r?$', data)]


def _uri_of(value):
    m = re.search(r'<([^>]+)>', value)
    return m.group(1) if m else value.split(';')[0].strip()


def _tag(value):
    m = re.search(r';tag=([^;>\s]+)', value)
    return m.group(1) if m else ''


def synthetic_call(via_host, via_port, to_num, from_user, user=None, pw=None, ring_wait=20.0):
    """One INVITE over UDP. Returns dict(result, final_code, pdd).

    result: ringing (CANCELled, call ended unanswered) | answered (a 2xx arrived: it
    was ACKed and BYEd at once, may be billed) | rejected | timeout | error.

    Never leaves a call up: any 2xx to the INVITE, whenever it arrives (also after
    our CANCEL, or when ring_wait expires), is ACKed and ended with a BYE routed over
    the dialog's Record-Route set to the peer's Contact. A ring_wait expiry after a
    1xx sends CANCEL as well."""
    fam = socket.AF_INET6 if ':' in via_host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(1.0)
    s.connect((via_host, via_port))
    lip, lport = s.getsockname()[:2]
    lh = f'[{lip}]' if ':' in lip else lip
    h = f'[{via_host}]' if ':' in via_host else via_host
    call_id = f'hc-{secrets.token_hex(8)}@{lip}'
    ftag = secrets.token_hex(4)
    ruri0 = f'sip:{to_num}@{h}:{via_port}'
    sdp = ('v=0\r\no=hc 1 1 IN IP4 127.0.0.1\r\ns=hc\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n'
           'm=audio 40000 RTP/AVP 0 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\n'
           'a=sendrecv\r\n')

    def msg(method, ruri, cseq, branch, to_tag='', routes=(), extra='', body='', ctype=''):
        to = f'<sip:{to_num}@{h}:{via_port}>' + (f';tag={to_tag}' if to_tag else '')
        rt = ''.join(f'Route: {r}\r\n' for r in routes)
        return (f'{method} {ruri} SIP/2.0\r\nVia: SIP/2.0/UDP {lh}:{lport};branch={branch};rport\r\n'
                f'Max-Forwards: 5\r\n{rt}From: <sip:{from_user}@{lh}>;tag={ftag}\r\nTo: {to}\r\n'
                f'Call-ID: {call_id}\r\nCSeq: {cseq} {method}\r\nContact: <sip:{from_user}@{lh}:{lport}>\r\n'
                f'User-Agent: callpipe-health\r\n{extra}'
                + (f'Content-Type: {ctype}\r\n' if ctype else '')
                + f'Content-Length: {len(body)}\r\n\r\n{body}').encode()

    def bra():
        return 'z9hG4bK' + secrets.token_hex(6)

    state = {'cseq': 1, 'branch': bra(), 'sent_cancel': False, 'cancel_acked': False, 'ended': False}
    res = {'result': 'timeout', 'final_code': 0, 'pdd': 0.0}
    t0 = time.monotonic()

    def recv_ours():
        """next datagram of our dialog as (data, status, cseq_method) or None on timeout"""
        try:
            data = s.recv(65535)
        except socket.timeout:
            return None
        if _hdr(data, b'Call-ID') != call_id:
            return ('skip', None, '')
        mm = re.search(r'\d+\s+(\w+)', _hdr(data, b'CSeq'))
        return (data, parse_status(data), mm.group(1) if mm else '')

    def end_answered(data):
        """ACK the 2xx and BYE it through the route set; retry BYE until 200/481."""
        to_tag = _tag(_hdr(data, b'To'))
        contact = _uri_of(_hdr(data, b'Contact')) or ruri0
        # a Record-Route header may carry several comma separated entries
        flat = []
        for rr in _all_hdrs(data, b'Record-Route'):
            flat += [x.strip() for x in re.findall(r'<[^>]+>(?:;[^,]*)?', rr)]
        routes = list(reversed(flat))
        s.send(msg('ACK', contact, state['cseq'], bra(), to_tag, routes))
        bye_cseq = state['cseq'] + 1
        bye_branch = bra()
        for _ in range(4):
            s.send(msg('BYE', contact, bye_cseq, bye_branch, to_tag, routes))
            end = time.monotonic() + 2
            while time.monotonic() < end:
                r = recv_ours()
                if r is None:
                    break
                d2, code2, meth = r
                if d2 == 'skip':
                    continue
                if meth == 'BYE' and code2 is not None and code2 >= 200:
                    state['ended'] = True
                    return
                if meth == 'INVITE' and code2 is not None and 200 <= code2 < 300:
                    s.send(msg('ACK', contact, state['cseq'], bra(), to_tag, routes))   # 2xx retransmit
        state['ended'] = False

    def answered(data, code):
        res.update(result='answered', final_code=code, pdd=res['pdd'] or time.monotonic() - t0)
        end_answered(data)
        res['ended'] = state['ended']    # False: no 200 to our BYE, the call may still be up
        return res

    def do_cancel():
        s.send(msg('CANCEL', ruri0, state['cseq'], state['branch']))
        state['sent_cancel'] = True

    invite = msg('INVITE', ruri0, state['cseq'], state['branch'], body=sdp, ctype='application/sdp')
    sent_auth = False
    got_1xx = False
    try:
        s.send(invite)
        deadline = t0 + ring_wait
        cancel_deadline = None
        last_tx = time.monotonic()
        while True:
            now = time.monotonic()
            if cancel_deadline is None and now >= deadline:
                if got_1xx or res['final_code'] == 0:
                    do_cancel()
                    last_tx = now
                cancel_deadline = now + 6
            if cancel_deadline is not None and now >= cancel_deadline:
                break
            r = recv_ours()
            if r is None:
                # UDP retransmits: INVITE until any 1xx, CANCEL until its answer
                if time.monotonic() - last_tx >= 2:
                    if state['sent_cancel']:
                        if not state['cancel_acked']:
                            do_cancel()
                    elif not got_1xx:
                        s.send(invite)
                    last_tx = time.monotonic()
                continue
            data, code, meth = r
            if data == 'skip' or code is None:
                continue
            if meth == 'CANCEL':
                if code >= 200:
                    state['cancel_acked'] = True    # stop retransmitting; still wait for 487 / a racing 200
                continue
            if meth != 'INVITE':
                continue
            if code < 200:
                got_1xx = True
                if code in (180, 183) and not state['sent_cancel']:
                    res.update(result='ringing', final_code=code, pdd=time.monotonic() - t0)
                    do_cancel()
                    last_tx = time.monotonic()
                    cancel_deadline = time.monotonic() + 6
                continue
            if 200 <= code < 300:
                return answered(data, code)
            to_tag = _tag(_hdr(data, b'To'))
            if code in (401, 407) and user and pw and not sent_auth and not state['sent_cancel']:
                s.send(msg('ACK', ruri0, state['cseq'], state['branch'], to_tag))
                chal = _hdr(data, b'WWW-Authenticate' if code == 401 else b'Proxy-Authenticate')
                hn = 'Authorization' if code == 401 else 'Proxy-Authorization'
                state['cseq'] += 1
                state['branch'] = bra()
                invite = msg('INVITE', ruri0, state['cseq'], state['branch'], body=sdp, ctype='application/sdp',
                             extra=f'{hn}: {digest_header(user, pw, "INVITE", ruri0, chal)}\r\n')
                sent_auth = True
                got_1xx = False
                s.send(invite)
                last_tx = time.monotonic()
                continue
            # final non-2xx (incl. 487 after our CANCEL): ACK it and stop
            s.send(msg('ACK', ruri0, state['cseq'], state['branch'], to_tag))
            if not state['sent_cancel']:     # a 487 to our own CANCEL keeps ringing/timeout
                res.update(result='rejected', final_code=code, pdd=time.monotonic() - t0)
            return res
    except (OSError, ValueError) as e:
        res['result'] = 'error'
        res['error'] = str(e)
        if state['sent_cancel'] is False and got_1xx:
            try:
                do_cancel()
            except OSError:
                pass
    finally:
        s.close()
    return res


def check_synthetic(args, m):
    host, port = split_hostport(args.call_via, 5060)
    r = synthetic_call(host, port, args.call_to, args.call_from,
                       os.environ.get('HEALTH_SIP_USER'), os.environ.get('HEALTH_SIP_PASS'))
    lab = {'direction': args.call_direction}
    ok = r['result'] in ('ringing', 'answered')
    unended = r['result'] == 'answered' and not r.get('ended')
    if unended:
        ok = False      # an answered call whose BYE was never acknowledged may still be up and billed
    m.add('callpipe_synthetic_call_ok', int(ok), lab, 'Synthetic test call reached ringing/answer')
    m.add('callpipe_synthetic_call_final_code', r['final_code'], lab, 'Last SIP status seen by the test call')
    m.add('callpipe_synthetic_call_pdd_seconds', round(r['pdd'], 3), lab, 'Post-dial delay of the test call')
    return ok, f"{r['result']} (SIP {r['final_code']}, {r['pdd']:.2f}s)" + ('; BYE UNACKNOWLEDGED, call may still be up' if unended else '')


# --------------------------------------------------------------- main

CHECKS = [('kamailio', check_kamailio), ('dispatcher', check_dispatcher), ('rtpengine', check_rtpengine),
          ('mariadb', check_mariadb), ('replication', check_replication), ('gui', check_gui),
          ('gui_unit', check_gui_unit), ('gui_db', check_gui_db), ('sip_options', check_sip),
          ('systemd', check_systemd),
          ('stir_cert', check_stir_cert)]


def parser():
    p = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    p.add_argument('--textfile-dir', default=DEFAULT_TEXTFILE_DIR)
    p.add_argument('--stdout', action='store_true', help='print metrics instead of writing the textfile')
    p.add_argument('--skip', default='', help='comma list of checks to skip: ' + ','.join(n for n, _ in CHECKS))
    p.add_argument('--timeout', type=float, default=5.0)
    p.add_argument('--kamcmd', default='kamcmd')
    p.add_argument('--shm-min-free-pct', type=float, default=10.0)
    p.add_argument('--ds-ignore-sets', default='', help='dispatcher set ids allowed to have no active destination')
    p.add_argument('--rtpengine-conf', default=RTPENGINE_CONF)
    p.add_argument('--rtpengine-addr', default='', help='HOST:PORT override for the NG socket')
    p.add_argument('--mysql', default='mysql')
    p.add_argument('--mysql-defaults-file', default='')
    p.add_argument('--require-replication', action='store_true')
    p.add_argument('--max-repl-lag', type=int, default=60)
    p.add_argument('--ignore-units', default=None,
                   help='comma list of systemd services allowed to be failed (leave the flag out for none)')
    p.add_argument('--run-budget', type=float, default=50.0,
                   help='seconds all checks may take together; keep under the unit\'s TimeoutStartSec (60)')
    p.add_argument('--gui-url', default='https://127.0.0.1:5000/login')
    p.add_argument('--gui-marker', default='', help='text that must appear on the GUI page')
    p.add_argument('--gui-unit', default='dsiprouter.service')
    p.add_argument('--gui-socket', default='/run/dsiprouter/dsiprouter.sock', help='unix socket bjoern listens on')
    p.add_argument('--gui-db-user', default='', help="the GUI's own MariaDB account, for gui_db")
    p.add_argument('--stir-cert-url', default='', help='x5u base URL (default: kamcmd cfg.get stir_shaken)')
    p.add_argument('--stir-key', default='', help='STIR signing key to match (default: kamcmd cfg.get stir_shaken)')
    p.add_argument('--stir-interval', type=int, default=300, help='seconds a good STIR cert probe is reused')
    p.add_argument('--stir-signing-expected', choices=('yes', 'no'), default=None,
                   help='whether this host must sign calls (required for the stir_cert check)')
    p.add_argument('--stir-state-file', default='/run/callpipe-health-stir.json', help='"" disables the cache')
    p.add_argument('--skip-ports', default='5090', help='kamailio ports not probed (DMQ)')
    p.add_argument('--tls-ports', default='5061', help='TCP ports that speak SIP over TLS')
    p.add_argument('--connect-only-ports', default='4443', help='TCP ports only connect-tested (WSS)')
    p.add_argument('--options-timeout', type=float, default=3.0)
    p.add_argument('--tls-client-cert', default='', help='client cert for TLS listeners that require one')
    p.add_argument('--tls-client-key', default='')
    g = p.add_argument_group('synthetic call (never runs by default)')
    g.add_argument('--place-test-call', action='store_true')
    g.add_argument('--i-understand-this-may-be-billed', action='store_true')
    g.add_argument('--call-to', default='')
    g.add_argument('--call-from', default='healthcheck')
    g.add_argument('--call-via', default='', help='HOST[:PORT] of the SIP socket to send the INVITE to')
    g.add_argument('--call-direction', default='inbound', choices=('inbound', 'outbound'))
    return p


def main(argv=None):
    global DEADLINE
    p = parser()
    args = p.parse_args(argv)
    if args.ignore_units is not None and not args.ignore_units.strip(', '):
        print('refusing: --ignore-units was given an empty value; name the units '
              '(--ignore-units=a.service,b.service) or leave the flag out', file=sys.stderr)
        return 2
    if args.place_test_call:
        if not args.i_understand_this_may_be_billed:
            print('refusing: --place-test-call needs --i-understand-this-may-be-billed', file=sys.stderr)
            return 2
        if not (args.call_to and args.call_via):
            print('refusing: --call-to and --call-via are required with --place-test-call', file=sys.stderr)
            return 2
    skip = {x.strip() for x in args.skip.split(',') if x.strip()}
    unknown = skip - {n for n, _ in CHECKS}
    if unknown:
        print('unknown check(s) to skip: ' + ','.join(sorted(unknown)), file=sys.stderr)
        return 2
    m = Metrics()
    todo = [(n, f) for n, f in CHECKS if n not in skip]
    if args.place_test_call:
        todo.append(('synthetic_call', check_synthetic))
    failed = []
    DEADLINE = time.monotonic() + args.run_budget
    for name, fn in todo:
        t0 = time.monotonic()
        if t0 >= DEADLINE:
            ok, msg = False, f'not run: the run budget ({args.run_budget:g} s) was used up by earlier checks'
        else:
            try:
                ok, msg = fn(args, m)
            except Exception as e:      # a broken check must not hide the others
                ok, msg = False, f'{type(e).__name__}: {e}'
        m.add('callpipe_health_check_ok', int(ok), {'check': name}, '1 if the check passed')
        m.add('callpipe_health_check_duration_seconds', round(time.monotonic() - t0, 4), {'check': name},
              'Time the check took')
        print(f'{"OK  " if ok else "FAIL"} {name}: {msg}', file=sys.stderr)
        if not ok:
            failed.append(name)
    m.add('callpipe_health_failed_checks', len(failed), help_text='Number of failed checks in the last run')
    m.add('callpipe_health_last_run_timestamp_seconds', int(time.time()),
          help_text='Unix time of the last completed run')
    text = m.render()
    if args.stdout:
        sys.stdout.write(text)
    else:
        try:
            write_textfile(os.path.join(args.textfile_dir, PROM_NAME), text)
        except OSError as e:
            print(f'cannot write textfile: {e}', file=sys.stderr)
            return 1
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
