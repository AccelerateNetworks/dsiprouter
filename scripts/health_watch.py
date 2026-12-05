#!/usr/bin/env python3
"""
Alert on host health: run sip_health_check.py, remember each check's state,
and mail when a check has failed N runs in a row and again when it recovers.

sip_health_check.py already checks Kamailio, the dispatcher, RTPEngine,
MariaDB, replication (IO/SQL thread and lag per connection), the GUI and SIP
OPTIONS on every listening socket, but writes only a Prometheus textfile that
nothing here reads: sbc's replication from lcr stood still for 15 hours on
2026-12-04 without anyone being told. This adds:

  failed_units   systemd units in the failed state (minus --ignore-units)
  every check    state kept in STATE (JSON), one row per transition in
                 dsip_host_health_event, and the current state of every check
                 in dsip_host_health (host, check, ok, detail, since, checked)

Run every minute as root from the GUI's virtualenv (settings has the SMTP
account), e.g. root's crontab:
  * * * * * nice -n 10 /opt/dsiprouter/venv/bin/python /opt/dsiprouter/scripts/health_watch.py --to ops@example.com -- --require-replication
Arguments after -- go to sip_health_check.py. --dry-run prints what it would
mail and changes nothing. Alerts are never sent for a check's first run.
"""
import argparse
import json
import os
import re
import smtplib
import socket
import subprocess
import sys
import tempfile
import time
from email.mime.text import MIMEText

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKER = os.path.join(HERE, 'sip_health_check.py')
STATE = os.environ.get('HEALTH_WATCH_STATE', '/var/lib/dsiprouter/health_watch.json')
LINE_RE = re.compile(r'^(OK  |FAIL) ([a-z_]+): (.*)$')

SCHEMA = """
CREATE TABLE IF NOT EXISTS dsip_host_health (
  host varchar(64) NOT NULL,
  check_name varchar(32) NOT NULL,
  ok tinyint(1) NOT NULL,
  detail varchar(512) NOT NULL DEFAULT '',
  since datetime NOT NULL COMMENT 'when the check last changed state',
  checked_at datetime NOT NULL,
  PRIMARY KEY (host, check_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3 COLLATE=utf8mb3_general_ci;
CREATE TABLE IF NOT EXISTS dsip_host_health_event (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  host varchar(64) NOT NULL,
  check_name varchar(32) NOT NULL,
  ok tinyint(1) NOT NULL,
  detail varchar(512) NOT NULL DEFAULT '',
  alerted tinyint(1) NOT NULL DEFAULT 0 COMMENT '1 = a mail was sent for this transition',
  event_time datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (id),
  KEY idx_event_time (event_time),
  KEY idx_host_check (host, check_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3 COLLATE=utf8mb3_general_ci;
""".strip()


def run_checker(extra, timeout=55):
    """{check: (ok, detail)} from sip_health_check.py's stderr lines."""
    # cron's PATH has no sbin: kamcmd lives in /usr/sbin
    env = dict(os.environ, PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin')
    res = subprocess.run([sys.executable, CHECKER, '--stdout'] + list(extra),
                         capture_output=True, text=True, timeout=timeout, env=env)
    out = {}
    for line in res.stderr.splitlines():
        m = LINE_RE.match(line)
        if m:
            out[m.group(2)] = (m.group(1) == 'OK  ', m.group(3)[:500])
    if not out:
        out['health_check'] = (False, ('no result from sip_health_check.py: ' + res.stderr.strip())[:500])
    return out


def failed_units(ignore):
    res = subprocess.run(['/usr/bin/systemctl', '--failed', '--no-legend', '--plain', '--type=service'],
                         capture_output=True, text=True, timeout=15)
    names = sorted({ln.split()[0] for ln in res.stdout.splitlines() if ln.strip()} - set(ignore))
    return (not names, 'failed: ' + ', '.join(names) if names else 'no failed units')


def step(state, results, now, threshold):
    """Advance per-check state. Returns (alerts, transitions): alerts are mails to
    send [(check, ok, detail)], transitions rows for dsip_host_health_event."""
    alerts, transitions = [], []
    for name, (ok, detail) in sorted(results.items()):
        st = state.get(name)
        if st is None:
            state[name] = {'ok': ok, 'since': now, 'streak': 0 if ok else 1, 'alerted': False, 'detail': detail}
            transitions.append((name, ok, detail, False))
            continue
        st['detail'] = detail
        if ok:
            if not st['ok']:
                sent = st['alerted']
                if sent:
                    alerts.append((name, True, detail))
                transitions.append((name, True, detail, sent))
                st.update(ok=True, since=now, alerted=False)
            st['streak'] = 0
            continue
        started = st['ok']
        if started:
            st.update(ok=False, since=now, streak=0, alerted=False)
        st['streak'] += 1
        fire = st['streak'] >= threshold and not st['alerted']
        if fire:
            st['alerted'] = True
            alerts.append((name, False, detail))
        if started or fire:
            transitions.append((name, False, detail, fire))
    return alerts, transitions


def load_state(path):
    try:
        with open(path) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(path, state):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', dir=d, prefix='.health_watch.', delete=False) as f:
        json.dump(state, f, sort_keys=True)
        tmp = f.name
    os.chmod(tmp, 0o640)
    os.replace(tmp, path)


def sql_str(value):
    value = str(value).replace('\\', '\\\\').replace("'", "\\'").replace('\0', '').replace('\n', ' ').replace('\r', ' ')
    return "'" + value + "'"


def db_sql(host, state, transitions, now):
    ts = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now))
    out = [SCHEMA]
    for name, st in sorted(state.items()):
        since = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(st['since']))
        out.append('REPLACE INTO dsip_host_health (host, check_name, ok, detail, since, checked_at) VALUES '
                   f"({sql_str(host)}, {sql_str(name[:32])}, {int(st['ok'])}, {sql_str(st['detail'][:512])}, "
                   f"{sql_str(since)}, {sql_str(ts)});")
    for name, ok, detail, alerted in transitions:
        out.append('INSERT INTO dsip_host_health_event (host, check_name, ok, detail, alerted, event_time) VALUES '
                   f'({sql_str(host)}, {sql_str(name[:32])}, {int(ok)}, {sql_str(detail[:512])}, {int(alerted)}, '
                   f'{sql_str(ts)});')
    return '\n'.join(out) + '\n'


def mail_body(host, alerts, state):
    lines = []
    for name, ok, detail in alerts:
        lines.append(f'{"RECOVERED" if ok else "FAILING"}  {name}: {detail}')
    lines += ['', f'All checks on {host}:']
    for name, st in sorted(state.items()):
        lines.append(f'  {"ok  " if st["ok"] else "FAIL"} {name}: {st["detail"]}')
    lines += ['', 'History: SELECT * FROM dsip_host_health_event ORDER BY id DESC LIMIT 20;']
    return '\n'.join(lines) + '\n'


def send(recipients, subject, body):
    for d in ('/opt/dsiprouter/gui', '/etc/dsiprouter/gui'):
        if os.path.isdir(d):
            sys.path.insert(0, d)
    import settings
    if not getattr(settings, 'CARRIER_SMTP_SERVER', ''):
        raise RuntimeError('CARRIER_SMTP_SERVER is not set in %s' % settings.__file__)
    msg = MIMEText(body, 'plain', 'utf-8')
    msg['From'] = settings.CARRIER_SMTP_USER
    msg['To'] = ', '.join(recipients)
    msg['Subject'] = subject
    with smtplib.SMTP(settings.CARRIER_SMTP_SERVER, int(settings.CARRIER_SMTP_PORT), timeout=30) as s:
        s.ehlo()
        s.starttls()
        s.ehlo()
        s.login(settings.CARRIER_SMTP_USER, settings.CARRIER_SMTP_PASS)
        s.sendmail(settings.CARRIER_SMTP_USER, list(recipients), msg.as_string())


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    extra = []
    if '--' in argv:
        i = argv.index('--')
        argv, extra = argv[:i], argv[i + 1:]
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--to', action='append', default=[])
    ap.add_argument('--fail-runs', type=int, default=3, help='consecutive failing runs before a mail (default 3)')
    ap.add_argument('--ignore-units', default='', help='comma list of systemd units allowed to be failed')
    ap.add_argument('--dry-run', action='store_true')
    args = ap.parse_args(argv)
    host = socket.gethostname().split('.')[0]
    now = time.time()
    try:
        results = run_checker(extra)
    except subprocess.TimeoutExpired:
        results = {'health_check': (False, 'sip_health_check.py timed out')}
    try:
        results['failed_units'] = failed_units([u.strip() for u in args.ignore_units.split(',') if u.strip()])
    except (OSError, subprocess.SubprocessError) as ex:
        results['failed_units'] = (False, f'systemctl: {ex}')
    state = load_state(STATE)
    alerts, transitions = step(state, results, now, max(args.fail_runs, 1))
    if args.dry_run:
        for name, (ok, detail) in sorted(results.items()):
            print(f'{"ok  " if ok else "FAIL"} {name}: {detail}')
        if alerts:
            print('would mail:\n' + mail_body(host, alerts, state))
        return 0
    rc = 0
    res = subprocess.run(['/usr/bin/mysql', '-B', '-N', 'kamailio'], input=db_sql(host, state, transitions, now),
                         text=True, capture_output=True)
    if res.returncode != 0:
        print('health_watch: mysql: ' + res.stderr.strip()[:300], file=sys.stderr)
        rc = 1
    if alerts and args.to:
        bad = [a for a in alerts if not a[1]]
        subject = (f'[{host}] health: {", ".join(a[0] for a in bad)} failing' if bad
                   else f'[{host}] health: {", ".join(a[0] for a in alerts)} recovered')
        try:
            send(args.to, subject, mail_body(host, alerts, state))
        except Exception as ex:      # keep the state: the next transition mails again
            print(f'health_watch: mail failed: {type(ex).__name__}: {ex}', file=sys.stderr)
            for name, ok, _ in alerts:
                if not ok:
                    state[name]['alerted'] = False
            rc = 1
    save_state(STATE, state)
    return rc


if __name__ == '__main__':
    sys.exit(main())
