"""resources/host/apply.sh -cron: finds jobs wherever they already run, never
adds a job twice, and never replaces a crontab it could not read. Run as a
dry run against stub crontab/getent commands; no host is touched."""
import os
import subprocess
import tempfile
import unittest

from _helpers import REPO

APPLY = os.path.join(REPO, 'resources', 'host', 'apply.sh')

CRONTAB_STUB = r"""#!/usr/bin/env bash
# crontab -u <user> -l | crontab -u <user> -
u=$2
if [[ "$3" == -l ]]; then
    if [[ -n "$CRONTAB_FAIL" ]]; then echo "crontab: some other error" >&2; exit 1; fi
    if [[ -f "$FAKE/crontab.$u" ]]; then cat "$FAKE/crontab.$u"; exit 0; fi
    echo "no crontab for $u" >&2
    exit 1
fi
cat >"$FAKE/crontab.$u"
"""
GETENT_STUB = """#!/usr/bin/env bash
[[ "$1" == passwd ]]
"""


class HostCron(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        bindir = os.path.join(self.dir, 'bin')
        os.makedirs(bindir)
        os.makedirs(os.path.join(self.dir, 'spool'))
        os.makedirs(os.path.join(self.dir, 'cron.d'))
        for name, body in (('crontab', CRONTAB_STUB), ('getent', GETENT_STUB)):
            path = os.path.join(bindir, name)
            with open(path, 'w') as f:
                f.write(body)
            os.chmod(path, 0o755)
        self.env = {
            'PATH': bindir + ':' + os.environ['PATH'],
            'FAKE': self.dir,
            'CRON_SPOOL': os.path.join(self.dir, 'spool'),
            'CRON_SYS_FILES': os.path.join(self.dir, 'cron.d') + '/*',
            'DSIP_SYSTEM_CONFIG_DIR': os.path.join(self.dir, 'etc'),
            'STIRSHAKEN_NGINX_LOG': '/var/log/nginx/access.log',
            'HOME': self.dir,
        }

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        with open(os.path.join(self.dir, name), 'w') as f:
            f.write(text)

    def run_apply(self, *args, env=None):
        return subprocess.run(['bash', APPLY, '-dryrun', *args], capture_output=True, text=True, timeout=60,
                              env={**self.env, **(env or {})})

    @staticmethod
    def added(p):
        return [l.split(': ', 1)[1] for l in p.stdout.splitlines() if l.startswith('would add to crontab')]

    def test_syntax(self):
        subprocess.run(['bash', '-n', APPLY], check=True)

    def test_every_line_found_by_its_own_key(self):
        p = self.run_apply('-cron', 'common,inbound,outbound')
        self.assertNotIn('does not match its own line', p.stderr)
        self.assertGreater(len(self.added(p)), 20)

    def test_profile_order_does_not_matter(self):
        for order in ('outbound,fetch-sync-monitor', 'fetch-sync-monitor,outbound'):
            with self.subTest(order=order):
                added = self.added(self.run_apply('-cron', order))
                evaluate = [l for l in added if 'stirshaken_route_monitor.py evaluate' in l]
                self.assertEqual(len(evaluate), 1, evaluate)
                self.assertIn('stirshaken_fetch_sync_fresh', evaluate[0])
                self.assertEqual(sum('stirshaken_route_monitor.py rebuild' in l for l in added), 1)

    def test_ungated_evaluate_installed_refuses_the_gated_line(self):
        self.write('crontab.root', '* * * * * /usr/bin/python3 /opt/dsiprouter/scripts/stirshaken_route_monitor.py evaluate\n')
        p = self.run_apply('-cron', 'fetch-sync-monitor')
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse([l for l in self.added(p) if 'stirshaken_fetch_sync.py' in l])
        self.assertIn('remove that line', p.stderr)

    def test_job_in_another_crontab_or_cron_d_is_not_added(self):
        self.write('cron.d/legacy', 'SHELL=/bin/sh\n41 * * * * root python3 /srv/old/acc_log_backfill.py --days 7\n')
        self.write('spool/someone', '*/5 * * * * /opt/dsiprouter/scripts/sip_scanner_block.py  sync\n')
        added = self.added(self.run_apply('-cron', 'common'))
        self.assertFalse([l for l in added if 'acc_log_backfill.py' in l or 'sip_scanner_block.py' in l])
        self.assertTrue([l for l in added if 'nanp_refresh.py' in l])

    def test_negated_key_words(self):
        self.write('crontab.root', '37 6 * * * /usr/bin/python3 /opt/dsiprouter/scripts/stirshaken_cert_status.py --dropouts\n')
        added = self.added(self.run_apply('-cron', 'inbound'))
        status = [l for l in added if 'stirshaken_cert_status.py' in l]
        self.assertEqual(len(status), 1)
        self.assertNotIn('--dropouts', status[0])

    def test_value_holding_its_own_placeholder_does_not_loop(self):
        p = self.run_apply('-cron', 'outbound', env={'TRUNK_WATCH_REPORT_TO': '@TRUNK_WATCH_REPORT_TO@'})
        line = [l for l in self.added(p) if 'trunk_watch_report.py' in l][0]
        self.assertIn('--to @TRUNK_WATCH_REPORT_TO@ ', line)

    def test_unreadable_crontab_is_never_replaced(self):
        # as non-root a dry run can not tell; it says so instead of claiming the line is missing
        p = self.run_apply('-cron', 'common', env={'CRONTAB_FAIL': '1'})
        if os.geteuid() != 0:
            self.assertIn('not readable without root', p.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.dir, 'crontab.root')))
        with open(APPLY) as f:
            text = f.read()
        self.assertIn('"no crontab for"', text)


if __name__ == '__main__':
    unittest.main()
