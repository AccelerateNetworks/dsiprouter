"""sip_health_check.py: management website (gui, gui_unit) kept apart from SIP,
and the STIR/SHAKEN certificate URL check (stir_cert).

2026-12-05: the GUI's single bjoern worker sat on 60-90 s enhanced-CDR
queries, the 5 s login GET timed out, and the generic critical rule paged
"health check gui failing" as if SIP were down. Calls were unaffected."""
import contextlib
import http.server
import importlib.util
import io
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import unittest.mock

from _helpers import REPO

spec = importlib.util.spec_from_file_location('sip_health_check', os.path.join(REPO, 'scripts', 'sip_health_check.py'))
hc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hc)
MON = os.path.join(REPO, 'resources', 'monitoring')


class GuiArgs:
    timeout = 0.5
    gui_marker = ''
    gui_unit = 'dsiprouter.service'
    gui_socket = '/run/dsiprouter/dsiprouter.sock'


def http_server(status=200, delay=0.0):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            time.sleep(delay)
            self.send_response(status)
            self.end_headers()
            self.wfile.write(b'<title>login</title>')

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class AdminWeb(unittest.TestCase):

    def run_gui(self, url):
        a = GuiArgs()
        a.gui_url = url
        m = hc.Metrics()
        ok, msg = hc.check_gui(a, m)
        return ok, msg, m.render()

    def test_up(self):
        srv = http_server()
        try:
            ok, _, out = self.run_gui(f'http://127.0.0.1:{srv.server_port}/login')
        finally:
            srv.shutdown()
        self.assertTrue(ok)
        self.assertIn('callpipe_admin_web_up 1', out)
        self.assertNotIn('callpipe_admin_web_failure', out)

    def test_busy_worker_is_timeout(self):
        """What happened on 2026-12-05: nginx accepts, the GUI never answers."""
        srv = http_server(delay=2)
        try:
            ok, msg, out = self.run_gui(f'http://127.0.0.1:{srv.server_port}/login')
        finally:
            srv.shutdown()
        self.assertFalse(ok)
        self.assertIn('callpipe_admin_web_up 0', out)
        self.assertIn('callpipe_admin_web_failure{reason="timeout"} 1', out)

    def test_gui_process_down_is_bad_gateway(self):
        srv = http_server(status=502)
        try:
            ok, _, out = self.run_gui(f'http://127.0.0.1:{srv.server_port}/login')
        finally:
            srv.shutdown()
        self.assertFalse(ok)
        self.assertIn('callpipe_admin_web_failure{reason="bad_gateway"} 1', out)
        self.assertIn('callpipe_gui_http_status 502', out)

    def test_nothing_listening_is_refused(self):
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
        s.close()
        ok, _, out = self.run_gui(f'http://127.0.0.1:{port}/login')
        self.assertFalse(ok)
        self.assertIn('callpipe_admin_web_failure{reason="refused"} 1', out)

    def test_reason_labels(self):
        self.assertEqual(hc.gui_failure_reason(code=504), 'bad_gateway')
        self.assertEqual(hc.gui_failure_reason(code=403), 'http_403')
        self.assertEqual(hc.gui_failure_reason(TimeoutError('The read operation timed out')), 'timeout')
        self.assertEqual(hc.gui_failure_reason(OSError('something else')), 'error')


SS_UNIX = ('u_str LISTEN 3      1024   /run/dsiprouter/dsiprouter.sock 72583 * 0\n'
           'u_str LISTEN 0      4096   /run/other.sock 1 * 0\n')
SHOW_OK = ('ActiveState=active\nSubState=running\nNRestarts=2\nMemoryCurrent=591568896\n'
           'MemoryMax=1610612736\nExecMainStartTimestamp=@1700000000\n')


class GuiUnit(unittest.TestCase):

    def fake_run(self, show, ss):
        def run(cmd, timeout=10, inp=None):
            if cmd[0] == 'systemctl':
                return 0, show, ''
            if cmd[0] == 'ss':
                return 0, ss, ''
            raise AssertionError(cmd)
        return run

    def check(self, show, ss):
        m = hc.Metrics()
        with unittest.mock.patch.object(hc, 'run', self.fake_run(show, ss)):
            ok, msg = hc.check_gui_unit(GuiArgs(), m)
        return ok, msg, m.render()

    def test_backlog_parsed(self):
        self.assertEqual(hc.parse_unix_listen_backlog(SS_UNIX, '/run/dsiprouter/dsiprouter.sock'), 3)
        self.assertIsNone(hc.parse_unix_listen_backlog(SS_UNIX, '/run/missing.sock'))

    def test_active_with_backlog(self):
        ok, msg, out = self.check(SHOW_OK, SS_UNIX)
        self.assertTrue(ok, msg)       # a backlog alone is a symptom for the rules, not a failed check
        self.assertIn('callpipe_gui_unit_active{unit="dsiprouter.service"} 1', out)
        self.assertIn('callpipe_gui_unit_restarts{unit="dsiprouter.service"} 2', out)
        self.assertIn('callpipe_gui_unit_memory_max_bytes{unit="dsiprouter.service"} 1610612736', out)
        self.assertIn('callpipe_gui_unit_start_timestamp_seconds{unit="dsiprouter.service"} 1700000000', out)
        self.assertIn('callpipe_gui_socket_backlog{unit="dsiprouter.service"} 3', out)

    def test_memory_max_infinity_skipped(self):
        _, _, out = self.check(SHOW_OK.replace('MemoryMax=1610612736', 'MemoryMax=infinity'), SS_UNIX)
        self.assertNotIn('callpipe_gui_unit_memory_max_bytes', out)

    def test_unit_failed(self):
        ok, msg, out = self.check(SHOW_OK.replace('ActiveState=active', 'ActiveState=failed'), SS_UNIX)
        self.assertFalse(ok)
        self.assertIn('failed', msg)
        self.assertIn('callpipe_gui_unit_active{unit="dsiprouter.service"} 0', out)

    def test_active_but_no_socket_is_dead_worker(self):
        ok, msg, out = self.check(SHOW_OK, 'u_str LISTEN 0 4096 /run/other.sock 1 * 0\n')
        self.assertFalse(ok)
        self.assertIn('dead worker', msg)
        self.assertIn('callpipe_gui_socket_listening{unit="dsiprouter.service"} 0', out)


@unittest.skipUnless(shutil.which('openssl'), 'openssl not installed')
class StirCert(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()

        def make(name, *extra):
            key, crt = os.path.join(cls.d, name + '.key'), os.path.join(cls.d, name + '.crt')
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                            '-nodes', '-keyout', key, '-out', crt, '-subj', '/CN=test ' + name, *extra],
                           check=True, capture_output=True)
            return key, open(crt).read()
        cls.key, cls.pem = make('leaf', '-days', '30')
        cls.other_key, _ = make('other', '-days', '30')
        try:
            _, cls.expired_pem = make('old', '-not_before', '20200101000000Z', '-not_after', '20200102000000Z')
        except subprocess.CalledProcessError:
            cls.expired_pem = None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d)

    def probe(self, body, status=200, key=''):
        with unittest.mock.patch.object(hc, 'fetch_stir_cert', return_value=(status, body, 0.1)):
            return hc.probe_stir_cert('https://cert.example.net', key, 1.0)

    def test_good_chain_matching_key(self):
        r = self.probe(self.pem + self.pem, key=self.key)
        self.assertTrue(r['ok'], r['error'])
        self.assertEqual(r['chain'], 2)
        self.assertTrue(r['key_match'])
        self.assertGreater(r['not_after'], time.time() + 20 * 86400)

    def test_key_mismatch_fails(self):
        r = self.probe(self.pem, key=self.other_key)
        self.assertFalse(r['ok'])
        self.assertFalse(r['key_match'])
        self.assertIn('signing key', r['error'])

    def test_http_error_and_garbage(self):
        self.assertIn('HTTP 404', self.probe('', status=404)['error'])
        self.assertIn('no PEM', self.probe('<html>hello</html>')['error'])
        bad = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'
        self.assertIn('does not parse', self.probe(bad)['error'])

    def test_unreachable(self):
        with unittest.mock.patch.object(hc, 'fetch_stir_cert', side_effect=OSError('Name or service not known')):
            r = hc.probe_stir_cert('https://cert.example.net', '', 1.0)
        self.assertFalse(r['ok'])
        self.assertEqual(r['status'], 0)

    def test_expired_leaf(self):
        if not self.expired_pem:
            self.skipTest('openssl too old for -not_after')
        r = self.probe(self.expired_pem)
        self.assertFalse(r['ok'])
        self.assertIn('expired', r['error'])

    def test_probe_sends_its_own_user_agent_and_verifies_tls(self):
        seen = {}

        class Resp:
            status = 200

            def read(self, n):
                return b''

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        real_build = hc.urllib.request.build_opener

        def build_opener(*handlers):
            for h in handlers:
                if isinstance(h, hc.urllib.request.HTTPSHandler):
                    seen['verify'] = h._context.verify_mode
                if isinstance(h, hc.urllib.request.HTTPRedirectHandler):
                    seen['redirect'] = type(h)
            op = real_build(*handlers)

            def open_(req, timeout):
                seen['ua'] = req.get_header('User-agent')
                return Resp()
            op.open = open_
            return op
        import ssl
        with unittest.mock.patch.object(hc.urllib.request, 'build_opener', build_opener):
            hc.fetch_stir_cert('https://cert.example.net', 1)
        self.assertEqual(seen['ua'], hc.STIR_UA)
        self.assertEqual(seen['verify'], ssl.CERT_REQUIRED)
        self.assertIs(seen['redirect'], hc._NoRedirect)

    def test_only_https_urls(self):
        for url in ('http://cert.example.net/0000000000', 'file:///etc/passwd', 'ftp://x/y'):
            with self.assertRaises(ValueError):
                hc.fetch_stir_cert(url, 1)
        r = hc.probe_stir_cert('http://cert.example.net', '', 1.0)
        self.assertFalse(r['ok'])
        self.assertIn('https', r['error'])

    def test_redirect_is_not_followed(self):
        """a local plain-HTTP server answering 302: the handler must not chase it"""
        h = hc._NoRedirect()
        self.assertIsNone(h.redirect_request(None, None, 302, 'Found', {}, 'http://elsewhere.example/'))
        self.assertIn('redirect', self.probe('', status=302)['error'])
        self.assertIn('HTTP 301', self.probe('', status=301)['error'])

    def test_chain_expiry_is_the_earliest(self):
        if not self.expired_pem:
            self.skipTest('openssl too old for -not_after')
        r = self.probe(self.pem + self.expired_pem)
        self.assertFalse(r['ok'])
        self.assertLess(r['not_after'], time.time())     # the intermediate, not the leaf


class StirCheck(unittest.TestCase):

    class A:
        kamcmd = 'kamcmd'
        timeout = 1.0
        stir_cert_url = ''
        stir_key = ''
        stir_interval = 300
        stir_signing_expected = 'yes'

    def cfg(self, values):
        def run(cmd, timeout=10, inp=None):
            v = values.get(cmd[-1])
            return (0, v + '\n', '') if v is not None else (1, '', 'error')
        return unittest.mock.patch.object(hc, 'run', run)

    GOOD = {'url': 'https://cert.example.net', 'ok': True, 'status': 200, 'chain': 2,
            'not_after': int(time.time()) + 90 * 86400, 'key_match': True, 'seconds': 0.2, 'error': ''}

    def run_check(self, cfg, expected='yes', probe=None, key_present=True):
        a = self.A()
        a.stir_state_file = ''
        a.stir_signing_expected = expected
        probe = probe or unittest.mock.Mock(return_value=dict(self.GOOD))
        m = hc.Metrics()
        with self.cfg(cfg), unittest.mock.patch.object(hc, 'probe_stir_cert', probe), \
                unittest.mock.patch.object(hc.os.path, 'isfile', return_value=key_present):
            ok, msg = hc.check_stir_cert(a, m)
        return ok, msg, m.render(), probe

    CFG_ON = {'stir_shaken_enabled': '1', 'stir_shaken_cert_url': 'https://cert.example.net',
              'stir_shaken_key_path': '/k.pem'}

    def test_signing_off_on_expected_host_fails_and_series_stay(self):
        ok, msg, out, probe = self.run_check(dict(self.CFG_ON, stir_shaken_enabled='0'))
        self.assertFalse(ok)
        self.assertIn('OFF', msg)
        self.assertIn('callpipe_stir_signing_enabled 0', out)
        self.assertIn('callpipe_stir_signing_expected 1', out)
        # the URL is still probed and exported: nothing disappears when signing is off
        self.assertIn('callpipe_stir_cert_url_up{url="https://cert.example.net"} 1', out)
        probe.assert_called_once()

    def test_signing_off_where_not_expected_passes(self):
        ok, msg, out, _ = self.run_check(dict(self.CFG_ON, stir_shaken_enabled='0'), expected='no')
        self.assertTrue(ok, msg)
        self.assertIn('callpipe_stir_signing_expected 0', out)
        self.assertIn('callpipe_stir_signing_enabled 0', out)

    def test_expectation_must_be_configured(self):
        ok, msg, out, _ = self.run_check(self.CFG_ON, expected=None)
        self.assertFalse(ok)
        self.assertIn('--stir-signing-expected', msg)
        self.assertNotIn('callpipe_stir_signing_expected', out)

    def test_kamcmd_unreadable_fails(self):
        ok, msg, out, _ = self.run_check({})
        self.assertFalse(ok)
        self.assertIn('cannot read stir_shaken_enabled', msg)
        self.assertNotIn('callpipe_stir_signing_enabled', out)
        self.assertIn('callpipe_stir_cert_url_up{url=""} 0', out)
        self.assertIn('callpipe_stir_cert_url_set 0', out)

    def test_hung_kamcmd_is_waited_for_once(self):
        calls = []

        def run(cmd, timeout=10, inp=None):
            calls.append((cmd[-1], timeout))
            raise subprocess.TimeoutExpired(cmd, timeout)
        a = self.A()
        a.stir_state_file = ''
        a.timeout = 5.0
        with unittest.mock.patch.object(hc, 'run', run):
            ok, msg = hc.check_stir_cert(a, hc.Metrics())
        self.assertFalse(ok)
        self.assertEqual(calls, [('stir_shaken_enabled', hc.KAMCMD_CFG_TIMEOUT)])

    def test_missing_key_file_fails_when_signing(self):
        ok, msg, out, _ = self.run_check(self.CFG_ON, key_present=False)
        self.assertFalse(ok)
        self.assertIn('/k.pem missing', msg)
        self.assertIn('callpipe_stir_key_file_present 0', out)
        self.assertIn('callpipe_stir_key_path_set 1', out)

    def test_probe_fetches_the_token_shaped_x5u(self):
        seen = []
        with unittest.mock.patch.object(hc, 'fetch_stir_cert', lambda url, t: seen.append(url) or (404, '', 0.1)):
            hc.probe_stir_cert('https://cert.example.net', '', 1.0)
        self.assertEqual(seen, ['https://cert.example.net/' + hc.STIR_PROBE_TOKEN])

    def test_url_from_kamailio_cfg_and_success_cached(self):
        with tempfile.TemporaryDirectory() as d:
            a = self.A()
            a.stir_state_file = os.path.join(d, 'stir.json')
            good = {'url': 'https://cert.example.net', 'ok': True, 'status': 200, 'chain': 2,
                    'not_after': int(time.time()) + 90 * 86400, 'key_match': True, 'seconds': 0.2, 'error': ''}
            probe = unittest.mock.Mock(return_value=dict(good))
            cfg = {'stir_shaken_enabled': '1', 'stir_shaken_cert_url': 'https://cert.example.net',
                   'stir_shaken_key_path': '/k.pem'}
            with self.cfg(cfg), unittest.mock.patch.object(hc, 'probe_stir_cert', probe), \
                    unittest.mock.patch.object(hc.os.path, 'isfile', return_value=True):
                m1, m2 = hc.Metrics(), hc.Metrics()
                ok1, _ = hc.check_stir_cert(a, m1)
                ok2, msg2 = hc.check_stir_cert(a, m2)
            self.assertTrue(ok1 and ok2)
            probe.assert_called_once_with('https://cert.example.net', '/k.pem', 1.0)
            self.assertIn('(cached)', msg2)
            out = m2.render()
            self.assertIn('callpipe_stir_cert_url_up{url="https://cert.example.net"} 1', out)
            self.assertIn('callpipe_stir_cert_key_match{url="https://cert.example.net"} 1', out)

    def test_failure_is_never_cached(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'stir.json')
            with open(p, 'w') as f:
                json.dump({'url': 'u', 'ok': False, 'probed_at': time.time()}, f)
            self.assertIsNone(hc.load_stir_cache(p, 'u', 300, time.time()))
            with open(p, 'w') as f:
                json.dump({'url': 'u', 'ok': True, 'probed_at': time.time() - 301}, f)
            self.assertIsNone(hc.load_stir_cache(p, 'u', 300, time.time()))
            self.assertIsNone(hc.load_stir_cache(p, 'other', 300, time.time()))

    def test_failure_exports_down(self):
        a = self.A()
        a.stir_state_file = ''
        a.stir_cert_url = 'https://cert.example.net'
        bad = {'url': a.stir_cert_url, 'ok': False, 'status': 0, 'chain': 0, 'not_after': None,
               'key_match': None, 'seconds': None, 'error': 'GET: timed out'}
        with self.cfg({'stir_shaken_enabled': '1'}), \
                unittest.mock.patch.object(hc, 'probe_stir_cert', return_value=bad):
            m = hc.Metrics()
            ok, msg = hc.check_stir_cert(a, m)
        self.assertFalse(ok)
        self.assertIn('callpipe_stir_cert_url_up{url="https://cert.example.net"} 0', m.render())


class GuiDb(unittest.TestCase):

    class A:
        mysql = 'mysql'
        mysql_defaults_file = ''
        gui_db_user = 'dsip_gui'

    def test_metrics_from_processlist(self):
        seen = {}

        def run(cmd, timeout=10, inp=None):
            seen['sql'] = cmd[-1]
            return 0, '3\t87.250\n', ''
        m = hc.Metrics()
        with unittest.mock.patch.object(hc, 'run', run):
            ok, msg = hc.check_gui_db(self.A(), m)
        self.assertTrue(ok, msg)
        self.assertIn("USER = 'dsip_gui'", seen['sql'])
        self.assertIn("COMMAND = 'Query'", seen['sql'])
        out = m.render()
        self.assertIn('callpipe_gui_db_connections{user="dsip_gui"} 3', out)
        self.assertIn('callpipe_gui_db_longest_query_seconds{user="dsip_gui"} 87.25', out)

    def test_not_configured_and_bad_name(self):
        a = self.A()
        a.gui_db_user = ''
        self.assertTrue(hc.check_gui_db(a, hc.Metrics())[0])
        a.gui_db_user = "x' OR 1=1 -- "
        self.assertFalse(hc.check_gui_db(a, hc.Metrics())[0])


class Wiring(unittest.TestCase):

    def test_new_checks_registered_and_skippable(self):
        names = [n for n, _ in hc.CHECKS]
        for n in ('gui', 'gui_unit', 'gui_db', 'stir_cert', 'sip_options'):
            self.assertIn(n, names)
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(hc.main(['--stdout', '--skip', ','.join(names)]), 0)

    def rules(self):
        return open(os.path.join(MON, 'prometheus-sip-health-alerts.yml')).read()

    def test_generic_sip_rule_excludes_non_sip_checks(self):
        t = self.rules()
        block = t[t.index('alert: SipHealthCheckFailing\n'):]
        block = block[:block.index('- alert:', 1)]
        self.assertIn('check!~"gui|gui_unit|gui_db|stir_cert|sip_options|systemd"', block)
        # systemd still pages, unless the GUI unit is the only failed one
        self.assertIn('callpipe_systemd_unit_failed{ignored="0", unit="dsiprouter.service"}', block)
        self.assertIn('severity: critical', block)

    def test_admin_web_is_not_critical(self):
        t = self.rules()
        for name in ('AdminWebDown', 'AdminWebBusy', 'AdminWebServiceDown', 'AdminWebRestarting', 'AdminWebSlowQuery'):
            block = t[t.index(f'alert: {name}\n'):]
            block = block[:block.index('- alert:', 1)] if '- alert:' in block[1:] else block
            self.assertIn('severity: warning', block, name)
            self.assertIn('admin web', block, name)

    def test_stir_rules_and_short_summaries(self):
        t = self.rules()
        self.assertIn("summary: 'STIR cert URL unreachable", t)
        self.assertIn("summary: '{{ $labels.sip_host }}: SIP OPTIONS failing'", t)
        self.assertIn("summary: '{{ $labels.sip_host }}: admin web down'", t)
        block = t[t.index('alert: StirCertUrlFailing\n'):]
        self.assertIn('severity: critical', block[:block.index('- alert:', 1)])
        import re
        for line in t.splitlines():
            if line.strip().startswith('summary:'):
                rendered = re.sub(r'\{\{.*?\}\}', 'xxxx', line.strip()[len('summary:'):].strip(" '"))
                self.assertLess(len(rendered), 60, line)

    def test_stir_cert_alerts_gated_on_signing(self):
        t = self.rules()
        for name in ('StirCertUrlFailing', 'StirCertKeyMismatch', 'StirCertExpiringSoon'):
            block = t[t.index(f'alert: {name}\n'):]
            block = block[:block.index('- alert:', 1)] if '- alert:' in block[1:] else block
            self.assertIn('and on(instance) (callpipe_stir_signing_expected == 1 or callpipe_stir_signing_enabled == 1)',
                          block, name)

    def test_every_alerted_metric_is_emitted(self):
        import re
        src = open(os.path.join(REPO, 'scripts', 'sip_health_check.py')).read()
        for name in set(re.findall(r'callpipe_[a-z_]+', self.rules())):
            self.assertIn(f"'{name}'", src, name)


if __name__ == '__main__':
    unittest.main()



class Args(unittest.TestCase):
    """/etc/default/callpipe-health: HEALTH_ARGS is split on spaces by systemd."""

    def health_args(self):
        import re
        t = open(os.path.join(MON, 'callpipe-health.default')).read()
        return re.search(r'^HEALTH_ARGS="([^"]*)"', t, re.M).group(1).split()

    def test_template_parses(self):
        args = hc.parser().parse_args(self.health_args())
        self.assertEqual(args.stir_signing_expected, 'yes')
        self.assertIsNone(args.ignore_units)

    def test_empty_ignore_units_refused(self):
        for argv in (['--ignore-units='], ['--ignore-units', ''], ['--ignore-units', ',']):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(hc.main(['--stdout'] + argv), 2)
            self.assertIn('--ignore-units was given an empty value', err.getvalue())
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            hc.parser().parse_args(['--ignore-units', '--stir-signing-expected', 'yes'])

    def test_ignore_units_value(self):
        args = hc.parser().parse_args(['--ignore-units=a.service,b.service'])
        m = hc.Metrics()
        out = 'a.service loaded failed failed A\nc.service loaded failed failed C\n'
        with unittest.mock.patch.object(hc, 'run', return_value=(0, out, '')):
            ok, msg = hc.check_systemd(args, m)
        self.assertFalse(ok)
        self.assertEqual(msg, 'failed: c.service')


class RunBudget(unittest.TestCase):

    def test_checks_after_the_budget_fail_and_the_file_is_still_written(self):
        def slow(args, m):
            time.sleep(0.3)
            return True, 'slow'
        never = unittest.mock.Mock(return_value=(True, 'x'))
        with tempfile.TemporaryDirectory() as d, \
                unittest.mock.patch.object(hc, 'CHECKS', [('kamailio', slow), ('dispatcher', never)]), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            rc = hc.main(['--textfile-dir', d, '--run-budget', '0.2'])
            text = open(os.path.join(d, hc.PROM_NAME)).read()
        self.assertEqual(rc, 1)
        never.assert_not_called()
        self.assertIn('callpipe_health_check_ok{check="dispatcher"} 0', text)
        self.assertIn('callpipe_health_check_ok{check="kamailio"} 1', text)
        self.assertIn('run budget', err.getvalue())
        hc.DEADLINE = None

    def test_sip_probe_loop_stops_at_the_deadline(self):
        class A:
            skip_ports, tls_ports, connect_only_ports = '5090', '5061', '4443'
            timeout, options_timeout, tls_client_cert, tls_client_key = 1.0, 1.0, '', ''
        ss = ('udp UNCONN 0 0 10.0.0.1:5060 0.0.0.0:* users:(("kamailio",pid=1,fd=5))\n'
              'udp UNCONN 0 0 10.0.0.2:5060 0.0.0.0:* users:(("kamailio",pid=1,fd=6))\n')
        probed = []
        hc.DEADLINE = time.monotonic() + 0.05

        def opt(*a):
            probed.append(a[1])
            time.sleep(0.1)
            return 200, 0.1
        try:
            with unittest.mock.patch.object(hc, 'run', return_value=(0, ss, '')), \
                    unittest.mock.patch.object(hc, 'sip_options', opt):
                ok, msg = hc.check_sip(A(), hc.Metrics())
        finally:
            hc.DEADLINE = None
        self.assertEqual(len(probed), 1)
        self.assertFalse(ok)
        self.assertIn('1 socket(s) not probed: run budget used up', msg)

    def test_subprocess_timeouts_capped_by_what_is_left(self):
        hc.DEADLINE = time.monotonic() + 2
        try:
            self.assertLessEqual(hc.time_left(10), 2)
            self.assertEqual(hc.time_left(1), 1)
        finally:
            hc.DEADLINE = None
        self.assertEqual(hc.time_left(10), 10)


if __name__ == '__main__':
    unittest.main()
