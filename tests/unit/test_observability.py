"""Observability: Homer/HEP and Prometheus wiring in the Kamailio template,
scripts/sip_health_check.py, and the monitoring resources."""
import importlib.util
import json
import os
import re
import socket
import threading
import unittest

from _helpers import KAMCFG, REPO, preprocess_roles

spec = importlib.util.spec_from_file_location('sip_health_check', os.path.join(REPO, 'scripts', 'sip_health_check.py'))
hc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hc)

with open(KAMCFG) as _f:
    CFG = _f.read()
MON = os.path.join(REPO, 'resources', 'monitoring')


def rx(pattern):
    """Assert `pattern` is in the cfg without dumping the whole file on failure."""
    if not re.search(pattern, CFG):
        raise AssertionError('not in kamailio.cfg: ' + pattern)


class KamailioHep(unittest.TestCase):

    def test_collector_is_empty_in_the_template_with_overridable_substdefs(self):
        for name in ('HOMER_HOST', 'HEP_PORT', 'HEP_TRANSPORT', 'HOMER_ID'):
            rx(r'(?m)^#!substdef "!%s!.*!g"' % name)
        rx(r'(?m)^#!substdef "!HOMER_HOST!!g"')      # site value lives in the host config, never here

    def test_siptrace_sends_hepv3_to_the_collector(self):
        for role in ('LCR', 'SBC'):
            t = preprocess_roles(CFG, role)
            self.assertTrue('modparam("siptrace", "duplicate_uri", "sip:HOMER_HOST:HEP_PORT;transport=HEP_TRANSPORT")' in t, 'modparam("siptrace", "duplicate_uri", "sip:HOMER_HOST:HEP_PORT;transport=HEP_TRANSPORT")')
            self.assertTrue('modparam("siptrace", "hep_version", 3)' in t, 'modparam("siptrace", "hep_version", 3)')
            self.assertTrue('modparam("siptrace", "hep_mode_on", 1)' in t, 'modparam("siptrace", "hep_mode_on", 1)')
            self.assertTrue('modparam("siptrace", "trace_to_database", 0)' in t, 'modparam("siptrace", "trace_to_database", 0)')

    def test_all_sip_traced_on_both_roles_by_default(self):
        for role in ('LCR', 'SBC'):
            t = preprocess_roles(CFG, role)
            self.assertTrue('modparam("siptrace", "trace_on", 1)' in t, 'modparam("siptrace", "trace_on", 1)')
            self.assertTrue('modparam("siptrace", "trace_mode", 1)' in t, 'modparam("siptrace", "trace_mode", 1)')
            code = re.sub(r'#!ifdef WITH_HOMER_EXPLICIT_CID.*?#!endif\n#!endif\n', '', t, flags=re.S)
            self.assertIsNone(re.search(r'(?m)^[^#\n]*sip_trace\(', code))   # explicit mode is opt-in

    def test_explicit_correlation_id_mode_does_not_double_trace(self):
        """sip_trace() on top of trace_mode 1 would send every message twice."""
        rx(r'#!ifdef WITH_HOMER_EXPLICIT_CID\n#!ifdef WITH_HOMER\n(?:\t#[^\n]*\n)?\tsip_trace\([^\n]*"\$ci", "t"\);')
        rx(r'#!ifdef WITH_HOMER_EXPLICIT_CID\n(?:#[^\n]*\n)*modparam\("siptrace", "trace_mode", 0\)')
        rx(r'(?m)^##!define WITH_HOMER_EXPLICIT_CID')

    def test_homer_wrapped_in_define(self):
        rx(r'(?m)^#!define WITH_HOMER$')
        rx(r'#!ifdef WITH_HOMER\nloadmodule "siptrace.so"')


class KamailioPrometheus(unittest.TestCase):

    def test_module_loaded_after_xhttp_behind_define(self):
        rx(r'(?m)^#!define WITH_PROMETHEUS$')
        rx(r'#!ifdef WITH_PROMETHEUS\nloadmodule "xhttp_prom.so"\n#!endif')
        self.assertLess(CFG.index('loadmodule "xhttp.so"'), CFG.index('loadmodule "xhttp_prom.so"'))

    def test_metrics_endpoint_is_loopback_only(self):
        i = CFG.index('event_route[xhttp:request]')
        block = CFG[i:CFG.index('\n}\n', i)]
        m = re.search(r'else if \(prom_check_uri\(\)\) \{(.*?)\n\t\}\n', block, re.S)
        self.assertTrue(m, 'no /metrics branch')
        self.assertIn('src_ip==127.0.0.1 && dst_ip==127.0.0.1', m.group(1))
        self.assertIn('prom_dispatch()', m.group(1))
        self.assertIn('xhttp_reply("403"', m.group(1))

    def test_counters_declared_before_use(self):
        declared = set(re.findall(r'"prom_counter", "name=(\w+);', CFG))
        used = set(re.findall(r'prom_counter_inc\("(\w+)"', CFG))
        self.assertTrue(used)
        self.assertEqual(used - declared, set())

    def test_counter_label_counts_match_declaration(self):
        for name, labels in re.findall(r'"prom_counter", "name=(\w+); label=([\w:]+);', CFG):
            for call in re.findall(r'prom_counter_inc\("%s", 1((?:, "[^"]*")*)\)' % name, CFG):
                self.assertEqual(call.count(','), len(labels.split(':')), name)

    def test_counters_never_expire(self):
        self.assertTrue('modparam("xhttp_prom", "xhttp_prom_timeout", 0)' in CFG)

    def test_prom_code_is_all_inside_define(self):
        for m in re.finditer(r'prom_(?:counter_inc|check_uri|dispatch)\(', CFG):
            before = CFG[:m.start()]
            self.assertGreater(before.rfind('#!ifdef WITH_PROMETHEUS'), before.rfind('#!endif'), m.group(0))


KAMCMD_DS = """{
	NRSETS: 2
	RECORDS: {
		SET: {
			ID: 1
			TARGETS: {
				DEST: {
					URI: sip:gw1.example.net:5060
					FLAGS: AX
					PRIORITY: 0
					ATTRS: {
						BODY: signalling=proxy
					}
					LATENCY: {
						AVG: 12
						STD: 0
						EST: 0
						MAX: 40
						TIMEOUT: 2
					}
				}
				DEST: {
					URI: sip:gw2.example.net:5060
					FLAGS: IX
					PRIORITY: 0
					LATENCY: {
						AVG: 0
						TIMEOUT: 0
					}
				}
			}
		}
		SET: {
			ID: 7
			TARGETS: {
				DEST: {
					URI: sip:gw3.example.net:5060
					FLAGS: IP
				}
			}
		}
	}
}
"""


class HealthParsing(unittest.TestCase):

    def test_dispatcher_list(self):
        d = hc.parse_dispatcher_list(KAMCMD_DS)
        self.assertEqual([(x['set'], x['flags']) for x in d], [(1, 'AX'), (1, 'IX'), (7, 'IP')])
        self.assertEqual(d[0]['latency_avg'], 12)
        self.assertEqual(d[0]['timeout'], 2)
        self.assertEqual([hc.dest_state(x['flags']) for x in d], ['active', 'inactive', 'inactive'])
        self.assertEqual(hc.dest_state('AP'), 'probing')
        self.assertEqual(hc.uri_host('sip:user@gw.example.net:5060;transport=tls'), 'gw.example.net')

    def test_dispatcher_check_fails_on_set_without_active(self):
        class A:
            kamcmd = 'kamcmd'
            ds_ignore_sets = ''
        m = hc.Metrics()
        with unittest.mock.patch.object(hc, 'run', return_value=(0, KAMCMD_DS, '')):
            ok, msg = hc.check_dispatcher(A, m)
        self.assertFalse(ok)
        self.assertIn('set(s) 7', msg)
        self.assertIn('callpipe_dispatcher_flags{flags="AX"} 1', m.render())
        A.ds_ignore_sets = '7'
        with unittest.mock.patch.object(hc, 'run', return_value=(0, KAMCMD_DS, '')):
            self.assertTrue(hc.check_dispatcher(A, hc.Metrics())[0])

    def test_slave_status_all_connections(self):
        out = ('*************************** 1. row ***************************\n'
               '              Connection_name: sbc\n'
               '             Slave_IO_Running: Yes\n'
               '            Slave_SQL_Running: Yes\n'
               '        Seconds_Behind_Master: 0\n'
               '*************************** 2. row ***************************\n'
               '              Connection_name: lcr\n'
               '             Slave_IO_Running: Connecting\n'
               '            Slave_SQL_Running: Yes\n'
               '        Seconds_Behind_Master: NULL\n')
        rows = hc.parse_slaves_status(out)
        self.assertEqual([r['Connection_name'] for r in rows], ['sbc', 'lcr'])

        class A:
            mysql = 'mysql'
            mysql_defaults_file = ''
            require_replication = False
            max_repl_lag = 60
        with unittest.mock.patch.object(hc, 'run', return_value=(0, out, '')):
            ok, msg = hc.check_replication(A, hc.Metrics())
        self.assertFalse(ok)
        self.assertIn('lcr', msg)
        self.assertNotIn('sbc:', msg)

    def test_replication_not_configured(self):
        class A:
            mysql = 'mysql'
            mysql_defaults_file = ''
            require_replication = False
            max_repl_lag = 60
        with unittest.mock.patch.object(hc, 'run', return_value=(0, '', '')):
            self.assertTrue(hc.check_replication(A, hc.Metrics())[0])
            A.require_replication = True
            self.assertFalse(hc.check_replication(A, hc.Metrics())[0])

    def test_names_kept_for_vertical_output(self):
        class A:
            mysql = 'mysql'
            mysql_defaults_file = '/x/my.cnf'
        self.assertNotIn('-N', hc.mysql_cmd(A, 'SHOW ALL SLAVES STATUS\\G', names=True))
        self.assertIn('-N', hc.mysql_cmd(A, 'SELECT 1'))
        self.assertEqual(hc.mysql_cmd(A, 'SELECT 1')[1], '--defaults-file=/x/my.cnf')

    def test_ss_listeners(self):
        ss = ('udp UNCONN 0 0 192.0.2.11:5060 0.0.0.0:* users:(("kamailio",pid=1,fd=9))\n'
              'tcp LISTEN 0 8 [::1]:5061 [::]:* users:(("kamailio",pid=1,fd=10))\n'
              'tcp LISTEN 0 8 0.0.0.0:5000 0.0.0.0:* users:(("nginx",pid=2,fd=5))\n'
              'udp UNCONN 0 0 *:5090 *:* users:(("kamailio",pid=1,fd=11))\n')
        self.assertEqual(hc.parse_ss_listeners(ss), [('tcp', '::1', 5061), ('udp', '127.0.0.1', 5090),
                                                     ('udp', '192.0.2.11', 5060)])

    def test_rtpengine_conf_addr(self):
        import tempfile
        with tempfile.NamedTemporaryFile('w', suffix='.conf') as f:
            f.write('[rtpengine]\nlisten-ng = 192.0.2.11:7722\n')
            f.flush()
            self.assertEqual(hc.rtpengine_ng_addr(f.name), ('192.0.2.11', 7722))
        self.assertIsNone(hc.rtpengine_ng_addr('/nonexistent/rtpengine.conf'))

    def test_metrics_render_escapes_labels(self):
        m = hc.Metrics()
        m.add('x_total', 1, {'a': 'q"uote\\n'}, help_text='h')
        self.assertEqual(m.render(), '# HELP x_total h\n# TYPE x_total gauge\nx_total{a="q\\"uote\\\\n"} 1\n')

    def test_textfile_written_atomically_world_readable(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'a.prom')
            hc.write_textfile(p, 'x 1\n')
            self.assertEqual(open(p).read(), 'x 1\n')
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o644)
            self.assertEqual(os.listdir(d), ['a.prom'])


def udp_server(handler):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    s.settimeout(5)

    def run():
        try:
            handler(s)
        except OSError:
            pass
        finally:
            s.close()
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return s.getsockname()[1], t


class HealthNetwork(unittest.TestCase):

    def test_ng_ping(self):
        def h(s):
            data, a = s.recvfrom(512)
            cookie = data.split(b' ')[0]
            s.sendto(cookie + b' d6:result4:ponge', a)
        port, _ = udp_server(h)
        self.assertGreater(hc.ng_ping('127.0.0.1', port), 0)

    def test_ng_ping_rejects_garbage_and_timeout(self):
        port, _ = udp_server(lambda s: s.sendto(b'zzz', s.recvfrom(512)[1]))
        with self.assertRaises(ValueError):
            hc.ng_ping('127.0.0.1', port)
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        silent.bind(('127.0.0.1', 0))
        try:
            with self.assertRaises(OSError):
                hc.ng_ping('127.0.0.1', silent.getsockname()[1], timeout=0.2)
        finally:
            silent.close()

    def test_sip_options_udp_skips_provisional(self):
        seen = {}

        def h(s):
            data, a = s.recvfrom(4096)
            seen['req'] = data
            s.sendto(b'SIP/2.0 100 Trying\r\n\r\n', a)
            s.sendto(b'SIP/2.0 200 Keepalive\r\n\r\n', a)
        port, _ = udp_server(h)
        code, rtt = hc.sip_options('udp', '127.0.0.1', port, timeout=2)
        self.assertEqual(code, 200)
        self.assertTrue(seen['req'].startswith(b'OPTIONS sip:healthcheck@127.0.0.1:%d SIP/2.0\r\n' % port))
        self.assertIn(b'Max-Forwards: 5', seen['req'])

    def test_sip_options_tcp(self):
        srv = socket.socket()
        srv.bind(('127.0.0.1', 0))
        srv.listen(1)
        srv.settimeout(5)

        def run():
            c, _ = srv.accept()
            c.recv(4096)
            c.sendall(b'SIP/2.0 404 Not Found\r\nContent-Length: 0\r\n\r\n')
            c.close()
        threading.Thread(target=run, daemon=True).start()
        try:
            self.assertEqual(hc.sip_options('tcp', '127.0.0.1', srv.getsockname()[1], 2)[0], 404)
        finally:
            srv.close()

    def test_tls_peer_rejection_counts_as_alive(self):
        import ssl
        self.assertTrue(hc.tls_peer_rejected(ssl.SSLError('[SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED] alert')))
        self.assertFalse(hc.tls_peer_rejected(ssl.SSLError('[SSL: WRONG_VERSION_NUMBER]')))
        self.assertFalse(hc.tls_peer_rejected(OSError('refused')))

    def test_check_sip_flags_dead_socket(self):
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        silent.bind(('127.0.0.1', 0))
        port = silent.getsockname()[1]

        class A:
            skip_ports = ''
            tls_ports = '5061'
            connect_only_ports = ''
            timeout = 1.0
            options_timeout = 0.3
            tls_client_cert = ''
            tls_client_key = ''
        ss = f'udp UNCONN 0 0 127.0.0.1:{port} 0.0.0.0:* users:(("kamailio",pid=1,fd=9))\n'
        m = hc.Metrics()
        try:
            with unittest.mock.patch.object(hc, 'run', return_value=(0, ss, '')):
                ok, msg = hc.check_sip(A, m)
        finally:
            silent.close()
        self.assertFalse(ok)
        self.assertIn(f'udp:127.0.0.1:{port}', msg)
        self.assertIn('callpipe_sip_listener_up{addr="127.0.0.1",port="%d",proto="udp"} 0' % port, m.render())


class SyntheticCall(unittest.TestCase):

    def test_refused_without_the_billing_flag(self):
        with unittest.mock.patch.object(hc, 'synthetic_call') as call, \
                unittest.mock.patch.object(hc, 'CHECKS', []):
            rc = hc.main(['--stdout', '--place-test-call', '--call-to', '15550100', '--call-via', '127.0.0.1'])
            self.assertEqual(rc, 2)
            call.assert_not_called()

    def test_refused_without_destination(self):
        with unittest.mock.patch.object(hc, 'synthetic_call') as call:
            rc = hc.main(['--stdout', '--place-test-call', '--i-understand-this-may-be-billed'])
            self.assertEqual(rc, 2)
            call.assert_not_called()

    def test_never_runs_by_default(self):
        with unittest.mock.patch.object(hc, 'synthetic_call') as call, unittest.mock.patch.object(hc, 'CHECKS', []):
            import contextlib
            import io
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(hc.main(['--stdout']), 0)
            call.assert_not_called()

    def _uas(self, final):
        log = []

        def h(s):
            while True:
                data, a = s.recvfrom(65535)
                line = data.split(b'\r\n')[0].split(b' ')[0].decode()
                log.append(line)
                hdr = b'\r\n'.join(l for l in data.split(b'\r\n')[1:] if l.split(b':')[0].lower()
                                   in (b'via', b'from', b'to', b'call-id', b'cseq'))
                if line == 'INVITE':
                    s.sendto(b'SIP/2.0 100 Trying\r\n' + hdr + b'\r\n\r\n', a)
                    to = hdr.replace(b'\r\nTo: <', b'\r\nTo: <')
                    resp = (b'SIP/2.0 ' + final + b'\r\n' + hdr + b';tag=uas\r\n\r\n') if False else None
                    # add to-tag on the To header
                    h2 = re.sub(rb'(?im)^(To:.*)$', rb'\1;tag=uas', hdr.decode().replace('\r\n', '\n').replace('\n', '\r\n').encode())
                    s.sendto(b'SIP/2.0 ' + final + b'\r\n' + h2 + b'\r\nContent-Length: 0\r\n\r\n', a)
                elif line == 'CANCEL':
                    s.sendto(b'SIP/2.0 200 OK\r\n' + hdr + b'\r\n\r\n', a)
                    h2 = re.sub(rb'(?im)^CSeq:.*$', b'CSeq: 1 INVITE', re.sub(rb'(?im)^(To:.*)$', rb'\1;tag=uas', hdr))
                    s.sendto(b'SIP/2.0 487 Request Terminated\r\n' + h2 + b'\r\n\r\n', a)
                elif line in ('BYE', 'ACK'):
                    if line == 'BYE':
                        return
        port, t = udp_server(h)
        return port, t, log

    def test_ringing_is_cancelled_not_answered(self):
        port, t, log = self._uas(b'180 Ringing')
        r = hc.synthetic_call('127.0.0.1', port, '15550100', 'healthcheck', ring_wait=5)
        self.assertEqual((r['result'], r['final_code']), ('ringing', 180))
        self.assertIn('CANCEL', log)
        self.assertNotIn('BYE', log)

    def test_answered_call_is_acked_and_hung_up(self):
        port, t, log = self._uas(b'200 OK')
        r = hc.synthetic_call('127.0.0.1', port, '15550100', 'healthcheck', ring_wait=5)
        t.join(3)
        self.assertEqual((r['result'], r['final_code']), ('answered', 200))
        self.assertEqual(log[-2:], ['ACK', 'BYE'])

    def test_rejected(self):
        port, t, log = self._uas(b'404 Not Found')
        r = hc.synthetic_call('127.0.0.1', port, '15550100', 'healthcheck', ring_wait=5)
        self.assertEqual((r['result'], r['final_code']), ('rejected', 404))

    def test_digest_rfc2617_vector(self):
        # RFC 2617 section 3.5 (qop-less form from RFC 2069 equivalent): verify structure
        h = hc.digest_header('u', 'p', 'INVITE', 'sip:x@y', 'Digest realm="r", nonce="abc"')
        self.assertRegex(h, r'^Digest username="u", realm="r", nonce="abc", uri="sip:x@y", response="[0-9a-f]{32}"')
        import hashlib
        ha1 = hashlib.md5(b'u:r:p').hexdigest()
        ha2 = hashlib.md5(b'INVITE:sip:x@y').hexdigest()
        self.assertIn(hashlib.md5(f'{ha1}:abc:{ha2}'.encode()).hexdigest(), h)


class MainExit(unittest.TestCase):

    def test_exit_nonzero_on_failure_and_metrics_still_emitted(self):
        import contextlib
        import io
        buf = io.StringIO()
        with unittest.mock.patch.object(hc, 'CHECKS', [('a', lambda a, m: (True, 'ok')), ('b', lambda a, m: (False, 'bad'))]):
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                rc = hc.main(['--stdout'])
        self.assertEqual(rc, 1)
        out = buf.getvalue()
        self.assertIn('callpipe_health_check_ok{check="a"} 1', out)
        self.assertIn('callpipe_health_check_ok{check="b"} 0', out)
        self.assertIn('callpipe_health_failed_checks 1', out)

    def test_crashing_check_is_a_failure_not_a_crash(self):
        import contextlib
        import io

        def boom(a, m):
            raise RuntimeError('x')
        with unittest.mock.patch.object(hc, 'CHECKS', [('boom', boom), ('ok', lambda a, m: (True, ''))]):
            with contextlib.redirect_stdout(io.StringIO()) as o, contextlib.redirect_stderr(io.StringIO()):
                rc = hc.main(['--stdout'])
        self.assertEqual(rc, 1)
        self.assertIn('callpipe_health_check_ok{check="ok"} 1', o.getvalue())

    def test_textfile_written_to_dir(self):
        import contextlib
        import io
        import tempfile
        with tempfile.TemporaryDirectory() as d, \
                unittest.mock.patch.object(hc, 'CHECKS', [('a', lambda a, m: (True, ''))]):
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(hc.main(['--textfile-dir', d]), 0)
            self.assertIn('callpipe_health_check_ok{check="a"} 1', open(os.path.join(d, hc.PROM_NAME)).read())

    def test_unknown_skip_is_usage_error(self):
        import contextlib
        import io
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(hc.main(['--stdout', '--skip', 'nope']), 2)


class Resources(unittest.TestCase):

    def test_dashboard_json(self):
        d = json.load(open(os.path.join(MON, 'grafana-dashboard-sip.json')))
        self.assertTrue(d['panels'])
        ids = [p['id'] for p in d['panels']]
        self.assertEqual(len(ids), len(set(ids)))
        for p in d['panels']:
            if p['type'] != 'row':
                self.assertEqual(p['datasource']['uid'], '${DS_PROMETHEUS}')
                self.assertTrue(all(t['expr'] for t in p['targets']))

    def test_dashboard_uses_the_metric_names_we_emit(self):
        text = open(os.path.join(MON, 'grafana-dashboard-sip.json')).read()
        src = open(os.path.join(REPO, 'scripts', 'sip_health_check.py')).read()
        for name in set(re.findall(r'callpipe_[a-z_]+', text)):
            self.assertIn(name, src, name)
        for name in set(re.findall(r'kamailio_invite_\w+', text)):
            self.assertIn('name=' + name[len('kamailio_'):], CFG)

    def test_systemd_pair(self):
        svc = open(os.path.join(MON, 'callpipe-health.service')).read()
        tim = open(os.path.join(MON, 'callpipe-health.timer')).read()
        self.assertIn('Type=oneshot', svc)
        self.assertIn('sip_health_check.py', svc)
        self.assertNotIn('--place-test-call', svc)
        self.assertNotIn('--place-test-call', tim)
        self.assertIn('OnUnitActiveSec=', tim)
        self.assertIn('WantedBy=timers.target', tim)

    def test_scrape_and_alert_yaml_shape(self):
        for f in ('prometheus-scrape.yml', 'prometheus-alerts.yml'):
            text = open(os.path.join(MON, f)).read()
            self.assertNotRegex(text, r'\t')
        scrape = open(os.path.join(MON, 'prometheus-scrape.yml')).read()
        for job in ('kamailio', 'rtpengine', 'sip_node'):
            self.assertIn(f'job_name: {job}', scrape)
        self.assertIn('/metrics/kamailio', open(os.path.join(MON, 'nginx-metrics.conf')).read())

    def test_resources_use_placeholder_hosts_only(self):
        for f in os.listdir(MON):
            text = open(os.path.join(MON, f)).read()
            for host in re.findall(r'\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b', text):
                if host.rsplit('.', 1)[1] in ('com', 'net', 'org', 'io', 'me', 'us', 'dev'):
                    self.assertRegex(host, r'(^|\.)(example\.(net|com|org)|prometheus\.io)$', f'{f}: {host}')
            for ip in re.findall(r'\b\d+\.\d+\.\d+\.\d+\b', text):
                self.assertRegex(ip, r'^(192\.0\.2\.\d+|127\.0\.0\.1|0\.0\.0\.0)$', f'{f}: {ip}')

    def test_rtpengine_conf_metrics_loopback_only(self):
        t = open(os.path.join(REPO, 'rtpengine', 'configs', 'rtpengine.conf')).read()
        self.assertRegex(t, r'(?m)^listen-http = 127\.0\.0\.1:\d+$')
        self.assertRegex(t, r'(?m)^#homer = 127\.0\.0\.1:9062$')

    def test_hep_forwarder_is_mutual_tls(self):
        t = open(os.path.join(MON, 'hep-tls-forward.service')).read()
        for want in ('verify=1', 'cert=${HEP_CERT}', 'key=${HEP_KEY}', 'cafile=${HEP_CA}', 'bind=127.0.0.1'):
            self.assertIn(want, t)


import unittest.mock  # noqa: E402  (used above via unittest.mock.patch)

if __name__ == '__main__':
    unittest.main()
