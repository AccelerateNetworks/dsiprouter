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

    def test_trace_default_off_until_forwarder_exists(self):
        """No host roles any more: tracing starts as SIPTRACE_ON says (default 0,
        a host sets it in kamailio_local.cfg) unless WITH_HOMER_TRACE_ON forces it on."""
        self.assertIn('"trace_to_database", 0)\n', CFG)
        self.assertIn('#!ifdef WITH_HOMER_TRACE_ON\nmodparam("siptrace", "trace_on", 1)\n#!else', CFG)
        self.assertIn('#!trydef SIPTRACE_ON 0\nmodparam("siptrace", "trace_on", SIPTRACE_ON)\n#!endif', CFG)
        self.assertEqual(CFG.count('modparam("siptrace", "trace_on"'), 2)
        self.assertIn('modparam("siptrace", "trace_mode", 1)', CFG)
        code = re.sub(r'#!ifdef WITH_HOMER_EXPLICIT_CID.*?#!endif\n#!endif\n', '', CFG, flags=re.S)
        self.assertIsNone(re.search(r'(?m)^[^#\n]*sip_trace\(', code))   # explicit mode is opt-in

    def test_trace_on_define_documented_and_off(self):
        rx(r'(?m)^##!define WITH_HOMER_TRACE_ON')
        self.assertNotIn('WITH_HOMER_TRACE_OFF', CFG)

    def test_explicit_sip_trace_runs_after_reqinit(self):
        self.assertLess(CFG.index('route(REQINIT);'), CFG.index('sip_trace("sip:HOMER_HOST'))

    def test_hep_transport_overridable_from_local_cfg(self):
        rx(r'#!ifndef HEP_TRANSPORT\n#!substdef "!HEP_TRANSPORT!udp!g"\n#!endif')

    def test_explicit_correlation_id_mode_does_not_double_trace(self):
        """sip_trace() on top of trace_mode 1 would send every message twice."""
        rx(r'#!ifdef WITH_HOMER_EXPLICIT_CID\n#!ifdef WITH_HOMER\n(?:\t#[^\n]*\n)*\tsip_trace\([^\n]*"\$ci", "t"\);')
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

    def test_metrics_endpoint_is_loopback_only_and_self_contained(self):
        i = CFG.index('event_route[xhttp:request]')
        block = CFG[i:CFG.index('\n}\n', i)]
        m = re.search(r'#!ifdef WITH_PROMETHEUS\n(.*?)#!endif\n', block, re.S)
        self.assertTrue(m, 'no /metrics block')
        body = m.group(1)
        self.assertIn('if (prom_check_uri()) {', body)
        self.assertIn('src_ip==127.0.0.1 && dst_ip==127.0.0.1', body)
        self.assertIn('prom_dispatch()', body)
        self.assertIn('xhttp_reply("403"', body)
        self.assertIn('exit;', body)
        # the existing chain after it is untouched: still begins with the jsonrpc test
        self.assertTrue(block[m.end():].lstrip().startswith('if ($hu =~ "^/api/kamailio"'))

    def test_tcp_accept_no_cl_also_when_only_prometheus(self):
        rx(r'#!ifdef WITH_PROMETHEUS\n#!ifndef WITH_TLS\n[^\n]*\ntcp_accept_no_cl = true\n#!endif\n#!endif')

    def test_initial_invite_counted_after_retransmission_absorption(self):
        self.assertLess(CFG.index('route(HANDLE_RETRANS);'), CFG.index('prom_counter_inc("invite_initial_total"'))
        self.assertNotIn('retransmissions already absorbed', CFG)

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
        # ds_probing_mode 3 keeps P on healthy keepalive gateways: AP/AX are active
        self.assertEqual([hc.dest_state(f) for f in ('AP', 'AX', 'A', 'TP', 'T', 'ID', 'DX', 'P')],
                         ['active', 'active', 'active', 'probing', 'probing', 'inactive', 'disabled', 'probing'])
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

    def test_systemd_failed_units_with_ignore_list(self):
        class A:
            ignore_units = 'apiban.service'
        out = 'apiban.service loaded failed failed APIBAN\ndsip-init.service loaded failed failed Init\n'
        m = hc.Metrics()
        with unittest.mock.patch.object(hc, 'run', return_value=(0, out, '')):
            ok, msg = hc.check_systemd(A, m)
        self.assertFalse(ok)
        self.assertEqual(msg, 'failed: dsip-init.service')
        text = m.render()
        self.assertIn('callpipe_systemd_failed_units 1', text)
        self.assertIn('unit="apiban.service"', text)
        A.ignore_units = 'apiban.service,dsip-init.service'
        with unittest.mock.patch.object(hc, 'run', return_value=(0, out, '')):
            self.assertEqual(hc.check_systemd(A, hc.Metrics()), (True, 'no failed units (2 ignored)'))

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


class DuplicateSeries(unittest.TestCase):

    def test_two_ports_on_one_host_stay_distinct(self):
        ds = KAMCMD_DS.replace('sip:gw2.example.net:5060', 'sip:gw1.example.net:5061;transport=tls')

        class A:
            kamcmd = 'kamcmd'
            ds_ignore_sets = ''
        m = hc.Metrics()
        with unittest.mock.patch.object(hc, 'run', return_value=(0, ds, '')):
            hc.check_dispatcher(A, m)
        lines = [l for l in m.render().splitlines() if l.startswith('callpipe_dispatcher_latency')]
        self.assertEqual(len(lines), len(set(l.rsplit(' ', 1)[0] for l in lines)))
        lines = [l for l in m.render().splitlines() if l.startswith('callpipe_dispatcher_ping_timeouts')]
        self.assertEqual(len(lines), len(set(l.rsplit(' ', 1)[0] for l in lines)))
        self.assertEqual(len(lines), 2)

    def test_render_drops_identical_series(self):
        m = hc.Metrics()
        m.add('x', 1, {'a': 'b'})
        m.add('x', 2, {'a': 'b'})
        self.assertEqual(m.render().count('x{a="b"}'), 1)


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

    def test_sip_options_tcp_skips_provisional_in_same_segment(self):
        srv = socket.socket()
        srv.bind(('127.0.0.1', 0))
        srv.listen(1)
        srv.settimeout(5)

        def run():
            c, _ = srv.accept()
            c.recv(4096)
            c.sendall(b'SIP/2.0 100 Trying\r\nContent-Length: 0\r\n\r\nSIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n')
            c.close()
        threading.Thread(target=run, daemon=True).start()
        try:
            self.assertEqual(hc.sip_options('tcp', '127.0.0.1', srv.getsockname()[1], 2)[0], 200)
        finally:
            srv.close()

    def test_ip_literals_get_no_sni(self):
        self.assertTrue(hc.is_ip_literal('192.0.2.1'))
        self.assertTrue(hc.is_ip_literal('2001:db8::1'))
        self.assertFalse(hc.is_ip_literal('sip.example.net'))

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

    def test_hostport_parsing(self):
        self.assertEqual(hc.split_hostport('192.0.2.5', 5060), ('192.0.2.5', 5060))
        self.assertEqual(hc.split_hostport('192.0.2.5:5070', 5060), ('192.0.2.5', 5070))
        self.assertEqual(hc.split_hostport('[2001:db8::1]:5070', 5060), ('2001:db8::1', 5070))
        self.assertEqual(hc.split_hostport('[2001:db8::1]', 5060), ('2001:db8::1', 5060))
        self.assertEqual(hc.split_hostport('2001:db8::1', 5060), ('2001:db8::1', 5060))

    RR = (b'Contact: <sip:peer@192.0.2.77:5099>\r\n'
          b'Record-Route: <sip:p1.example.net;lr>, <sip:p2.example.net;lr>\r\n'
          b'Record-Route: <sip:p3.example.net;lr>\r\n')

    def _uas(self, behaviour):
        """Fake far end. behaviour(method, send, n) runs per received request, send(status, ...)
        answers it; returning True stops the server. Returns (port, thread, seen) where
        seen is a list of (method, request-uri, [Route headers])."""
        seen = []

        def h(s):
            while True:
                data, a = s.recvfrom(65535)
                lines = data.split(b'\r\n')
                first = lines[0].split(b' ')
                routes = [l for l in lines if l.lower().startswith(b'route:')]
                seen.append((first[0].decode(), first[1].decode(), routes))

                def send(status, to_tag=True, cseq_method=None, extra=b''):
                    keep = [l for l in lines[1:] if l.split(b':')[0].lower() in (b'via', b'from', b'call-id')]
                    to = [l for l in lines if l.lower().startswith(b'to:')][0]
                    cs = [l for l in lines if l.lower().startswith(b'cseq:')][0]
                    if cseq_method:
                        cs = b'CSeq: 1 ' + cseq_method
                    if to_tag and b'tag=' not in to:
                        to += b';tag=uas'
                    s.sendto(b'SIP/2.0 ' + status + b'\r\n' + b'\r\n'.join(keep) + b'\r\n' + to + b'\r\n' + cs
                             + b'\r\n' + extra + b'Content-Length: 0\r\n\r\n', a)
                if behaviour(first[0].decode(), send, len(seen)):
                    return
        port, t = udp_server(h)
        return port, t, seen

    def test_ringing_is_cancelled_not_answered(self):
        def b(meth, send, n):
            if meth == 'INVITE':
                send(b'100 Trying', to_tag=False)
                send(b'180 Ringing')
            elif meth == 'CANCEL':
                send(b'200 OK')
                send(b'487 Request Terminated', cseq_method=b'INVITE')
            elif meth == 'ACK':
                return True
        port, t, seen = self._uas(b)
        r = hc.synthetic_call('127.0.0.1', port, '15550100', 'healthcheck', ring_wait=5)
        self.assertEqual((r['result'], r['final_code']), ('ringing', 180))
        self.assertEqual([m for m, _, _ in seen][:2], ['INVITE', 'CANCEL'])
        self.assertNotIn('BYE', [m for m, _, _ in seen])

    def test_200_racing_the_cancel_is_acked_and_byed_over_the_route_set(self):
        def b(meth, send, n):
            if meth == 'INVITE':
                send(b'180 Ringing')
            elif meth == 'CANCEL':
                send(b'200 OK')
                send(b'200 OK', extra=self.RR, cseq_method=b'INVITE')    # answered as we cancelled
            elif meth == 'BYE':
                send(b'200 OK')
                return True
        port, t, seen = self._uas(b)
        r = hc.synthetic_call('127.0.0.1', port, '15550100', 'healthcheck', ring_wait=5)
        t.join(3)
        self.assertEqual(r['result'], 'answered')
        self.assertEqual([m for m, _, _ in seen][-2:], ['ACK', 'BYE'])
        bye = seen[-1]
        self.assertEqual(bye[1], 'sip:peer@192.0.2.77:5099')            # peer's Contact, not the original R-URI
        self.assertEqual([x.decode().split(': ')[1] for x in bye[2]],
                         ['<sip:p3.example.net;lr>', '<sip:p2.example.net;lr>', '<sip:p1.example.net;lr>'])

    def test_plain_answer_is_acked_and_hung_up(self):
        def b(meth, send, n):
            if meth == 'INVITE':
                send(b'200 OK', extra=self.RR)
            elif meth == 'BYE':
                send(b'200 OK')
                return True
        port, t, seen = self._uas(b)
        r = hc.synthetic_call('127.0.0.1', port, '15550100', 'healthcheck', ring_wait=5)
        t.join(3)
        self.assertEqual((r['result'], r['final_code']), ('answered', 200))
        self.assertEqual([m for m, _, _ in seen][-2:], ['ACK', 'BYE'])

    def test_bye_is_retransmitted_until_answered(self):
        count = {'bye': 0}

        def b(meth, send, n):
            if meth == 'INVITE':
                send(b'200 OK', extra=self.RR)
            elif meth == 'BYE':
                count['bye'] += 1
                if count['bye'] == 2:
                    send(b'200 OK')
                    return True
        port, t, seen = self._uas(b)
        r = hc.synthetic_call('127.0.0.1', port, '15550100', 'healthcheck', ring_wait=5)
        t.join(8)
        self.assertEqual(r['result'], 'answered')
        self.assertGreaterEqual(count['bye'], 2)

    def test_ring_wait_expiry_after_100_sends_cancel(self):
        def b(meth, send, n):
            if meth == 'INVITE':
                send(b'100 Trying', to_tag=False)
            elif meth == 'CANCEL':
                send(b'200 OK')
                send(b'487 Request Terminated', cseq_method=b'INVITE')
            elif meth == 'ACK':
                return True
        port, t, seen = self._uas(b)
        r = hc.synthetic_call('127.0.0.1', port, '15550100', 'healthcheck', ring_wait=0.5)
        t.join(3)
        self.assertIn('CANCEL', [m for m, _, _ in seen])
        self.assertEqual(r['result'], 'timeout')

    def test_cancel_not_retransmitted_after_its_200(self):
        def b(meth, send, n):
            if meth == 'INVITE':
                send(b'180 Ringing')
            elif meth == 'CANCEL':
                send(b'200 OK')            # no 487: only the CANCEL 200
        port, t, seen = self._uas(b)
        hc.synthetic_call('127.0.0.1', port, '15550100', 'healthcheck', ring_wait=5)
        self.assertEqual([m for m, _, _ in seen].count('CANCEL'), 1)

    def test_unacknowledged_bye_fails_the_check(self):
        class A:
            call_via = '127.0.0.1:5060'
            call_to = '15550100'
            call_from = 'healthcheck'
            call_direction = 'outbound'
        for ended, want in ((False, False), (True, True)):
            with unittest.mock.patch.object(hc, 'synthetic_call', return_value={
                    'result': 'answered', 'final_code': 200, 'pdd': 0.1, 'ended': ended}):
                ok, msg = hc.check_synthetic(A, hc.Metrics())
            self.assertEqual(ok, want)
            self.assertEqual('UNACKNOWLEDGED' in msg, not want)

    def test_answered_call_reports_ended_flag(self):
        def b(meth, send, n):
            if meth == 'INVITE':
                send(b'200 OK', extra=self.RR)
            elif meth == 'BYE':
                send(b'200 OK')
                return True
        port, t, seen = self._uas(b)
        r = hc.synthetic_call('127.0.0.1', port, '15550100', 'healthcheck', ring_wait=5)
        self.assertTrue(r['ended'])

    def test_invite_not_retransmitted_after_100(self):
        def b(meth, send, n):
            if meth == 'INVITE':
                send(b'100 Trying', to_tag=False)
        port, t, seen = self._uas(b)
        hc.synthetic_call('127.0.0.1', port, '15550100', 'healthcheck', ring_wait=3)
        self.assertEqual([m for m, _, _ in seen].count('INVITE'), 1)

    def test_rejected(self):
        def b(meth, send, n):
            if meth == 'INVITE':
                send(b'404 Not Found')
            elif meth == 'ACK':
                return True
        port, t, seen = self._uas(b)
        r = hc.synthetic_call('127.0.0.1', port, '15550100', 'healthcheck', ring_wait=5)
        self.assertEqual((r['result'], r['final_code']), ('rejected', 404))

    def test_digest_rfc2617_vector(self):
        h = hc.digest_header('u', 'p', 'INVITE', 'sip:x@y', 'Digest realm="r", nonce="abc"')
        self.assertRegex(h, r'^Digest username="u", realm="r", nonce="abc", uri="sip:x@y", response="[0-9a-f]{32}"')
        import hashlib
        ha1 = hashlib.md5(b'u:r:p').hexdigest()
        ha2 = hashlib.md5(b'INVITE:sip:x@y').hexdigest()
        self.assertIn(hashlib.md5(f'{ha1}:abc:{ha2}'.encode()).hexdigest(), h)

    def test_digest_without_nonce_is_a_value_error(self):
        with self.assertRaises(ValueError):
            hc.digest_header('u', 'p', 'INVITE', 'sip:x@y', 'Digest realm="r"')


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
        self.assertIn('OnCalendar=minutely', tim)
        self.assertNotRegex(tim, r'(?m)^OnUnitActiveSec')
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

    def test_nginx_pins_client_identity(self):
        t = open(os.path.join(MON, 'nginx-metrics.conf')).read()
        self.assertIn('ssl_verify_client       on;', t)
        self.assertIn('$ssl_client_s_dn !~', t)

    def test_alert_edge_cases(self):
        t = open(os.path.join(MON, 'prometheus-alerts.yml')).read()
        self.assertIn('state!="disabled"', t)
        self.assertIn('or vector(0)', t)
        self.assertIn('up{job="heplify"} == 0', t)
        self.assertIn('kamailio_tmx_5xx_transactions', t)

    def test_hep_forwarder_is_mutual_tls(self):
        t = open(os.path.join(MON, 'hep-tls-forward.service')).read()
        self.assertNotRegex(t, r'socat -u')
        self.assertIn('keepalive', t)
        for want in ('verify=1', 'cert=${HEP_CERT}', 'key=${HEP_KEY}', 'cafile=${HEP_CA}', 'bind=127.0.0.1'):
            self.assertIn(want, t)


import unittest.mock  # noqa: E402  (used above via unittest.mock.patch)

if __name__ == '__main__':
    unittest.main()
