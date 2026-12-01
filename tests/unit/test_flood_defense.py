"""SIP flood defense (WITH_FLOOD_DEFENSE): route[FLOOD_DEFENSE] runs from
REQINIT before sanity, auth or DB work. Address-table sources only meet a
high per-IP ceiling and are never banned; unknown sources lose their initial
requests (INVITE/REGISTER and scanner User-Agents are banned) and are rate
limited; TCP/TLS connections are capped per IP and closed on a drop."""
import os
import re
import unittest

from _helpers import REPO, preprocess_roles, extract_route

CFG = os.path.join(REPO, 'kamailio', 'configs', 'kamailio.cfg')


def read(path):
    with open(path) as fh:
        return fh.read()


class FloodDefense(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.cfg = read(CFG)
        cls.roles = {r: preprocess_roles(cls.cfg, r) for r in ('LCR', 'SBC')}

    def test_enabled_and_needs_antiflood(self):
        self.assertIn('\n#!define WITH_FLOOD_DEFENSE\n', self.cfg)
        # the ipban htable and route[SET_IPBAN] come with WITH_ANTIFLOOD
        self.assertRegex(self.cfg, r'#!ifdef WITH_FLOOD_DEFENSE\n#!trydef WITH_ANTIFLOOD\n')
        self.assertIn('#!substdef "!FLOOD_WINDOW!10!g"', self.cfg)

    def test_counters_per_host_and_self_creating(self):
        line = next(l for l in self.cfg.splitlines() if '"floodcnt=>' in l)
        self.assertNotIn('dmqreplicate', line)
        # without initval, $shtinc() on a missing key returns $null
        self.assertIn('initval=0', line)
        expire = int(re.search(r'autoexpire=(\d+)', line).group(1))
        self.assertGreaterEqual(expire, 2 * 10)

    def test_runs_first_in_reqinit_for_both_roles(self):
        for role, text in self.roles.items():
            body = extract_route(text, 'REQINIT')
            self.assertEqual(body.count('route(FLOOD_DEFENSE);'), 1, role)
            call = body.index('route(FLOOD_DEFENSE);')
            # after the allow-list flag and the ipban/pike check ...
            self.assertLess(body.index('allow_source_address_group()'), call)
            self.assertLess(body.index('pike_check_req()'), call)
            # after reply-no-connect and force_rport, so a 503 reaches a NATed peer
            self.assertLess(body.index('force_rport();'), call)
            self.assertLess(body.index('set_reply_no_connect();'), call)
            # ... and before sanity and the per-group address lookups
            self.assertLess(call, body.index('sanity_check('))
            self.assertLess(call, body.index('allow_source_address(FLT_PBX)'))
            self.assertEqual(text.count('route(FLOOD_DEFENSE);'), 1, role)

    def test_no_db_work_in_the_route(self):
        body = extract_route(self.cfg, 'FLOOD_DEFENSE')
        for call in ('sql_', 'auth_check', 'is_subscriber', 'lookup_domain',
                     'allow_source_address(', 'http_', 'exec_'):
            self.assertNotIn(call, body)

    def test_known_sources_are_never_banned(self):
        body = extract_route(self.cfg, 'FLOOD_DEFENSE')
        start = body.index('if (isflagset(FLT_SRC_ALLOWED)) {')
        end = body.index('# unknown source')
        known = body[start:end]
        self.assertNotIn('SET_IPBAN', known)
        self.assertNotIn('FLOOD_DROP', known)
        # a limit of 0 switches the ceiling off
        self.assertIn('if ($var(fd_limit) <= 0) {', known)
        self.assertIn('sl_send_reply("503", "Rate Limited");', known)
        self.assertIn('Retry-After: FLOOD_WINDOW', known)
        # an accepted INVITE's retransmission is left to tm
        self.assertLess(known.index('t_check_trans()'), known.index('sl_send_reply("503"'))
        # dialog teardown and keepalives are never shed
        exempt = known.index('is_method("BYE|CANCEL|ACK|OPTIONS")')
        self.assertLess(exempt, known.index('$shtinc('))
        self.assertIn('return;', known[exempt:exempt + 200])

    def test_known_ceilings_far_above_measured_peaks(self):
        # measured peak: 3 initial INVITEs/s from one carrier IP (30 days of acc)
        inv = int(re.search(r'^flood\.known_invite_cps = (\d+) ', self.cfg, re.M).group(1))
        req = int(re.search(r'^flood\.known_rps = (\d+) ', self.cfg, re.M).group(1))
        self.assertGreaterEqual(inv, 30)
        self.assertGreaterEqual(req, inv)

    def test_unknown_requests_dropped_without_reply(self):
        body = extract_route(self.cfg, 'FLOOD_DEFENSE')
        unknown = body[body.index('# unknown source'):]
        self.assertNotIn('sl_send_reply', unknown)
        self.assertNotIn('t_reply', unknown)
        self.assertNotIn('== 1', unknown.replace('$shtinc(floodcnt=>$var(fd_key)) == 1', ''))
        # To-tag or CANCEL: only for a dialog or transaction of this host,
        # and then never rate-banned (returns before unknown_rps)
        self.assertIn('if (has_totag() || is_method("CANCEL")) {', unknown)
        verified = unknown.index('if (is_known_dlg() || t_check_trans()) {')
        self.assertIn('return;', unknown[verified:verified + 80])
        self.assertLess(verified, unknown.index('flood.unknown_rps'))
        # everything else (a To-tagless ACK included) is dropped
        initial = unknown[unknown.index('else if ((int)$ccp(flood.drop_unknown) != 0) {'):]
        self.assertNotIn('is_method("CANCEL|ACK")', unknown)
        self.assertIn('route(FLOOD_DROP_UNKNOWN);', initial)
        # a UDP INVITE/REGISTER may be spoofed: dropped, not banned
        self.assertRegex(initial, r'is_method\("INVITE\|REGISTER"\) && proto != UDP\) \{[^}]*route\(SET_IPBAN\);')

    def test_drop_path_keeps_no_per_source_state(self):
        body = extract_route(self.cfg, 'FLOOD_DROP_UNKNOWN')
        self.assertIn('$var(fd_key) = "drop|" + $var(fd_bucket);', body)
        self.assertNotIn('$si +', body)
        self.assertIn('route(FLOOD_DROP);', body)

    def test_ipban_sized_for_floods(self):
        line = next(l for l in self.cfg.splitlines() if '"ipban=>' in l)
        self.assertGreaterEqual(int(re.search(r'size=(\d+)', line).group(1)), 12)
        line = next(l for l in self.cfg.splitlines() if '"floodcnt=>' in l)
        self.assertIn('updateexpire=0', line)

    def test_group_zero_counts_as_allowed(self):
        body = extract_route(self.cfg, 'REQINIT')
        self.assertIn('$var(src_grp) = allow_source_address_group();', body)
        self.assertIn('if ($var(src_grp) >= 0) {', body)
        self.assertNotIn('if (allow_source_address_group())', self.cfg)

    def test_ban_exits_close_stream_connections(self):
        body = extract_route(self.cfg, 'REQINIT')
        block = body[body.index('#!ifdef WITH_ANTIFLOOD'):body.index('#!endif', body.index('#!ifdef WITH_ANTIFLOOD'))]
        self.assertEqual(block.count('route(FLOOD_DROP);'), 2)
        self.assertNotRegex(block, r'\n\t+exit;')
        # FLOOD_DROP exists whenever the antiflood block does
        self.assertRegex(self.cfg, r'#!ifdef WITH_ANTIFLOOD\n(#[^\n]*\n)*route\[FLOOD_DROP\]')

    def test_websocket_upgrade_refused_for_banned_or_unknown(self):
        body = extract_route(self.cfg, 'xhttp:request')
        wss = body.index('$Rp == "WSS_PORT"')
        guard = body.index('$sht(ipban=>$si) != $null', wss)
        self.assertLess(guard, body.index('ws_handle_handshake()'))
        self.assertIn('tcp_close_connection();', body[guard:guard + 300])

    def test_scanner_user_agents_banned(self):
        body = extract_route(self.cfg, 'FLOOD_DEFENSE')
        m = re.search(r'if \(\$ua =~ "([^"]+)"\) \{([^}]*)\}', body)
        self.assertIsNotNone(m)
        # anchored, so "SipClient" or "...smapi..." never match
        self.assertTrue(m.group(1).startswith('^('))
        ua = re.compile(m.group(1), re.I)
        for bad in ('friendly-scanner', 'sipvicious 0.3', 'sipcli/v1.8', 'VaxSIPUserAgent/3.1', 'iWar'):
            self.assertRegex(bad, ua)
        for good in ('SipClient/2.0', 'Grandstream iWare', 'smapi-agent', 'Asterisk PBX 20'):
            self.assertNotRegex(good, ua)
        for ua in ('friendly-scanner', 'sipvicious', 'sipcli', 'VaxSIPUserAgent'):
            self.assertIn(ua, m.group(1))
        self.assertIn('route(SET_IPBAN);', m.group(2))
        # the ban is for stream connections only; UDP is dropped unbanned
        self.assertIn('if (proto != UDP) {', m.group(2))
        tail = body[m.end():m.end() + 200]
        self.assertIn('route(FLOOD_DROP_UNKNOWN);', tail)
        self.assertIn('route(FLOOD_DROP);', m.group(2))
        # only checked for unknown sources
        self.assertLess(body.index('# unknown source'), m.start())

    def test_drop_closes_stream_connections_and_exits(self):
        body = extract_route(self.cfg, 'FLOOD_DROP')
        self.assertIn('if (proto == TCP || proto == TLS || proto == WS || proto == WSS) {', body)
        self.assertIn('tcp_close_connection();', body)
        self.assertTrue(body.rstrip('}').rstrip().endswith('exit;'))
        self.assertRegex(self.cfg, r'#!ifdef WITH_FLOOD_DEFENSE\nloadmodule "tcpops.so"\n#!endif')

    def test_tcp_and_tls_connection_limits(self):
        self.assertRegex(self.cfg, r'#!ifdef WITH_FLOOD_DEFENSE\n(#[^\n]*\n)*tcp_accept_iplimit = \d+\n')
        self.assertIn('modparam("tls", "connection_timeout", 60)', self.cfg)
        # dead NATed connections are reaped long before the lifetime
        for p in ('tcp_keepalive = yes', 'tcp_keepidle = 300', 'tcp_keepintvl = 30', 'tcp_keepcnt = 4'):
            self.assertIn(p + '\n', self.cfg)
        # the idle lifetime for connections with traffic is unchanged
        self.assertIn('tcp_connection_lifetime = 3605', self.cfg)

    def test_runtime_params_defined(self):
        for name in ('drop_unknown', 'unknown_rps', 'known_invite_cps', 'known_rps'):
            self.assertRegex(self.cfg, r'(?m)^flood\.' + name + r' = \d+ desc "')
            self.assertIn('$ccp(flood.' + name + ')', self.cfg)


if __name__ == '__main__':
    unittest.main()
