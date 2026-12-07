"""Carrier gateway edits keep the dispatcher destination in step with the
gateway (gui/modules/api/carriergroups/functions.py).

A gateway moved to TLS on 5061 used to keep a sip:host:5060 dispatcher row,
so keepalives and load balancing went to the old port over UDP."""
import os
import re
import unittest

from _helpers import GUI, load_functions

FUNCS = os.path.join(GUI, 'modules', 'api', 'carriergroups', 'functions.py')
h = load_functions(FUNCS, ['DISPATCHER_TRANSPORTS', 'dispatcherDestination'], {})
CFG = os.path.join(GUI, '..', 'kamailio', 'configs', 'kamailio.cfg')


class DispatcherDestination(unittest.TestCase):

    def test_tls_gateway(self):
        self.assertEqual(h.dispatcherDestination('192.0.2.10:5061', 'sips_tls'),
                         'sip:192.0.2.10:5061;transport=tls')

    def test_proxy_keeps_plain_uri(self):
        self.assertEqual(h.dispatcherDestination('gw.example.net:5060', 'proxy'), 'sip:gw.example.net:5060')
        self.assertEqual(h.dispatcherDestination('gw.example.net:5060', None), 'sip:gw.example.net:5060')

    def test_tcp_and_ipv6(self):
        self.assertEqual(h.dispatcherDestination('[2001:db8::1]:5060', 'sip_tcp'),
                         'sip:[2001:db8::1]:5060;transport=tcp')

    def test_every_cfg_signalling_value_is_known(self):
        with open(CFG, encoding='utf-8') as f:
            cfg = f.read()
        cases = set(re.findall(r'case "(sips?_[a-z]+)":', cfg))
        self.assertTrue(cases)
        self.assertEqual(cases, set(h.DISPATCHER_TRANSPORTS))

    def test_update_path_sets_destination(self):
        with open(FUNCS, encoding='utf-8') as f:
            src = f.read()
        self.assertIn('"destination": safeFormatSipUri(disp_dest)', src)


if __name__ == '__main__':
    unittest.main()
