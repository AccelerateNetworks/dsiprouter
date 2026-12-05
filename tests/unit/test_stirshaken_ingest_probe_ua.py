"""stirshaken_verification_ingest skips the health check's own x5u probe.

sip_health_check.py's stir_cert check fetches the real token-shaped x5u URL
(cert URL + "/" + token) every few minutes from each SIP host; those fetches
must never become dsip_stirshaken_fetches rows."""
import importlib.util
import os
import unittest

from _helpers import REPO

spec = importlib.util.spec_from_file_location('ingest_ua', os.path.join(REPO, 'scripts', 'stirshaken_verification_ingest.py'))
ingest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ingest)
hspec = importlib.util.spec_from_file_location('hc_ua', os.path.join(REPO, 'scripts', 'sip_health_check.py'))
hc = importlib.util.module_from_spec(hspec)
hspec.loader.exec_module(hc)

# nginx log_format precise_147l:
# '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" '
# '"$http_user_agent" msec=$msec rt=$request_time ct=$connection_time reused=$ssl_session_reused'
VERIFIER = ('192.0.2.10 - - [05/Dec/2026:05:10:06 -0800] "GET /a88c242f01 HTTP/1.1" 200 2262 "-" '
            '"Go-http-client/1.1" msec=1796476206.123 rt=0.000 ct=0.081 reused=.')
PROBE = ('192.0.2.20 - - [05/Dec/2026:05:10:07 -0800] "GET /%s HTTP/1.1" 200 2262 "-" '
         '"%s" msec=1796476207.456 rt=0.000 ct=0.050 reused=.' % (hc.STIR_PROBE_TOKEN, hc.STIR_UA))


class ProbeSkipped(unittest.TestCase):

    def test_verifier_fetch_still_recorded(self):
        ev = ingest._parse_fetches([VERIFIER])
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]['token'], 'a88c242f01')
        self.assertEqual(ev[0]['fetch_ip'], '192.0.2.10')
        self.assertEqual(ev[0]['fetch_at'].microsecond, 123000)

    def test_health_probe_skipped(self):
        self.assertTrue(ingest.ACCESS_RE.match(PROBE), 'probe line must parse, or the skip is untested')
        self.assertEqual(ingest._parse_fetches([PROBE]), [])
        self.assertEqual(len(ingest._parse_fetches([PROBE, VERIFIER, PROBE])), 1)

    def test_prefix_matches_the_probe_user_agent(self):
        self.assertTrue(hc.STIR_UA.startswith(ingest.HEALTH_PROBE_UA_PREFIX))

    def test_probe_url_is_token_shaped(self):
        self.assertRegex(hc.STIR_PROBE_TOKEN, r'^[a-f0-9]{10}$')
        self.assertEqual(hc.stir_probe_url('https://cert.example.net'), 'https://cert.example.net/' + hc.STIR_PROBE_TOKEN)
        self.assertEqual(hc.stir_probe_url('https://cert.example.net/'), 'https://cert.example.net/' + hc.STIR_PROBE_TOKEN)


if __name__ == '__main__':
    unittest.main()
