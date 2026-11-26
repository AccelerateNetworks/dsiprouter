"""LRN lookup URL handling (gui/modules/lcr/routes.py). Live: 344 dips/day,
all with +1 E.164 destinations and +1 / 1 / 10-digit callers."""
import os
import unittest
from urllib.parse import parse_qs, urlsplit

from _helpers import GUI, load_functions
from fixtures.synth import CALLER_FORMATS, HOSTILE_USERS


class FakeResponse:
    def __init__(self, url):
        self.url = url
    def raise_for_status(self):
        pass
    def json(self):
        return {'lrn': '+12065550199'}


class FakeRequests:
    def __init__(self):
        self.calls = []
    def get(self, url, params=None, **kw):
        self.calls.append((url, params, kw))
        return FakeResponse(url)


def load():
    req = FakeRequests()
    fns = load_functions(os.path.join(GUI, 'modules', 'lcr', 'routes.py'),
                         ['_https_url', '_lrn_lookup'], {'requests': req})
    return fns, req


class HttpsUrl(unittest.TestCase):

    def setUp(self):
        self.f, _ = load()

    def test_upgrades_http(self):
        self.assertEqual(self.f._https_url('http://lrn.example.net/'), 'https://lrn.example.net/')
        self.assertEqual(self.f._https_url('  HTTP://lrn.example.net/x'), 'https://lrn.example.net/x')

    def test_keeps_https(self):
        self.assertEqual(self.f._https_url('https://lrn.example.net/'), 'https://lrn.example.net/')

    def test_refuses_other_schemes(self):
        for url in ('ftp://lrn.example.net/', 'lrn.example.net', '', 'javascript:alert(1)', 'file:///etc/passwd'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                self.f._https_url(url)


class LrnLookup(unittest.TestCase):

    def test_live_number_formats(self):
        for fmt, make in CALLER_FORMATS.items():
            if fmt == 'anonymous':
                continue
            f, req = load()
            num = make(1)
            f._lrn_lookup('+12065550100', num, 'http://lrn.example.net/', 'KEY')
            url, params, kw = req.calls[-1]
            with self.subTest(fmt=fmt):
                self.assertTrue(url.startswith('https://'))
                self.assertEqual(params['ani'], num)
                self.assertEqual(params['did'], '+12065550100')
                self.assertIs(kw.get('allow_redirects'), False)

    def test_hostile_values_stay_in_their_param(self):
        # requests encodes params itself; make sure we pass them as params,
        # never concatenated into the URL.
        for bad in HOSTILE_USERS:
            f, req = load()
            f._lrn_lookup(bad, bad, 'https://lrn.example.net/', 'KEY')
            url, params, _ = req.calls[-1]
            with self.subTest(bad=bad):
                self.assertNotIn(bad, url)
                self.assertEqual(params, {'id': 'KEY', 'did': bad, 'ani': bad, 'format': 'json'})


if __name__ == '__main__':
    unittest.main()
