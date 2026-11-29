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


class RequestException(IOError):
    pass


class HTTPError(RequestException):
    def __init__(self, msg, response=None):
        super().__init__(msg)
        self.response = response


class FakeRequests:
    RequestException = RequestException
    HTTPError = HTTPError

    def __init__(self, fail=None):
        self.calls = []
        self.fail = fail

    def get(self, url, params=None, **kw):
        self.calls.append((url, params, kw))
        if self.fail is not None:
            raise self.fail
        return FakeResponse(url)


def load(fail=None):
    req = FakeRequests(fail)
    fns = load_functions(ROUTES, ['LrnApiError', '_https_url', '_lrn_lookup'], {'requests': req})
    return fns, req


ROUTES = os.path.join(GUI, 'modules', 'lcr', 'routes.py')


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


class LrnErrors(unittest.TestCase):
    """requests exceptions print the full URL, API key included: the
    dsip_engineer-visible error must hold the HTTP status only."""

    KEY = 'not-a-real-key-0123'

    def lookup(self, fail):
        f, _ = load(fail)
        with self.assertRaises(f.LrnApiError) as cm:
            f._lrn_lookup('+12065550100', '+12065550100', 'https://lrn.example.net/', self.KEY)
        msg = str(cm.exception)
        self.assertNotIn(self.KEY, msg)
        self.assertNotIn('lrn.example.net', msg)
        # raise ... from None: a logged traceback doesn't show the original either
        self.assertTrue(cm.exception.__suppress_context__)
        self.assertIsNone(cm.exception.__cause__)
        return msg

    def test_http_error(self):
        url = f'https://lrn.example.net/?id={self.KEY}&did=%2B12065550100'
        resp = type('R', (), {'status_code': 403})()
        msg = self.lookup(HTTPError(f'403 Client Error: Forbidden for url: {url}', response=resp))
        self.assertEqual(msg, 'LRN API returned HTTP 403')

    def test_connection_error(self):
        msg = self.lookup(RequestException(f'Max retries exceeded with url: /?id={self.KEY}'))
        self.assertEqual(msg, 'LRN API request failed (RequestException)')

    def test_bad_json(self):
        class Bad(FakeResponse):
            def json(self):
                raise ValueError('Expecting value')
        f, req = load()
        req.get = lambda url, params=None, **kw: Bad(url)
        with self.assertRaises(f.LrnApiError):
            f._lrn_lookup('+12065550100', '+12065550100', 'https://lrn.example.net/', self.KEY)

    def test_route_never_formats_a_requests_exception(self):
        src = open(ROUTES).read()
        body = src[src.index('def lrn_lookup():'):]
        body = body[:body.index('\n# ──')]
        self.assertNotIn('requests.RequestException', body)
        self.assertIn('except LrnApiError as ex:', body)


if __name__ == '__main__':
    unittest.main()
