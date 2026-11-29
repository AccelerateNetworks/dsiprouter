"""debugEndpoint() logs the request when DEBUG is on: never the passwords,
API keys or tokens in it (logins, user and carrier forms, media servers)."""
import os
import re
import unittest

from _helpers import GUI, load_functions

SHARED = os.path.join(GUI, 'shared.py')
MEDIASERVER = os.path.join(GUI, 'modules', 'api', 'mediaserver', 'routes.py')

h = load_functions(SHARED, ['_SECRET_KEY_RE', 'redactSecrets'], {'re': re})


class Redaction(unittest.TestCase):

    def test_secret_keys_are_redacted_at_any_depth(self):
        out = h.redactSecrets({
            'username': 'alice', 'password': 'x', 'auth_password': ['x'],
            'lrn_api_key': 'x', 'Authorization': 'Bearer x', 'Cookie': 'session=x',
            'nested': [{'token': 'x', 'name': 'carrier'}],
        })
        self.assertEqual(out['username'], 'alice')
        self.assertEqual(out['nested'][0]['name'], 'carrier')
        for k in ('password', 'auth_password', 'lrn_api_key', 'Authorization', 'Cookie'):
            self.assertEqual(out[k], '<redacted>', k)
        self.assertEqual(out['nested'][0]['token'], '<redacted>')

    def test_non_dicts_pass_through(self):
        self.assertIsNone(h.redactSecrets(None))
        self.assertEqual(h.redactSecrets('text'), 'text')

    def test_debug_endpoint_logs_no_raw_bodies(self):
        src = open(SHARED).read()
        body = src[src.index('def debugEndpoint('):src.index('def allowed_file(')]
        for raw in ('str(request.form)', 'str(request.args)', 'str(request.values)', 'str(request.cookies)',
                    'str(request.authorization)', 'str(request.query_string)', 'str(request.url)',
                    'str(request.get_json('):
            self.assertNotIn(raw, body, raw)

    def test_mediaserver_does_not_print_request_bodies(self):
        self.assertNotIn('print(data)', open(MEDIASERVER).read())


if __name__ == '__main__':
    unittest.main()
