"""Carrier group saves by non-admins (gui/modules/api/carriergroups/functions.py).

dsip_engineer doesn't get a carrier's registration password, and an empty
password on save keeps the stored one. Without a check, they could keep it
and point auth_proxy / r_domain at their own SIP server, which then gets
the digest auth for the hidden password."""
import os
import re
import unittest

from _helpers import GUI, load_functions

FUNCS = os.path.join(GUI, 'modules', 'api', 'carriergroups', 'functions.py')
_net = load_functions(os.path.join(GUI, 'util', 'networking.py'),
                      ['RFC2396_USER_TRANSLATION', 'encodeSipUser'], {'re': re})
h = load_functions(FUNCS, ['UAC_TARGET_FIELDS', 'uacTargetChanges'], {'encodeSipUser': _net.encodeSipUser})


class Stored:
    l_username = 'trunk user'
    r_username = _net.encodeSipUser('trunk user')
    auth_username = 'trunk'
    r_domain = 'sip.example.net'
    realm = 'sip.example.net'
    auth_proxy = 'sip:sip.example.net'


def fields(**changes):
    f = {'l_username': 'trunk user', 'r_username': 'trunk user', 'auth_username': 'trunk',
         'r_domain': 'sip.example.net', 'realm': 'sip.example.net', 'auth_proxy': 'sip:sip.example.net'}
    f.update(changes)
    return f


class UacTargetChanges(unittest.TestCase):

    def test_unchanged_save_passes(self):
        """r_username is stored encoded but written raw: still unchanged."""
        self.assertEqual(h.uacTargetChanges(Stored, fields()), [])

    def test_redirection_is_reported(self):
        self.assertEqual(h.uacTargetChanges(Stored, fields(auth_proxy='sip:attacker.example.org')), ['auth_proxy'])
        self.assertEqual(h.uacTargetChanges(Stored, fields(r_domain='attacker.example.org',
                                                           realm='attacker.example.org')),
                         ['r_domain', 'realm'])

    def test_none_and_empty_match(self):
        class Empty(Stored):
            realm = None
        self.assertEqual(h.uacTargetChanges(Empty, fields(realm='')), [])

    def test_update_path_checks_non_admins(self):
        src = open(FUNCS).read()
        i = src.index("del uac_fields['auth_password']")
        block = src[i:i + 900]
        self.assertIn("session.get('logged_in') and not sessionHasRole(ADMIN_ROLES)", block)
        self.assertIn('uacTargetChanges(stored, uac_fields)', block)
        self.assertIn('http_exceptions.Forbidden(', block)


class ApiCallersGetTheError(unittest.TestCase):

    def test_errors_raised_for_api_callers(self):
        """PUT /api/v1/carriergroups passes data: a 403 must reach showApiError,
        not come back as an HTML error page used as the new group id."""
        src = open(os.path.join(GUI, 'modules', 'api', 'carriergroups', 'functions.py')).read()
        body = src[src.index('def addUpdateCarrierGroups'):src.index('def displayCarriers')]
        handlers = body[body.index('except sql_exceptions.SQLAlchemyError'):]
        self.assertEqual(handlers.count('if data is not None:\n            raise'), 3)


if __name__ == '__main__':
    unittest.main()
