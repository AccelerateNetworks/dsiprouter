"""Role strings in dsip_user, GUI session roles and the GUI login throttle.

Upstream's formatRoleString() stored {'dsip_admin': False} as 'dsip_admin'
(a role granted when the caller passed false), kept spaces so
'dsip_admin, dsip_engineer' never matched dsip_engineer, and accepted any
name. GUI roles lived only in the signed cookie, so a demoted or deleted
dsip_user kept them until the session expired."""
import os
import time
import types
import unittest

from _helpers import GUI, load_functions

AUTH_FUNCS = os.path.join(GUI, 'modules', 'api', 'auth', 'functions.py')
DSIPROUTER = os.path.join(GUI, 'dsiprouter.py')
SHARED = os.path.join(GUI, 'shared.py')
API_AUTH_ROUTES = os.path.join(GUI, 'modules', 'api', 'auth', 'routes.py')

try:
    import flask
except ImportError:  # pragma: no cover - only the live venv has Flask
    flask = None

roles = load_functions(AUTH_FUNCS, ['KNOWN_ROLES', '_roleNames', 'formatRoleString',
                                    'formatDomainString', 'parseRoleString'])


class RoleStrings(unittest.TestCase):

    def test_dict_values_must_be_true(self):
        self.assertEqual(roles.formatRoleString({'dsip_admin': False, 'dsip_engineer': True}), 'dsip_engineer')
        self.assertEqual(roles.formatRoleString({'dsip_admin': '', 'dsip_guest': 'true'}), 'dsip_guest')
        self.assertEqual(roles.formatRoleString({'dsip_admin': None}), '')

    def test_spaces_and_duplicates(self):
        self.assertEqual(roles.formatRoleString(' dsip_admin , dsip_engineer,dsip_admin '),
                         'dsip_admin,dsip_engineer')
        self.assertEqual(roles.parseRoleString('dsip_admin, dsip_engineer'), ['dsip_admin', 'dsip_engineer'])

    def test_unknown_roles_refused_on_write_and_ignored_on_read(self):
        for bad in ('root', ['dsip_admin', 'admin'], {'superuser': True}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                roles.formatRoleString(bad)
        with self.assertRaises(ValueError):
            roles.formatRoleString(42)
        self.assertEqual(roles.parseRoleString('dsip_admin,root,,dsip_guest'), ['dsip_admin', 'dsip_guest'])
        self.assertEqual(roles.parseRoleString(None), [])

    def test_lists(self):
        self.assertEqual(roles.formatRoleString(['dsip_guest', None, '']), 'dsip_guest')
        self.assertEqual(roles.formatRoleString(None), '')


@unittest.skipIf(flask is None, 'Flask not installed')
class SessionRoles(unittest.TestCase):

    def setUp(self):
        self.app = flask.Flask(__name__)
        self.app.secret_key = 'test'
        self.users = {}
        settings = types.SimpleNamespace(DSIP_USERNAME='admin')
        def lookup(u):
            if u == 'dberror':
                raise RuntimeError('db down')
            return self.users.get(u)
        ns = load_functions(DSIPROUTER, ['_refreshSessionRoles'], {
            'session': flask.session, 'settings': settings, 'request': flask.request,
            'lookupUserRoles': lookup})
        self.refresh = ns._refreshSessionRoles

    def run_with(self, **sess):
        with self.app.test_request_context('/'):
            flask.session.update(sess)
            self.refresh()
            return dict(flask.session)

    def test_cookie_from_before_roles_settings_admin_gets_admin(self):
        s = self.run_with(logged_in=True, username='admin')
        self.assertEqual((s['user_groups'], s['auth_source']), (['dsip_admin'], 'settings'))

    def test_cookie_from_before_roles_anyone_else_is_logged_out(self):
        self.assertEqual(self.run_with(logged_in=True, username='someone'), {})

    def test_dsip_user_roles_follow_the_database(self):
        self.users['alice'] = ['dsip_guest']
        s = self.run_with(logged_in=True, username='alice', auth_source='dsip_user', user_groups=['dsip_admin'])
        self.assertEqual(s['user_groups'], ['dsip_guest'])

    def test_deleted_dsip_user_is_logged_out(self):
        self.assertEqual(self.run_with(logged_in=True, username='bob', auth_source='dsip_user',
                                       user_groups=['dsip_admin']), {})

    def test_settings_session_for_a_renamed_admin_is_dropped(self):
        self.assertEqual(self.run_with(logged_in=True, username='old-admin', auth_source='settings',
                                       user_groups=['dsip_admin']), {})

    def test_db_error_fails_closed(self):
        s = self.run_with(logged_in=True, username='dberror', auth_source='dsip_user', user_groups=['dsip_admin'])
        self.assertEqual(s['user_groups'], [])

    def test_no_session_untouched(self):
        self.assertEqual(self.run_with(complaint_user_gwgroupid=28), {'complaint_user_gwgroupid': 28})


@unittest.skipIf(flask is None, 'Flask not installed')
class LoginThrottle(unittest.TestCase):

    def setUp(self):
        import threading
        self.app = flask.Flask(__name__)
        self.ns = load_functions(SHARED, [
            '_LOGIN_FAIL_WINDOW', '_LOGIN_FAIL_MAX_USER', '_LOGIN_FAIL_MAX_IP', '_LOGIN_FAIL_MAX_KEYS',
            '_login_fails', '_login_fails_lock', '_loginKeys', '_pruneLoginFails', 'loginThrottled',
            'loginFailed', 'loginFailsClear'],
            {'threading': threading, 'time': time, 'request': flask.request})

    def call(self, fn, user, ip='192.0.2.1'):
        with self.app.test_request_context('/login', method='POST', environ_base={'REMOTE_ADDR': ip}):
            return fn(user)

    def test_five_failures_lock_the_user_from_that_ip_only(self):
        """A scanner guessing the admin's name must not lock the admin out
        from everywhere."""
        for _ in range(5):
            self.assertFalse(self.call(self.ns.loginThrottled, 'alice'))
            self.call(self.ns.loginFailed, 'alice')
        self.assertTrue(self.call(self.ns.loginThrottled, 'alice'))
        self.assertTrue(self.call(self.ns.loginThrottled, 'ALICE'))
        self.assertFalse(self.call(self.ns.loginThrottled, 'alice', ip='192.0.2.99'))

    def test_expired_entries_are_pruned(self):
        self.ns._login_fails['ip:198.51.100.1'] = [time.monotonic() - 10 * 3600]
        self.ns._login_fails['ip:198.51.100.2'] = [time.monotonic()]
        self.ns._pruneLoginFails(time.monotonic())
        self.assertNotIn('ip:198.51.100.1', self.ns._login_fails)
        self.assertIn('ip:198.51.100.2', self.ns._login_fails)

    def test_twenty_failures_lock_the_ip(self):
        for i in range(20):
            self.call(self.ns.loginFailed, f'user{i}')
        self.assertTrue(self.call(self.ns.loginThrottled, 'fresh'))
        self.assertFalse(self.call(self.ns.loginThrottled, 'fresh', ip='192.0.2.2'))

    def test_success_clears_the_user_count(self):
        for _ in range(4):
            self.call(self.ns.loginFailed, 'alice')
        self.call(self.ns.loginFailsClear, 'alice')
        self.call(self.ns.loginFailed, 'alice')
        self.assertFalse(self.call(self.ns.loginThrottled, 'alice'))


class LoginCallers(unittest.TestCase):
    """Both logins share one throttle, and neither lets a near-miss of the
    settings admin's name or an over-long password escape it."""

    def setUp(self):
        with open(DSIPROUTER) as f:
            self.gui = f.read()
        with open(API_AUTH_ROUTES) as f:
            self.api = f.read()

    def test_api_login_is_throttled(self):
        self.assertIn('loginThrottled(username)', self.api)
        self.assertIn('HTTP_TOO_MANY_REQUESTS', self.api)
        self.assertIn('loginFailed(username)', self.api)

    def test_gui_login_uses_the_shared_throttle(self):
        self.assertNotIn('_login_fails = {}', self.gui)
        self.assertIn('loginThrottled(form', self.gui)

    def test_settings_admin_name_is_reserved_case_insensitively(self):
        self.assertIn("form['username'].lower() == str(settings.DSIP_USERNAME).strip().lower()", self.gui)
        self.assertIn("matched and form['username'] == settings.DSIP_USERNAME", self.gui)

    def test_long_password_is_a_failed_login(self):
        start = self.gui.index("def login():")
        body = self.gui[start:self.gui.index("def logout():")]
        self.assertIn('except (ValueError, TypeError):', body)


if __name__ == '__main__':
    unittest.main()
