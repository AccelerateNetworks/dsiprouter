"""Role checks for the fork's GUI modules (step 2 of the upstream v0.794
integration). Upstream's roles: dsip_admin manages everything,
dsip_engineer operates, dsip_guest only reads. Our modules checked only
session['logged_in'], so once dsip_user accounts could log in to the GUI,
a guest could change LCR routing, OCN blocks and complaint-portal users."""
import ast
import os
import re
import unittest

from _helpers import GUI, load_functions

SHARED = os.path.join(GUI, 'shared.py')
DSIPROUTER = os.path.join(GUI, 'dsiprouter.py')
BLUEPRINTS = {
    'lcr': os.path.join(GUI, 'modules', 'lcr', 'routes.py'),
    'enhanced_cdr': os.path.join(GUI, 'modules', 'enhanced_cdr', 'routes.py'),
    'complaint_portal': os.path.join(GUI, 'modules', 'complaint_portal', 'routes.py'),
}
FORK_PREFIXES = ('/ocnfraud', '/ai-screening')

try:
    import flask
except ImportError:  # pragma: no cover - only the live venv has Flask
    flask = None


def _routes(path):
    tree = ast.parse(open(path).read())
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        for d in node.decorator_list:
            if isinstance(d, ast.Call) and getattr(d.func, 'attr', '') == 'route' and d.args:
                methods = ['GET']
                for kw in d.keywords:
                    if kw.arg == 'methods':
                        methods = ast.literal_eval(kw.value)
                yield ast.literal_eval(d.args[0]), methods, node


def _before_request_bodies(path, owner):
    tree = ast.parse(open(path).read())
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and any(
                ast.unparse(d) == f'{owner}.before_request' for d in node.decorator_list):
            yield ast.unparse(node)


class Wiring(unittest.TestCase):

    def test_each_fork_blueprint_runs_the_role_check(self):
        for name, path in BLUEPRINTS.items():
            bodies = list(_before_request_bodies(path, name))
            self.assertTrue(any('forkRoleCheck(' in b for b in bodies), name)

    def test_complaint_portal_accounts_and_links_are_admin_only(self):
        body = ''.join(_before_request_bodies(BLUEPRINTS['complaint_portal'], 'complaint_portal'))
        self.assertIn("'/complaints/users'", body)
        self.assertIn("'/complaints/links'", body)

    def test_app_hook_gates_every_request(self):
        """The app-level hook runs for every request (no path filter), so
        every write in the app, upstream core included, needs a write role."""
        hook = ''.join(_before_request_bodies(DSIPROUTER, 'app'))
        self.assertIn('_refreshSessionRoles()', hook)
        self.assertRegex(hook, r'return forkRoleCheck\(admin_prefixes=GUI_ADMIN_PREFIXES')
        self.assertNotIn('startswith', hook)

    def test_admin_only_areas(self):
        src = open(DSIPROUTER).read()
        block = src[src.index('GUI_ADMIN_PREFIXES = ('):]
        block = block[:block.index(')\n')]
        for p in ('/backupandrestore', '/upgrade', '/api/v1/reload/dsiprouter', '/api/v1/licensing',
                  '/teleblock', '/transnexus', '/stirshaken', '/api/v1/auth/user',
                  '/complaints/users', '/complaints/links'):
            self.assertIn(repr(p), block, p)

    def test_state_changing_gets_need_a_write_role(self):
        src = open(DSIPROUTER).read()
        block = src[src.index('GUI_WRITE_PREFIXES = ('):]
        block = block[:block.index(')\n')]
        for p in ('/api/v1/lease', '/enhanced-cdrs/api/recording', '/lcr/lrn_lookup', '/lcr/cost',
                  '/enhanced-cdrs/media-labels/suggest', '/enhanced-cdrs/asn-overrides/suggest'):
            self.assertIn(repr(p), block, p)

    def test_label_suggestions_need_a_write_role(self):
        """They make outbound ip-api and reverse DNS lookups on the GUI thread."""
        src = open(BLUEPRINTS['enhanced_cdr']).read()
        block = src[src.index('ENHANCED_CDR_WRITE_PREFIXES = ('):]
        block = block[:block.index(')\n')]
        for p in ('/enhanced-cdrs/media-labels/suggest', '/enhanced-cdrs/asn-overrides/suggest'):
            self.assertIn(repr(p), block, p)
        self.assertIn('write_prefixes=ENHANCED_CDR_WRITE_PREFIXES', src)

    def test_cdr_email_needs_a_write_role(self):
        src = open(os.path.join(GUI, 'modules', 'api', 'api_routes.py')).read()
        body = src[src.index('def getGatewayGroupCDRS('):]
        body = body[:body.index('return generateCDRS(')]
        self.assertIn("args['send_email'] and session.get('logged_in') and not sessionHasRole(WRITE_ROLES)", body)

    def test_decorators_are_defined_before_use(self):
        """A module-level decorator used before its def raises NameError at
        import: the GUI would not start (Neon caught this once)."""
        for path in [DSIPROUTER] + list(BLUEPRINTS.values()):
            tree = ast.parse(open(path).read())
            defined = set()
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                    for d in node.decorator_list:
                        target = d.func if isinstance(d, ast.Call) else d
                        if isinstance(target, ast.Name):
                            local = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
                            if target.id in local:
                                self.assertIn(target.id, defined, f'{os.path.basename(path)}:{node.lineno} @{target.id}')
                    defined.add(node.name)


@unittest.skipIf(flask is None, 'Flask not installed')
class ForkRoleCheck(unittest.TestCase):

    def setUp(self):
        self.app = flask.Flask(__name__)
        self.app.secret_key = 'test'
        ns = load_functions(SHARED, ['WRITE_ROLES', 'ADMIN_ROLES', 'READ_METHODS',
                                     'sessionHasRole', '_underPath', 'forkRoleCheck'],
                            {'session': flask.session, 'request': flask.request, 'jsonify': flask.jsonify})
        self.check = ns.forkRoleCheck

    def status(self, method, path, groups, logged_in=True, **kw):
        with self.app.test_request_context(path, method=method):
            flask.session['logged_in'] = logged_in
            if groups is not None:
                flask.session['user_groups'] = groups
            res = self.check(**kw)
            return 200 if res is None else res[1]

    def test_reads_allowed_for_any_login(self):
        for groups in (['dsip_guest'], [], None, ['dsip_admin']):
            self.assertEqual(self.status('GET', '/lcr/carriers', groups), 200, groups)

    def test_writes_need_admin_or_engineer(self):
        for method in ('POST', 'PUT', 'DELETE', 'PATCH'):
            self.assertEqual(self.status(method, '/lcr/carriers', ['dsip_guest']), 403)
            self.assertEqual(self.status(method, '/lcr/carriers', []), 403)
            self.assertEqual(self.status(method, '/lcr/carriers', None), 403)
            self.assertEqual(self.status(method, '/lcr/carriers', ['dsip_engineer']), 200)
            self.assertEqual(self.status(method, '/lcr/carriers', ['dsip_admin']), 200)

    def test_admin_prefixes_need_admin_even_to_read(self):
        kw = {'admin_prefixes': ('/complaints/users', '/complaints/links')}
        self.assertEqual(self.status('GET', '/complaints/users', ['dsip_engineer'], **kw), 403)
        self.assertEqual(self.status('DELETE', '/complaints/links/3', ['dsip_engineer'], **kw), 403)
        self.assertEqual(self.status('GET', '/complaints/users', ['dsip_admin'], **kw), 200)
        # a prefix match is on path segments, not on string prefixes
        self.assertEqual(self.status('GET', '/complaints/usersX', ['dsip_guest'], **kw), 200)
        # trailing slashes on either side don't open a gap
        self.assertEqual(self.status('GET', '/complaints/users/', ['dsip_engineer'], **kw), 403)
        self.assertEqual(self.status('GET', '/complaints/users', ['dsip_engineer'],
                                     admin_prefixes=('/complaints/users/',)), 403)

    def test_write_prefixes_need_a_write_role_even_to_read(self):
        kw = {'write_prefixes': ('/api/v1/lease',)}
        self.assertEqual(self.status('GET', '/api/v1/lease/endpoint', ['dsip_guest'], **kw), 403)
        self.assertEqual(self.status('GET', '/api/v1/lease/endpoint', ['dsip_engineer'], **kw), 200)

    def test_requests_without_a_gui_session_are_left_to_the_route(self):
        self.assertEqual(self.status('POST', '/complaints/report', None, logged_in=False), 200)

    def test_exempt_and_read_endpoints(self):
        app = self.app
        app.add_url_rule('/login', 'login', lambda: '', methods=['POST'])
        app.add_url_rule('/q', 'q', lambda: '', methods=['POST'])
        with app.test_request_context('/login', method='POST'):
            flask.session['logged_in'] = True
            flask.session['user_groups'] = []
            self.assertIsNone(self.check(exempt_endpoints=('login',)))
        with app.test_request_context('/q', method='POST'):
            flask.session['logged_in'] = True
            flask.session['user_groups'] = ['dsip_guest']
            self.assertIsNone(self.check(read_endpoints=('q',)))
            self.assertEqual(self.check()[1], 403)


if __name__ == '__main__':
    unittest.main()
