"""Static checks on gui/modules/api/auth/routes.py. No Flask needed.

Until upstream 67f11396 the list/get/update/delete user routes had no
@api_security (port 5000 is internet-facing on both hosts), and the API
login printed the stored, decrypted and provided passwords to stdout,
which lands in the dsiprouter journal."""
import ast
import os
import unittest

from _helpers import GUI

ROUTES = os.path.join(GUI, 'modules', 'api', 'auth', 'routes.py')
with open(ROUTES) as _f:
    SRC = _f.read()
TREE = ast.parse(SRC)


def _decorators(fn):
    names = []
    for d in fn.decorator_list:
        target = d.func if isinstance(d, ast.Call) else d
        names.append(ast.unparse(target))
    return names


def _route_functions():
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef):
            decs = _decorators(node)
            if any(d.startswith('user.route') for d in decs):
                yield node, decs


class UserApiAuth(unittest.TestCase):

    def test_user_management_routes_require_auth(self):
        missing = [fn.name for fn, decs in _route_functions()
                   if fn.name != 'login' and 'api_security' not in decs]
        self.assertEqual(missing, [])

    def test_user_management_routes_are_admin_only_for_gui_sessions(self):
        missing = [fn.name for fn, decs in _route_functions()
                   if fn.name != 'login' and 'users_admin_required' not in decs]
        self.assertEqual(missing, [])

    def test_auth_check_runs_before_admin_check(self):
        for fn, decs in _route_functions():
            if fn.name == 'login':
                continue
            self.assertLess(decs.index('api_security'), decs.index('users_admin_required'), fn.name)

    def test_login_never_prints(self):
        login = next(fn for fn, _ in _route_functions() if fn.name == 'login')
        calls = [ast.unparse(n.func) for n in ast.walk(login) if isinstance(n, ast.Call)]
        self.assertNotIn('print', calls)

    def test_login_compares_in_constant_time(self):
        login = next(fn for fn, _ in _route_functions() if fn.name == 'login')
        calls = [ast.unparse(n.func) for n in ast.walk(login) if isinstance(n, ast.Call)]
        self.assertIn('hmac.compare_digest', calls)

    def test_login_does_not_dump_the_request(self):
        login = next(fn for fn, _ in _route_functions() if fn.name == 'login')
        calls = [ast.unparse(n.func) for n in ast.walk(login) if isinstance(n, ast.Call)]
        self.assertNotIn('debugEndpoint', calls)

    def test_no_response_echoes_the_raw_request(self):
        """login and createUser used to return request_data, password included."""
        for fn, _ in _route_functions():
            for node in ast.walk(fn):
                if isinstance(node, ast.Dict):
                    for v in node.values:
                        self.assertNotEqual(ast.unparse(v), 'request_data', fn.name)
                if isinstance(node, ast.Assign) and ast.unparse(node.value) == 'request_data':
                    for tgt in node.targets:
                        self.assertNotIn('payload', ast.unparse(tgt), fn.name)

    def test_login_compares_digests_not_raw_passwords(self):
        login = next(fn for fn, _ in _route_functions() if fn.name == 'login')
        calls = [ast.unparse(n.func) for n in ast.walk(login) if isinstance(n, ast.Call)]
        self.assertIn('hashlib.sha256', calls)


if __name__ == '__main__':
    unittest.main()
