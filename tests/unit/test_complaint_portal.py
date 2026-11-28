"""Complaint portal: password helpers, login throttle, and endpoint auth.

Helper tests need werkzeug; endpoint tests need Flask (both are in the
dsiprouter venv). They skip when those aren't installed."""
import hashlib
import importlib.util
import os
import re
import secrets
import sys
import threading
import time
import types
import unittest

from _helpers import GUI, load_functions, stub_module

PORTAL = os.path.join(GUI, 'modules', 'complaint_portal', 'routes.py')

try:
    from werkzeug.security import check_password_hash, generate_password_hash
except ImportError:  # pragma: no cover
    generate_password_hash = None

try:
    import flask
except ImportError:  # pragma: no cover
    flask = None

HELPERS = ['_pw_hash', '_LEGACY_SHA256', '_DUMMY_HASH', '_pw_check',
           '_LOGIN_WINDOW_SECS', '_LOGIN_MAX_PER_USER', '_LOGIN_MAX_PER_IP',
           '_login_failures', '_login_lock', '_login_recent', '_login_blocked',
           '_login_failed', '_login_succeeded']


def helpers():
    return load_functions(PORTAL, HELPERS, {
        're': re, 'hashlib': hashlib, 'secrets': secrets, 'threading': threading,
        'time': time, 'generate_password_hash': generate_password_hash,
        'check_password_hash': check_password_hash})


@unittest.skipIf(generate_password_hash is None, 'werkzeug not installed')
class Passwords(unittest.TestCase):

    def setUp(self):
        self.h = helpers()

    def test_salted_and_verifies(self):
        a, b = self.h._pw_hash('pw'), self.h._pw_hash('pw')
        self.assertNotEqual(a, b)
        self.assertLess(len(a), 255)
        self.assertEqual(self.h._pw_check(a, 'pw'), (True, False))
        self.assertEqual(self.h._pw_check(a, 'nope'), (False, False))

    def test_legacy_sha256_rows_still_work_and_need_rehash(self):
        legacy = hashlib.sha256(b'old').hexdigest()
        self.assertEqual(self.h._pw_check(legacy, 'old'), (True, True))
        self.assertEqual(self.h._pw_check(legacy, 'bad'), (False, True))

    def test_unknown_user(self):
        self.assertEqual(self.h._pw_check(None, 'x'), (False, False))


@unittest.skipIf(generate_password_hash is None, 'werkzeug not installed')
class Throttle(unittest.TestCase):

    def setUp(self):
        self.h = helpers()

    def test_per_user_limit(self):
        for _ in range(self.h._LOGIN_MAX_PER_USER):
            self.assertEqual(self.h._login_blocked('192.0.2.1', 'Bob'), 0)
            self.h._login_failed('192.0.2.1', 'Bob')
        wait = self.h._login_blocked('192.0.2.1', 'bob')  # case-insensitive
        self.assertTrue(0 < wait <= self.h._LOGIN_WINDOW_SECS + 1)
        self.assertEqual(self.h._login_blocked('192.0.2.2', 'alice'), 0)

    def test_success_clears_user(self):
        for _ in range(self.h._LOGIN_MAX_PER_USER):
            self.h._login_failed('192.0.2.1', 'bob')
        self.h._login_succeeded('bob')
        self.assertEqual(self.h._login_blocked('192.0.2.9', 'bob'), 0)

    def test_per_ip_limit_across_usernames(self):
        for i in range(self.h._LOGIN_MAX_PER_IP):
            self.h._login_failed('192.0.2.3', f'user{i}')
        self.assertGreater(self.h._login_blocked('192.0.2.3', 'fresh'), 0)


# ---------------------------------------------------------------- endpoints
class FakeRow(dict):
    __getattr__ = dict.get


class FakeDB:
    """Records SQL; returns canned rows for the queries the endpoints make."""
    def __init__(self, links=None, cdrs=None):
        self.sql, self.links, self.cdrs = [], links or {}, cdrs or []
    def execute(self, stmt, params=None):
        q = str(stmt)
        self.sql.append((q, params or {}))
        res = types.SimpleNamespace(first=lambda: None, all=lambda: [])
        if 'FROM dsip_complaint_portal_links' in q:
            row = self.links.get((params or {}).get('t'))
            res.first = lambda: row
        elif 'FROM cdrs' in q:
            rows = [r for r in self.cdrs if 'src_gwgroupid' not in q
                    or str(r.src_gwgroupid) == str(params.get('gwg', params.get('gwgroupid')))]
            res.first = lambda: rows[0] if rows else None
            res.all = lambda: rows
        return res
    def commit(self): pass
    def rollback(self): pass
    def close(self): pass


def portal_app(db):
    stub_module('settings', COMPLAINT_NTFY_TOPIC_URL='')
    roles = load_functions(os.path.join(GUI, 'shared.py'),
                           ['WRITE_ROLES', 'ADMIN_ROLES', 'READ_METHODS', 'sessionHasRole', '_underPath',
                            'forkRoleCheck'],
                           {'session': flask.session, 'request': flask.request, 'jsonify': flask.jsonify})
    stub_module('shared', IO=type('IO', (), {'printwarn': staticmethod(lambda m: None)}),
                debugException=lambda e: None, forkRoleCheck=roles.forkRoleCheck,
                sessionHasRole=roles.sessionHasRole, ADMIN_ROLES=roles.ADMIN_ROLES)
    stub_module('database', DummySession=lambda: db, startSession=lambda: db)
    spec = importlib.util.spec_from_file_location('portal_routes', PORTAL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod._ensure_tables = lambda d: None
    mod._resolve_media_label = lambda d, ip: ''
    mod._send_push = lambda *a, **k: None
    app = flask.Flask('t')
    app.secret_key = 'test'
    app.register_blueprint(mod.complaint_portal)
    return app


@unittest.skipIf(flask is None, 'flask not installed')
class EndpointAuth(unittest.TestCase):
    """Live hot-patch check: unauthenticated lookup/report returned 200
    before 2026-11-26 14:54 and 401 after."""

    LINK = FakeRow(id=7, label='t', gwgroupid=28, caller_ids='[]', expires_at=None)

    def client(self, **kw):
        db = FakeDB(links={'tok-ok': self.LINK}, **kw)
        return portal_app(db).test_client(), db

    def test_unauthenticated_rejected(self):
        c, db = self.client()
        for path, body in (('/complaints/lookup', {'phone_number': '2065550199'}),
                           ('/complaints/report', {'phone_number': '2065550199', 'reason': 'never_rang'})):
            with self.subTest(path=path):
                r = c.post(path, json=body)
                self.assertEqual(r.status_code, 401)
        self.assertEqual(db.sql, [])  # nothing touched the database

    def test_bad_token_returns_no_data(self):
        c, _ = self.client()
        r = c.post('/complaints/lookup', json={'phone_number': '2065550199', 'token': 'nope'})
        self.assertGreaterEqual(r.status_code, 400)
        self.assertNotIn('calls', r.get_json() or {})

    def test_valid_token_scoped_to_link_group(self):
        c, db = self.client()
        r = c.post('/complaints/lookup', json={'phone_number': '2065550199', 'token': 'tok-ok', 'gwgroupid': 99})
        self.assertEqual(r.status_code, 200)
        cdr_q = [p for q, p in db.sql if 'FROM cdrs' in q]
        self.assertEqual(cdr_q[0]['gwgroupid'], '28')  # link's group, not the caller's 99

    def test_admin_session_allowed(self):
        c, _ = self.client()
        with c.session_transaction() as s:
            s['logged_in'] = True
            s['user_groups'] = ['dsip_admin']
        self.assertEqual(c.post('/complaints/lookup', json={'phone_number': '2065550199'}).status_code, 200)

    def test_guest_gui_session_can_not_change_or_manage(self):
        c, db = self.client()
        with c.session_transaction() as s:
            s['logged_in'] = True
            s['user_groups'] = ['dsip_guest']
        self.assertEqual(c.post('/complaints/report', json={'phone_number': '2065550199',
                                                            'reason': 'never_rang'}).status_code, 403)
        self.assertEqual(c.get('/complaints/users').status_code, 403)
        self.assertEqual(c.post('/complaints/links', json={'gwgroupid': 28}).status_code, 403)
        self.assertEqual(db.sql, [])

    def test_portal_user_decline_changes_scoped_to_its_group(self):
        """A portal user could mark any tenant's declines handled by id."""
        c, db = self.client()
        with c.session_transaction() as s:
            s['complaint_user_gwgroupid'] = 28
        c.put('/complaints/declines/5', json={'handled': True})
        c.post('/complaints/declines/bulk-handled', json={'ids': [5, 6]})
        updates = [(q, p) for q, p in db.sql if 'UPDATE dsip_decline_log' in q]
        self.assertEqual(len(updates), 2)
        for q, p in updates:
            self.assertIn('src_gwgroupid = :gwg', q)
            self.assertEqual(p['gwg'], '28')

    def test_admin_decline_changes_not_scoped(self):
        c, db = self.client()
        with c.session_transaction() as s:
            s['logged_in'] = True
            s['user_groups'] = ['dsip_admin']
        c.put('/complaints/declines/5', json={'handled': True})
        q, _ = next((q, p) for q, p in db.sql if 'UPDATE dsip_decline_log' in q)
        self.assertNotIn('src_gwgroupid', q)

    def test_engineer_can_not_manage_portal_accounts(self):
        c, _ = self.client()
        with c.session_transaction() as s:
            s['logged_in'] = True
            s['user_groups'] = ['dsip_engineer']
        self.assertEqual(c.get('/complaints/users').status_code, 403)
        self.assertEqual(c.delete('/complaints/links/1').status_code, 403)

    def test_report_scopes_callid_lookup(self):
        other_tenant = FakeRow(lrn='+12065550188', lcr_carrier='CarrierX', src_gwgroupid=99)
        c, db = self.client(cdrs=[other_tenant])
        r = c.post('/complaints/report', json={'phone_number': '2065550199', 'reason': 'never_rang',
                                               'sip_call_id': 'abc@pbx.example.net', 'token': 'tok-ok'})
        self.assertEqual(r.status_code, 200)
        q, p = next((q, p) for q, p in db.sql if 'WHERE sip_call_id' in q)
        self.assertIn('src_gwgroupid = :gwg', q)
        self.assertEqual(p['gwg'], '28')
        self.assertNotEqual((r.get_json() or {}).get('carrier_flagged'), 'CarrierX')


if __name__ == '__main__':
    unittest.main()
