"""Outbound caller-ID reputation alerts (gui/modules/ocnfraud/outbound_alert.py):
recent caller IDs of a configured customer trunk are looked up within a budget,
flagged ones are emailed once per verdict. DB, CallerAPI and SMTP are stubbed."""
import importlib
import os
import sys
import types
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta
from unittest import mock

from _helpers import GUI

NOW = datetime.now()


def _row(tn, risk, **kw):
    r = dict(orig_tn=tn, risk=risk, lookup_error='', looked_up_at=NOW, dno_listed=0, dno_type='',
             hiya_reputation_level='', hiya_display_name='', hiya_profile_icon='', youmail_listed=0,
             ba_listed=0, ba_codes='', callerapi_complaints=0, callerapi_last_complaint=None)
    r.update(kw)
    return r


class FakeCursor:
    def __init__(self, db):
        self.db = db
        self.res = []

    def execute(self, sql, params=None):
        self.db.log.append((sql, params))
        s = ' '.join(sql.split())
        if s.startswith('SELECT COUNT(*) AS n FROM dsip_did_reputation_cache'):
            self.res = [{'n': self.db.spent}]
        elif 'GROUP BY src_user' in s:
            self.res = [{'src_user': u, 'last_seen': NOW} for u in self.db.recent.get(params['gwg'], [])]
        elif s.startswith('SELECT orig_tn, risk, alerted_at'):
            self.res = [v for k, v in self.db.alerted.items() if k in params['tns']]
        elif s.startswith('SELECT time, dst_ouser'):
            self.res = [{'time': NOW, 'dst_ouser': '+18005550100', 'lcr_carrier': 'X', 'sip_code': '486', 'sip_reason': 'Busy Here'}]
        elif s.startswith('INSERT INTO dsip_did_reputation_outbound_alert'):
            self.db.alerted[params['tn']] = {'orig_tn': params['tn'], 'risk': params['risk'], 'alerted_at': NOW}
            self.res = []
        else:
            self.res = []

    def fetchone(self):
        return self.res[0] if self.res else None

    def fetchall(self):
        return list(self.res)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeDB:
    def __init__(self):
        self.log, self.spent, self.recent, self.alerted = [], 0, {}, {}

    @contextmanager
    def connection(self):
        conn = types.SimpleNamespace(cursor=lambda: FakeCursor(self))
        yield conn


def load(db, cache, settings_attrs):
    pkg = 'modules.ocnfraud'
    for name in ('modules', pkg):
        if name not in sys.modules:
            m = types.ModuleType(name)
            m.__path__ = []
            sys.modules[name] = m
    st = types.ModuleType('settings')
    st.__dict__.update(dict(CARRIER_SMTP_USER='noc@example.net', CARRIER_SMTP_PASS='x', CARRIER_SMTP_SERVER='smtp.example.net',
                            CARRIER_SMTP_PORT=587, CARRIER_FORWARD_EMAIL='copy@example.net'))
    st.__dict__.update(settings_attrs)
    sys.modules['settings'] = st
    dbm = types.ModuleType(pkg + '.db')
    dbm.connection = db.connection
    sys.modules[pkg + '.db'] = dbm
    rep = types.ModuleType(pkg + '.did_reputation')
    rep.CACHE_MAX_AGE_DAYS = 90
    rep.normalize_tn = lambda u: ''.join(c for c in u if c.isdigit())[-10:].rjust(11, '1') if u else None
    rep.configured = lambda: True
    rep.get_cached_many = lambda tns: {t: cache[t] for t in tns if t in cache and cache[t]['looked_up_at'] is not None}
    rep.looked_up = []

    def lookup(tn, max_age_days=90):
        rep.looked_up.append(tn)
        return cache.get(tn)
    rep.lookup = lookup
    sys.modules[pkg + '.did_reputation'] = rep
    sys.modules[pkg].did_reputation = rep
    sys.modules.pop(pkg + '.outbound_alert', None)
    spec = importlib.util.spec_from_file_location(pkg + '.outbound_alert',
                                                  os.path.join(GUI, 'modules', 'ocnfraud', 'outbound_alert.py'),
                                                  submodule_search_locations=None)
    mod = importlib.util.module_from_spec(spec)
    mod.__package__ = pkg
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod, rep


class OutboundAlert(unittest.TestCase):
    def setUp(self):
        self._saved = {k: sys.modules.get(k) for k in ('settings', 'modules', 'modules.ocnfraud', 'modules.ocnfraud.db',
                                                        'modules.ocnfraud.did_reputation', 'modules.ocnfraud.outbound_alert')}

    def tearDown(self):
        for k, v in self._saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v

    def test_flagged_numbers_are_emailed_once(self):
        db = FakeDB()
        db.recent = {'28': ['+12065550199', '+12065550100']}
        stale = NOW - timedelta(days=200)
        cache = {'12065550199': _row('12065550199', 'spam', hiya_reputation_level='SPAM', hiya_display_name='Suspected Spam'),
                 '12065550100': _row('12065550100', 'clean', looked_up_at=stale)}
        mod, rep = load(db, cache, {'DID_REPUTATION_OUTBOUND_ALERTS': {'28': ['team@example.org']}})
        with mock.patch.object(mod, '_send') as send:
            self.assertEqual(mod.run(), 1)
            to, subject, body = send.call_args[0]
            self.assertEqual(to, ['team@example.org'])
            self.assertIn('+12065550199', body)
            self.assertIn('Hiya: SPAM', body)
            self.assertIn('486 Busy Here', body)
            self.assertNotIn('12065550100', body)
            # the stale clean number was re-bought, the fresh spam one was not
            self.assertEqual(rep.looked_up, ['12065550100'])
            # second run: already reported with the same verdict, nothing to say
            self.assertEqual(mod.run(), 0)
            self.assertEqual(send.call_count, 1)
            # still spam after a week: one weekly reminder
            db.alerted['12065550199']['alerted_at'] = NOW - timedelta(days=7, minutes=1)
            self.assertEqual(mod.run(), 1)
            self.assertIn('STILL FLAGGED', send.call_args[0][2])
            self.assertEqual(mod.run(), 0)

    def test_improvement_is_reported_once_after_the_weekly_recheck(self):
        db = FakeDB()
        db.recent = {'28': ['+12065550133']}
        week_old = NOW - timedelta(days=8)
        db.alerted = {'12065550133': {'orig_tn': '12065550133', 'risk': 'spam', 'alerted_at': NOW - timedelta(days=2)}}
        cache = {'12065550133': _row('12065550133', 'clean', looked_up_at=week_old)}
        mod, rep = load(db, cache, {'DID_REPUTATION_OUTBOUND_ALERTS': {'28': ['team@example.org']}})
        with mock.patch.object(mod, '_send') as send:
            self.assertEqual(mod.run(), 1)
            self.assertEqual(rep.looked_up, ['12065550133'])     # reported number re-bought after a week
            subject, body = send.call_args[0][1:]
            self.assertIn('1 no longer flagged', subject)
            self.assertIn('was spam, now clean', body)
            # stays clean: never mentioned again
            cache['12065550133']['looked_up_at'] = NOW
            self.assertEqual(mod.run(), 0)
            # flagged again later: reported as a change
            cache['12065550133'].update(risk='spam', hiya_reputation_level='SPAM')
            self.assertEqual(mod.run(), 1)
            self.assertIn('was clean, now spam', send.call_args[0][2])

    def test_caution_only_when_configured(self):
        db = FakeDB()
        db.recent = {'28': ['+12065550111']}
        cache = {'12065550111': _row('12065550111', 'caution', callerapi_complaints=3)}
        mod, _ = load(db, cache, {'DID_REPUTATION_OUTBOUND_ALERTS': {'28': 'team@example.org'}})
        with mock.patch.object(mod, '_send') as send:
            self.assertEqual(mod.run(), 0)
        mod, _ = load(db, cache, {'DID_REPUTATION_OUTBOUND_ALERTS': {'28': 'team@example.org'},
                                  'DID_REPUTATION_OUTBOUND_RISKS': ('spam', 'caution')})
        with mock.patch.object(mod, '_send') as send:
            self.assertEqual(mod.run(), 1)
            self.assertIn('3 complaint(s)', send.call_args[0][2])

    def test_budget_stops_new_lookups(self):
        db = FakeDB()
        db.spent = 6000
        db.recent = {'28': ['+12065550122']}
        cache = {'12065550122': _row('12065550122', 'spam', looked_up_at=None)}
        # the default is no cap; a configured budget still stops new lookups
        mod, rep = load(db, cache, {'DID_REPUTATION_OUTBOUND_ALERTS': {'28': ['team@example.org']},
                                    'DID_REPUTATION_OUTBOUND_MONTHLY_BUDGET': 6000})
        with mock.patch.object(mod, '_send') as send:
            self.assertEqual(mod.run(), 0)
            send.assert_not_called()
        self.assertEqual(rep.looked_up, [])

    def test_unconfigured_is_a_no_op(self):
        mod, _ = load(FakeDB(), {}, {})
        self.assertEqual(mod.run(), 0)


if __name__ == '__main__':
    unittest.main()
