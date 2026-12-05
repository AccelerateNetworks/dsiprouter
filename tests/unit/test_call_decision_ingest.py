"""scripts/call_decision_ingest.py and route[CALL_DECISION_LOG]: every refusal
becomes one idempotent row, with log-supplied values escaped."""
import gzip
import importlib.util
import os
import tempfile
import time
import unittest
from datetime import datetime

from _helpers import REPO, extract_route

spec = importlib.util.spec_from_file_location('call_decision_ingest',
                                              os.path.join(REPO, 'scripts', 'call_decision_ingest.py'))
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)

DIDREP = ('Dec  3 13:48:59 sbc /usr/sbin/kamailio[1249834]: WARNING: [/etc/kamailio/stir-shaken.cfg:648:'
          'DID_REPUTATION_CHECK] [x@h:INVITE:<null>] DIDREP {"callid":"493418660_1@192.0.2.27","orig_tn":'
          '"12065550100","verdict":"spam","action":"603plus","attest":"C","signer":"999X","blk_id":"x",'
          '"dest":"subscriber"}')
TNSPAM = ('Dec  3 13:50:00 sbc /usr/sbin/kamailio[1]: WARNING: TNSPAM {"callid":"t1@h","orig_tn":"12065550101",'
          '"tier":"confirmed","action":"503","attest":"C","signer":"999X"}')
REPLY = ('Dec  4 01:00:00 sbc /usr/sbin/kamailio[1]: WARNING: CALLDECISION {"v":1,"ci":"r\'1\\\\@h","t":1796374800,'
         '"rs":503,"rt":"Service Unavailable - signing carrier does not serve this caller ID",'
         '"si":"192.0.2.9","fu":"+12065550102","ru":"2065550199"}')


class Parse(unittest.TestCase):
    def test_didrep_603plus(self):
        r = C.parse_line(DIDREP, 2026)
        self.assertEqual(r['kind'], 'didrep')
        self.assertEqual(r['reply_code'], 603)
        self.assertEqual(r['event_time'], datetime(2026, 12, 3, 13, 48, 59))
        self.assertEqual(r['blk_id'], C.blk_id('493418660_1@192.0.2.27'))
        self.assertEqual((r['verdict'], r['attest'], r['signer_ocn'], r['dest_kind']),
                         ('spam', 'C', '999X', 'subscriber'))

    def test_block_id_matches_kamailio(self):
        # SEND_603PLUS: $(ci{s.md5}{s.substr,0,16})
        import hashlib
        self.assertEqual(C.blk_id('a@b'), hashlib.md5(b'a@b').hexdigest()[:16])

    def test_tnspam_route_advance(self):
        r = C.parse_line(TNSPAM, 2026)
        self.assertEqual((r['kind'], r['reply_code'], r['tier']), ('tnspam', 503, 'confirmed'))

    def test_reply_uses_epoch_and_keeps_quotes(self):
        r = C.parse_line(REPLY, 2026)
        self.assertEqual(r['kind'], 'reply')
        self.assertEqual(r['callid'], "r'1\\@h")
        self.assertEqual(r['event_time'], datetime.fromtimestamp(1796374800))
        self.assertEqual((r['reply_code'], r['src_ip'], r['orig_tn'], r['dest_tn']),
                         (503, '192.0.2.9', '+12065550102', '2065550199'))

    def test_garbage_is_skipped(self):
        for line in ('DIDREP {not json}', 'Dec  3 13:48:59 x DIDREP {"orig_tn":"1"}',
                     'no timestamp DIDREP {"callid":"a"}', 'Dec  3 13:48:59 x CALLDECISION []'):
            self.assertIsNone(C.parse_line(line, 2026), line)

    def test_insert_escapes_and_ignores_duplicates(self):
        sql = C.insert_sql([C.parse_line(REPLY, 2026)])
        self.assertTrue(sql.startswith('INSERT IGNORE INTO `dsip_call_decision`'))
        self.assertIn("('r\\'1\\\\@h','reply'", sql)

    def test_schema_unique_per_call_and_kind(self):
        self.assertIn('UNIQUE KEY `uq_call_decision` (`callid`,`kind`)', C.SCHEMA)
        self.assertIn('rep_looked_up_at IS NULL', C.SNAPSHOT_SQL)

    def test_lookup_forms(self):
        self.assertEqual(C.lookup_where('0123456789abcdef'), "d.blk_id = '0123456789abcdef'")
        w = C.lookup_where('(206) 555-0100')
        for form in ("'2065550100'", "'12065550100'", "'+12065550100'"):
            self.assertIn(form, w)
        self.assertEqual(C.lookup_where("x'@h"), "d.callid = 'x\\'@h'")


MEDIA = ('Dec  4 02:00:00 sbc /usr/sbin/kamailio[1]: WARNING: MEDIAPOLICY {"callid":"m1@h","media_ip":"192.0.2.66",'
         '"si":"192.0.2.9","action":"log","fu":"+12065550103","ru":"2065550199"}')


class Media(unittest.TestCase):
    def test_media_policy_line(self):
        r = C.parse_line(MEDIA, 2026)
        self.assertEqual((r['kind'], r['action'], r['reply_code'], r['src_ip']), ('media', 'log', 0, '192.0.2.9'))
        self.assertIn('192.0.2.66', r['detail'])
        r = C.parse_line(MEDIA.replace('"log"', '"488"'), 2026)
        self.assertEqual(r['reply_code'], 488)

    def test_route_runs_once_and_fails_open(self):
        with open(os.path.join(REPO, 'kamailio', 'configs', 'kamailio.cfg')) as f:
            cfg = f.read()
        self.assertIn('route(MEDIA_POLICY_CHECK);', extract_route(cfg, 'NEXTHOP'))
        body = extract_route(cfg, 'MEDIA_POLICY_CHECK')
        self.assertIn('$avp(mpol_done) == 1', body)
        # an empty block list (table empty, view or htable not loaded) never refuses
        self.assertLess(body.index('strempty($var(mp_block))'), body.index('route(FINAL_REPLY)'))
        self.assertIn('(int)$ccp(media_policy.action) == 2', body)
        self.assertNotIn('sql_query', body)
        self.assertIn('#!trydef MEDIA_POLICY_ACTION 1', cfg)
        self.assertIn("dbtable=dsip_media_ip_policy_h;cols='k,v'", cfg)


class Files(unittest.TestCase):
    def test_rotated_gz_and_year_from_mtime(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'kamailio.log.2.gz')
            with gzip.open(p, 'wt') as f:
                f.write(DIDREP + '\nunrelated line\n' + TNSPAM + '\n')
            jan = time.mktime(datetime(2027, 1, 1, 0, 5).timetuple())
            os.utime(p, (jan, jan))
            rows = list(C.read_rows(p))
        self.assertEqual([r['kind'] for r in rows], ['didrep', 'tnspam'])
        # December lines in a file last written in January belong to the year before
        self.assertEqual(rows[0]['event_time'].year, 2026)


class Route(unittest.TestCase):
    def test_final_reply_logs_refused_invites_only(self):
        with open(os.path.join(REPO, 'kamailio', 'configs', 'kamailio.cfg')) as f:
            cfg = f.read()
        final = extract_route(cfg, 'FINAL_REPLY')
        self.assertIn('route(CALL_DECISION_LOG);', final)
        body = extract_route(cfg, 'CALL_DECISION_LOG')
        self.assertIn('!is_method("INVITE") || has_totag() || $var(fr_code_int) < 300', body)
        self.assertIn('$var(fr_code_int) == 401 || $var(fr_code_int) == 407', body)
        self.assertIn('xlog("L_WARN", "CALLDECISION $var(cd_j)', body)
        # never SQL in the SIP path for this record
        self.assertNotIn('sql_query', body)


if __name__ == '__main__':
    unittest.main()
