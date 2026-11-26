"""Run real routes from kamailio.cfg in a throwaway Kamailio on loopback and
drive them with SIP shaped like live traffic.

Needs a kamailio binary (KAMAILIO_BIN or `kamailio` on PATH) and its modules
(KAMAILIO_MPATH, default /usr/lib/x86_64-linux-gnu/kamailio/modules/).
Uses no database and binds only 127.0.0.1. Skips when Kamailio is missing.
"""
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import uuid

from _helpers import KAMCFG, extract_route, preprocess_roles
from fixtures.synth import (CALLER_FORMATS, HOSTILE_CALLIDS, HOSTILE_USERS,
                            SDP_CASES, callid, sdp_offer)

KAM = os.environ.get('KAMAILIO_BIN') or shutil.which('kamailio') or (
    '/usr/sbin/kamailio' if os.path.exists('/usr/sbin/kamailio') else None)
MPATH = os.environ.get('KAMAILIO_MPATH', '/usr/lib/x86_64-linux-gnu/kamailio/modules/')

with open(KAMCFG) as _f:
    LCR = preprocess_roles(_f.read(), 'LCR')


def lnp_url_statements():
    """The URL-building statements of route[LCR_LNP_QUERY], verbatim."""
    block = extract_route(LCR, 'LCR_LNP_QUERY')
    start = block.index('$var(lnp_base) = $sel(cfg_get.lcr.lnp_api_url);')
    end = block.index('+ "&format=json";') + len('+ "&format=json";')
    return block[start:end]


def harness_cfg(port):
    return f'''#!KAMAILIO
debug=2
log_stderror=yes
fork=yes
children=1
listen=udp:127.0.0.1:{port}
mpath="{MPATH}"
loadmodule "sl.so"
loadmodule "tm.so"
loadmodule "pv.so"
loadmodule "xlog.so"
loadmodule "textops.so"
loadmodule "sdpops.so"
loadmodule "htable.so"
modparam("htable", "htable", "codecpolicy=>size=4;autoexpire=0;")

lcr.lnp_api_url = "http://lrn.example.net/" desc "test"
lcr.lnp_api_key = "K3y&x=1" desc "test"

request_route {{
	if (is_method("OPTIONS")) {{ sl_send_reply("200", "ready"); exit; }}
	switch ($hdr(X-Test)) {{
	case "amrwb":
		$var(amrwb_flags) = "";
		route(AMRWB_BELOW_OPUS);
		append_to_reply("X-Flags: [$var(amrwb_flags)]\\r\\n");
		break;
	case "escape":
		append_to_reply("X-Esc: [$(ci{{s.escape.common}})]\\r\\n");
		break;
	case "lnpurl":
{lnp_url_statements()}
		append_to_reply("X-Url: $var(lnp_url)\\r\\n");
		break;
	case "nullcode":
		# mechanism behind live "603 becomes 500": reply code from an unset PV
		sl_send_reply("$avp(decline_rs)", "Decline");
		exit;
	case "guardedcode":
		if ($avp(decline_rs) =~ "^[0-9]{{3}}$") {{
			sl_send_reply("$avp(decline_rs)", "Decline");
		}} else {{
			sl_send_reply("603", "Decline");
		}}
		exit;
	}}
	sl_send_reply("200", "OK");
	exit;
}}

{extract_route(LCR, 'AMRWB_BELOW_OPUS')}

{extract_route(LCR, 'AMRWB_CODEC_NAME')}
'''


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


@unittest.skipIf(KAM is None or not os.path.isdir(MPATH), 'kamailio not installed')
class KamailioRoutes(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='kamtest.')
        cls.port = free_port()
        cfg = os.path.join(cls.tmp, 'k.cfg')
        with open(cfg, 'w') as f:
            f.write(harness_cfg(cls.port))
        cls.log = open(os.path.join(cls.tmp, 'k.log'), 'w+')
        cls.proc = subprocess.Popen(
            [KAM, '-f', cfg, '-DD', '-E', '-M', '32', '-m', '32', '-P', os.path.join(cls.tmp, 'k.pid')],
            stdout=cls.log, stderr=subprocess.STDOUT)
        cls.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cls.sock.bind(('127.0.0.1', 0))
        cls.sock.settimeout(0.5)
        for _ in range(40):
            if cls.proc.poll() is not None:
                break
            try:
                if cls.send('OPTIONS', {}).startswith('SIP/2.0 200'):
                    return
            except socket.timeout:
                pass
        cls.log.seek(0)
        cls.tearDownClass()
        raise RuntimeError('kamailio did not start:\n' + cls.log.read()[-3000:])

    @classmethod
    def tearDownClass(cls):
        if cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(5)
            except subprocess.TimeoutExpired:
                cls.proc.kill()
        cls.sock.close()
        cls.log.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def send(cls, method, headers, body='', fuser='+12065550100', ruser='+12065550101', cid=None):
        lport = cls.sock.getsockname()[1]
        hdrs = {
            'Via': f'SIP/2.0/UDP 127.0.0.1:{lport};branch=z9hG4bK{uuid.uuid4().hex[:12]};rport',
            'Max-Forwards': '70',
            'From': f'<sip:{fuser}@pbx.example.net>;tag={uuid.uuid4().hex[:8]}',
            'To': f'<sip:{ruser}@lcr.example.net>',
            'Call-ID': cid or str(uuid.uuid4()),
            'CSeq': f'1 {method}',
            'Contact': f'<sip:{fuser}@127.0.0.1:{lport}>',
            **headers,
        }
        if body:
            hdrs['Content-Type'] = 'application/sdp'
        hdrs['Content-Length'] = str(len(body.encode()))
        msg = f'{method} sip:{ruser}@127.0.0.1:{cls.port} SIP/2.0\r\n' + ''.join(
            f'{k}: {v}\r\n' for k, v in hdrs.items()) + '\r\n' + body
        cls.sock.sendto(msg.encode(), ('127.0.0.1', cls.port))
        deadline = time.time() + 3
        while time.time() < deadline:
            data = cls.sock.recv(65535).decode(errors='replace')
            if not data.startswith('SIP/2.0 1'):
                return data
        raise socket.timeout

    @staticmethod
    def header(reply, name):
        m = re.search(r'^' + re.escape(name) + r':\s?(.*)$', reply, re.M | re.I)
        return m.group(1).rstrip('\r') if m else None

    # ------------------------------------------------------------ AMR-WB
    def test_amrwb_offers(self):
        expect = {
            'opus-first-full': ' codec-strip-all codec-transcode-opus codec-transcode-AMR-WB '
                               'codec-transcode-PCMU codec-transcode-PCMA codec-transcode-G722 '
                               'codec-transcode-telephone-event',
            'opus-first-short': ' codec-strip-all codec-transcode-opus codec-transcode-AMR-WB '
                                'codec-transcode-PCMU codec-transcode-telephone-event',
            'opus-only': ' transcode-AMR-WB',
            'pcmu-first': '',
            'opus-unknown-pt': '',
            # Static PT 13 (CN) is not in AMRWB_CODEC_NAME's static table, so the
            # route abandons the reorder rather than drop it. Not seen live.
            'opus-cn': '',
        }
        for name, (codecs, omit) in SDP_CASES.items():
            r = self.send('INVITE', {'X-Test': 'amrwb'}, sdp_offer(codecs, omit))
            with self.subTest(offer=name):
                self.assertEqual(self.header(r, 'X-Flags'), f'[{expect[name]}]')

    def test_amrwb_kill_switch_absent_means_enabled(self):
        codecs, omit = SDP_CASES['opus-only']
        r = self.send('INVITE', {'X-Test': 'amrwb'}, sdp_offer(codecs, omit))
        self.assertEqual(self.header(r, 'X-Flags'), '[ transcode-AMR-WB]')

    # ------------------------------------------------------------ SQL escaping
    def test_live_callids_pass_through_unchanged(self):
        for kind in ('uuid', 'token@host'):
            cid = callid(kind, 5)
            r = self.send('INVITE', {'X-Test': 'escape'}, cid=cid)
            with self.subTest(kind=kind):
                self.assertEqual(self.header(r, 'X-Esc'), f'[{cid}]')

    def test_hostile_callids_escaped(self):
        for cid in HOSTILE_CALLIDS:
            r = self.send('INVITE', {'X-Test': 'escape'}, cid=cid)
            esc = self.header(r, 'X-Esc')[1:-1]
            with self.subTest(cid=cid):
                self.assertNotRegex(esc, r"(?<!\\)'")
                self.assertEqual(esc.replace("\\'", "'").replace('\\"', '"').replace('\\\\', '\\'), cid)

    # ------------------------------------------------------------ LNP URL
    def test_lnp_url_live_formats(self):
        for fmt, make in CALLER_FORMATS.items():
            if fmt == 'anonymous':
                continue
            caller = make(2)
            r = self.send('INVITE', {'X-Test': 'lnpurl'}, fuser=caller, ruser='+12065550150')
            url = self.header(r, 'X-Url')
            with self.subTest(fmt=fmt):
                self.assertTrue(url.startswith('https://lrn.example.net/?id=K3y%26x%3d1&did='), url)
                self.assertIn('&did=%2b12065550150&', url.lower())
                self.assertTrue(url.endswith('&format=json'))

    def test_lnp_url_hostile_callers_cannot_add_params(self):
        for bad in HOSTILE_USERS:
            if ' ' in bad or ';' in bad:
                continue  # not a valid SIP URI user part; never reaches routing
            r = self.send('INVITE', {'X-Test': 'lnpurl'}, fuser=bad.replace("'", '%27'))
            url = self.header(r, 'X-Url')
            with self.subTest(bad=bad):
                self.assertEqual(url.count('&'), 3, url)
                self.assertEqual(url.count('='), 4, url)

    # ------------------------------------------------------------ decline path
    def test_null_reply_code_becomes_500(self):
        """Reproduces the live bug: a reply code taken from an unset PV
        ("Could not convert PV to int") goes out as 500, not 603."""
        r = self.send('INVITE', {'X-Test': 'nullcode'})
        self.assertTrue(r.startswith('SIP/2.0 500 '), r.split('\r\n')[0])

    def test_guarded_reply_code_keeps_603(self):
        self.assertTrue(self.send('INVITE', {'X-Test': 'guardedcode'}).startswith('SIP/2.0 603'))


if __name__ == '__main__':
    unittest.main()
