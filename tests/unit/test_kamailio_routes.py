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
    start = block.index('$var(lnp_base) = $ccp(lcr.lnp_api_url);')
    end = block.index('+ "&format=json";') + len('+ "&format=json";')
    return block[start:end]


def antiflood_block():
    """route[REQINIT]'s WITH_ANTIFLOOD block, verbatim."""
    block = extract_route(LCR, 'REQINIT')
    start = block.index('#!ifdef WITH_ANTIFLOOD')
    end = block.index('#!endif', start) + len('#!endif')
    return block[start:end]


def decline_block():
    """The real 603 reply code of failure_route[MANAGE_FAILURE], with
    $dlg_var swapped for $avp so it runs without a dialog."""
    block = extract_route(LCR, 'MANAGE_FAILURE')
    start = block.index('# The Reason header (603+')
    end = block.index('t_reply("$var(decline_code)", "$var(decline_reason)");') + len('t_reply("$var(decline_code)", "$var(decline_reason)");')
    return block[start:end].replace('$dlg_var(', '$avp(').replace('dlg_var(decline', 'avp(decline')


def harness_cfg(port):
    return f'''#!KAMAILIO
debug=2
log_stderror=yes
fork=yes
children=1
listen=udp:127.0.0.1:{port}
mpath="{MPATH}"
loadmodule "kex.so"
loadmodule "sl.so"
loadmodule "tm.so"
loadmodule "pv.so"
loadmodule "xlog.so"
loadmodule "textops.so"
loadmodule "sdpops.so"
loadmodule "htable.so"
modparam("htable", "htable", "codecpolicy=>size=4;autoexpire=0;")
modparam("htable", "htable", "ipban=>size=4;autoexpire=300;")

lcr.lnp_api_url = "http://lrn.example.net/" desc "test"
lcr.lnp_api_key = "K3y&x=1" desc "test"
rate_limiting.ipban_period = 120 desc "test"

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
	case "ipban":
		route(SET_IPBAN);
		append_to_reply("X-Ban: [$sht(ipban=>$si)] [$shtex(ipban=>$si)]\\r\\n");
		break;
	case "stringcode":
		# how MANAGE_REPLY stores the carrier's code: a string via pv_printf
		pv_printf("$avp(decline_rs)", "$hdr(X-RS)");
		sl_send_reply("$avp(decline_rs)", "Decline");
		exit;
	case "decline":
		# MANAGE_REPLY's capture, then the real MANAGE_FAILURE 603 block
		if (is_present_hf("X-RS")) {{ pv_printf("$avp(decline_rs)", "$hdr(X-RS)"); }}
		if (is_present_hf("X-RR")) {{ pv_printf("$avp(decline_rr)", "$hdr(X-RR)"); }}
		if (is_present_hf("X-Reason")) {{ pv_printf("$avp(decline_reason_hdr)", "$hdr(X-Reason)"); }}
		t_newtran();
{decline_block()}
		exit;
	}}
	sl_send_reply("200", "OK");
	exit;
}}

{extract_route(LCR, 'SET_IPBAN')}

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

    # ------------------------------------------------------------ pike ban
    def test_pike_ban_uses_ipban_period(self):
        # the ban lasts rate_limiting.ipban_period (120 here), not the
        # htable's autoexpire (300)
        ban = self.header(self.send('INVITE', {'X-Test': 'ipban'}), 'X-Ban')
        m = re.fullmatch(r'\[1\] \[(\d+)\]', ban or '')
        self.assertIsNotNone(m, ban)
        self.assertTrue(115 <= int(m.group(1)) <= 120, ban)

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
    def test_string_reply_code_becomes_500(self):
        """Kamailio 5.8 behaviour behind the live bug: a reply code held as a
        string ("603") is not converted, so the reply goes out as 500."""
        r = self.send('INVITE', {'X-Test': 'stringcode', 'X-RS': '603'})
        self.assertTrue(r.startswith('SIP/2.0 500 '), r.split('\r\n')[0])

    def test_live_declines_relayed_as_603(self):
        # Shapes seen on lcr 2026-11-18..26: plain Decline (no Reason),
        # Decline with a Q.850 Reason, and 603+ "Network Blocked" whose
        # Reason carries a location and a redress URL.
        cases = {
            'decline': ({'X-RS': '603', 'X-RR': 'Decline'}, '603 Decline', None),
            'decline-q850': ({'X-RS': '603', 'X-RR': 'Decline',
                              'X-Reason': 'Q.850;cause=21;text="Call rejected"'},
                             '603 Decline', 'Q.850;cause=21;text="Call rejected"'),
            '603plus': ({'X-RS': '603', 'X-RR': 'Network Blocked',
                         'X-Reason': 'SIP;cause=603;text="Network Blocked";location=TN;'
                                     'url="https://redress.example.net/case?id=0100"'},
                        '603 Network Blocked',
                        'SIP;cause=603;text="Network Blocked";location=TN;'
                        'url="https://redress.example.net/case?id=0100"'),
            'code-not-captured': ({}, '603 Decline', None),
        }
        for name, (hdrs, status, reason) in cases.items():
            r = self.send('INVITE', {'X-Test': 'decline', **hdrs})
            with self.subTest(name):
                self.assertEqual(r.split('\r\n')[0], 'SIP/2.0 ' + status)
                self.assertEqual(self.header(r, 'Reason'), reason)



class AntifloodExemption(unittest.TestCase):
    """Sources in the address table (carriers, PBXes) are not pike-counted."""

    def test_antiflood_skips_allowed_sources(self):
        block = antiflood_block()
        # existing bans hold for every source but ourselves
        self.assertIn('if (!isbflagset(FLB_SRC_SELF)) {', block)
        ban_check = block.index('if ($sht(ipban=>$si) != $null) {')
        self.assertNotIn('FLT_SRC_ALLOWED', block[:ban_check])
        # only pike is skipped for address-table sources
        for m in re.finditer(r'pike_check_req\(\)', block):
            line_start = block.rindex('\n', 0, m.start())
            guard = block[block.rindex('\n', 0, line_start - 1):m.start()]
            self.assertIn('!isflagset(FLT_SRC_ALLOWED)', guard)
        self.assertIn('route(SET_IPBAN);', block)

    def test_ipban_period_guarded(self):
        route = extract_route(LCR, 'SET_IPBAN')
        # sht_setxi() ends the script on 5.8.3 (returns 0)
        self.assertNotIn('sht_setxi(', route)
        # an expiry of 0 would make the ban permanent
        self.assertIn('if ($var(ipban_period) < 1) {', route)
        self.assertLess(route.index('< 1'), route.index('$shtex(ipban=>$si)'))


if __name__ == '__main__':
    unittest.main()
