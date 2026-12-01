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
    RAW = _f.read()
LCR = preprocess_roles(RAW, 'LCR')
SBC = preprocess_roles(RAW, 'SBC')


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


def reqinit_nat_block():
    """route[REQINIT]'s WITH_NAT block (symmetric signalling), verbatim."""
    block = extract_route(LCR, 'REQINIT')
    start = block.index('#!ifdef WITH_NAT')
    end = block.index('#!endif', start) + len('#!endif')
    return block[start:end]


RTPE_GATE = 'if ($dlg_var(FLD_USE_RTPE) != "1" && !dlg_isflagset(FLD_USE_RTPE)) {'


def rtpe_gate(route_name):
    """The RTPEngine on/off test at the top of an RTPENGINE* route, verbatim."""
    block = extract_route(LCR, route_name)
    start = block.index(RTPE_GATE)
    end = block.index('\n\t}\n', start) + len('\n\t}\n')
    return block[start:end]


def alias_lines():
    """The template's alias= lines, verbatim."""
    return '\n'.join(l for l in LCR.split('\n') if re.match(r'alias\s*=', l))


def decline_block():
    """The real 603 reply code of failure_route[MANAGE_FAILURE], with
    $dlg_var swapped for $avp so it runs without a dialog."""
    block = extract_route(LCR, 'MANAGE_FAILURE')
    start = block.index('# The Reason header (603+')
    end = block.index('t_reply("$var(decline_code)", "$var(decline_reason)");') + len('t_reply("$var(decline_code)", "$var(decline_reason)");')
    return block[start:end].replace('$dlg_var(', '$avp(').replace('dlg_var(decline', 'avp(decline')


def substdefs(port):
    """Values for the names the template's alias lines use."""
    vals = {'INTERNAL_FQDN': 'int.example.test', 'EXTERNAL_FQDN': 'ext.example.test',
            'INBOUND_NLB_FQDN': '', 'OUTBOUND_NLB_FQDN': '', 'SIP_PORT': port,
            'SIPS_PORT': 5061, 'DMQ_PORT': 5090, 'WSS_PORT': 4443}
    return '\n'.join(f'#!substdef "!{k}!{v}!g"' for k, v in vals.items())


def harness_cfg(port):
    return f'''#!KAMAILIO
#!define WITH_NAT
#!define FLT_SRC_ALLOWED 3
#!define FLD_USE_RTPE 1
{substdefs(port)}
debug=2
log_stderror=yes
fork=yes
children=1
auto_aliases=no
listen=udp:127.0.0.1:{port}
{alias_lines()}
mpath="{MPATH}"
loadmodule "kex.so"
loadmodule "sl.so"
loadmodule "tm.so"
loadmodule "pv.so"
loadmodule "xlog.so"
loadmodule "textops.so"
loadmodule "sdpops.so"
loadmodule "htable.so"
loadmodule "nathelper.so"
loadmodule "rr.so"
loadmodule "dialog.so"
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
	case "rport":
		if ($hdr(X-Allowed) == "1") {{ setflag(FLT_SRC_ALLOWED); }}
{reqinit_nat_block()}
		break;
	case "rtpegate":
		route(RTPE_GATE);
		break;
	case "myself":
		if (is_myself("$hdr(X-U)")) {{ append_to_reply("X-Me: yes\\r\\n"); }}
		else {{ append_to_reply("X-Me: no\\r\\n"); }}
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

route[RTPE_GATE] {{
	{rtpe_gate('RTPENGINEDELETE')}
	append_to_reply("X-Rtpe: on\\r\\n");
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


class KamailioProcess:
    """Runs one throwaway Kamailio on loopback for a TestCase class.
    Subclasses set HARNESS (cfg text builder) and PROBE (headers of the
    OPTIONS that must get a 200 once it is up)."""
    HARNESS = staticmethod(lambda port: harness_cfg(port))
    PROBE = {}

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='kamtest.')
        cls.port = free_port()
        cfg = os.path.join(cls.tmp, 'k.cfg')
        with open(cfg, 'w') as f:
            f.write(cls.HARNESS(cls.port))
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
                if cls.send('OPTIONS', dict(cls.PROBE)).startswith('SIP/2.0 200'):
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
        cid = cid or str(uuid.uuid4())
        hdrs = {
            'Via': f'SIP/2.0/UDP 127.0.0.1:{lport};branch=z9hG4bK{uuid.uuid4().hex[:12]};rport',
            'Max-Forwards': '70',
            'From': f'<sip:{fuser}@pbx.example.net>;tag={uuid.uuid4().hex[:8]}',
            'To': f'<sip:{ruser}@lcr.example.net>',
            'Call-ID': cid,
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
        # match on Call-ID: tm keeps retransmitting earlier INVITE final
        # replies (no ACK is sent), and they must not answer this request
        deadline = time.time() + 3
        while time.time() < deadline:
            data = cls.sock.recv(65535).decode(errors='replace')
            if data.startswith('SIP/2.0 1') or cls.header(data, 'Call-ID') != cid:
                continue
            return data
        raise socket.timeout

    @staticmethod
    def header(reply, name):
        m = re.search(r'^' + re.escape(name) + r':\s?(.*)$', reply, re.M | re.I)
        return m.group(1).rstrip('\r') if m else None



@unittest.skipIf(KAM is None or not os.path.isdir(MPATH), 'kamailio not installed')
class KamailioRoutes(KamailioProcess, unittest.TestCase):

    # ------------------------------------------------- symmetric signalling
    def send_from(self, via_host, contact_host, allowed=False):
        """INFO with Via sent-by and Contact chosen by the test and no rport
        param. The Via port is a second socket. Returns where the 200 went:
        'source' (our sending socket) or 'via' (the Via port)."""
        via = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        via.bind(('127.0.0.1', 0))
        via.settimeout(2)
        cid = str(uuid.uuid4())
        try:
            try:
                r = self.send('INFO', {
                    'X-Test': 'rport',
                    'X-Allowed': '1' if allowed else '0',
                    'Via': f'SIP/2.0/UDP {via_host}:{via.getsockname()[1]};branch=z9hG4bK{uuid.uuid4().hex[:12]}',
                    'Contact': f'<sip:+12065550100@{contact_host}:5060>',
                }, cid=cid)
                self.assertTrue(r.startswith('SIP/2.0 200'), r)
                return 'source'
            except socket.timeout:
                pass
            # without rport the reply goes to the received IP (this host) on
            # the Via port
            while True:
                data = via.recv(65535).decode(errors='replace')
                if self.header(data, 'Call-ID') == cid and data.startswith('SIP/2.0 200'):
                    return 'via'
        except socket.timeout:
            return None
        finally:
            via.close()

    def test_nated_request_replied_to_source_port(self):
        # private Contact (nat_uac_test 1), any source
        self.assertEqual(self.send_from('127.0.0.1', '192.168.10.20'), 'source')
        self.assertEqual(self.send_from('127.0.0.1', '192.168.10.20', allowed=True), 'source')
        # Via address differs from the source (nat_uac_test 2), unknown source
        self.assertEqual(self.send_from('10.20.30.40', '127.0.0.1'), 'source')

    def test_public_device_keeps_asymmetric_signalling(self):
        # not NATed: the reply goes to the Via port
        self.assertEqual(self.send_from('127.0.0.1', '127.0.0.1'), 'via')
        # address-table source with a Via that differs from the source
        # (multihomed carrier, FQDN in Via): no forced rport, so the reply
        # goes to the received IP on the Via port
        self.assertEqual(self.send_from('10.20.30.40', '127.0.0.1', allowed=True), 'via')

    # ------------------------------------------------------------- rtpengine
    def test_rtpengine_skipped_without_a_dialog(self):
        # a stray or late CANCEL/BYE with no dialog bound must not reach
        # rtpengine_delete() (it would cut an answered call's media)
        r = self.send('INFO', {'X-Test': 'rtpegate'})
        self.assertTrue(r.startswith('SIP/2.0 200'), r)
        self.assertIsNone(self.header(r, 'X-Rtpe'))

    # ------------------------------------------------------------- aliases
    def test_template_aliases_match_myself(self):
        p = self.port
        unused = next(x for x in range(20000, 20100) if x not in (p, 5061, 5090, 4443))
        cases = {
            f'sip:ext.example.test:{p}': 'yes',
            f'sip:int.example.test:{p}': 'yes',
            f'sip:localhost:{p}': 'yes',
            'sip:ext.example.test:5061': 'yes',
            'sip:ext.example.test:4443': 'yes',
            'sip:int.example.test:5090': 'yes',
            'sip:ext.example.test:5090': 'no',
            f'sip:other.example.test:{p}': 'no',
            f'sip:ext.example.test:{unused}': 'no',
        }
        for uri, want in cases.items():
            r = self.send('INFO', {'X-Test': 'myself', 'X-U': uri})
            with self.subTest(uri):
                self.assertEqual(self.header(r, 'X-Me'), want)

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



def flood_cfg_lines():
    """The template's ipban/floodcnt htables and flood/ipban cfg params,
    verbatim, with DMQ replication off and a 1/s known-INVITE ceiling."""
    keep = []
    for l in LCR.split('\n'):
        if re.match(r'modparam\("htable", "htable", "(ipban|floodcnt)=>', l) or \
                re.match(r'(flood|rate_limiting)\.\w+ = ', l):
            keep.append(l.replace('DMQ_REPLICATE_ENABLED', '0'))
    text = '\n'.join(keep)
    return re.sub(r'^flood\.known_invite_cps = \d+', 'flood.known_invite_cps = 1', text, flags=re.M)


def flood_harness_cfg(port):
    return f"""#!KAMAILIO
#!define WITH_ANTIFLOOD
#!define WITH_FLOOD_DEFENSE
#!define FLT_SRC_ALLOWED 3
#!define FLB_SRC_SELF 10
#!substdef "!FLOOD_WINDOW!10!g"
debug=2
log_stderror=yes
fork=yes
children=1
tcp_children=1
auto_aliases=no
listen=udp:127.0.0.1:{port}
listen=tcp:127.0.0.1:{port}
mpath="{MPATH}"
loadmodule "kex.so"
loadmodule "sl.so"
loadmodule "tm.so"
loadmodule "pv.so"
loadmodule "xlog.so"
loadmodule "textops.so"
loadmodule "siputils.so"
loadmodule "htable.so"
loadmodule "rr.so"
loadmodule "dialog.so"
loadmodule "tcpops.so"
{flood_cfg_lines()}

request_route {{
	switch ($hdr(X-Test)) {{
	case "reset":
		sht_rm_name_re("ipban=>.*");
		sht_rm_name_re("floodcnt=>.*");
		sl_send_reply("200", "reset");
		exit;
	case "banned":
		if ($sht(ipban=>$si) != $null) {{ sl_send_reply("200", "banned"); }}
		else {{ sl_send_reply("200", "free"); }}
		exit;
	}}
	if ($hdr(X-Allowed) == "1") {{ setflag(FLT_SRC_ALLOWED); }}
	route(FLOOD_DEFENSE);
	sl_send_reply("200", "passed");
	exit;
}}

{extract_route(LCR, 'FLOOD_DEFENSE')}

{extract_route(LCR, 'FLOOD_DROP_UNKNOWN')}

{extract_route(LCR, 'FLOOD_DROP')}

{extract_route(LCR, 'SET_IPBAN')}
"""


@unittest.skipIf(KAM is None or not os.path.isdir(MPATH), 'kamailio not installed')
class FloodDefenseRuntime(KamailioProcess, unittest.TestCase):
    """route[FLOOD_DEFENSE] as written, on loopback. 127.0.0.1 is 'unknown'
    unless the request carries X-Allowed: 1 (FLT_SRC_ALLOWED)."""
    HARNESS = staticmethod(flood_harness_cfg)
    PROBE = {'X-Test': 'reset'}

    def setUp(self):
        self.assertIn('reset', self.send('OPTIONS', {'X-Test': 'reset'}).split('\r\n')[0])

    def banned(self):
        return self.send('OPTIONS', {'X-Test': 'banned'}).split('\r\n')[0].endswith('banned')

    def dropped(self, method, headers=None):
        try:
            self.send(method, headers or {})
            return False
        except socket.timeout:
            return True

    def test_unknown_options_and_udp_invite_dropped_not_banned(self):
        self.assertTrue(self.dropped('OPTIONS'))
        self.assertTrue(self.dropped('INVITE'))
        self.assertTrue(self.dropped('REGISTER'))
        # UDP sources may be spoofed: no ban (pike handles repeaters)
        self.assertFalse(self.banned())

    def test_scanner_user_agent_udp_dropped_not_banned(self):
        # a single UDP packet may be spoofed: dropped, never banned
        self.assertTrue(self.dropped('OPTIONS', {'User-Agent': 'friendly-scanner'}))
        self.assertFalse(self.banned())

    def test_unknown_unverified_in_dialog_dropped(self):
        to = '<sip:+12065550101@lcr.example.net>;tag=forged1'
        self.assertTrue(self.dropped('BYE', {'To': to}))
        self.assertTrue(self.dropped('CANCEL'))
        # a To-tagless ACK is not a real ACK
        self.assertTrue(self.dropped('ACK'))
        self.assertFalse(self.banned())

    def test_known_bye_and_options_never_shed(self):
        for _ in range(30):
            r = self.send('BYE', {'X-Allowed': '1', 'To': '<sip:+12065550101@lcr.example.net>;tag=t1'})
            self.assertTrue(r.startswith('SIP/2.0 200'), r)
            r = self.send('OPTIONS', {'X-Allowed': '1'})
            self.assertTrue(r.startswith('SIP/2.0 200'), r)

    def test_known_invite_ceiling_gets_503_not_ban(self):
        # ceiling 1/s here = 10 per 10 s window; 25 cross it even if a
        # window boundary falls inside the burst
        codes = []
        for _ in range(25):
            r = self.send('INVITE', {'X-Allowed': '1'})
            codes.append(r.split(' ')[1])
            if codes[-1] == '503':
                self.assertEqual(self.header(r, 'Retry-After'), '10')
        self.assertIn('503', codes)
        self.assertGreaterEqual(codes.count('200'), 10)
        self.assertFalse(self.banned())

    def test_unknown_tcp_drop_closes_connection(self):
        t = socket.create_connection(('127.0.0.1', self.port), timeout=3)
        try:
            lport = t.getsockname()[1]
            msg = (f'OPTIONS sip:probe@127.0.0.1:{self.port} SIP/2.0\r\n'
                   f'Via: SIP/2.0/TCP 127.0.0.1:{lport};branch=z9hG4bK{uuid.uuid4().hex[:12]}\r\n'
                   'Max-Forwards: 70\r\nFrom: <sip:a@example.net>;tag=1\r\n'
                   'To: <sip:probe@example.net>\r\n'
                   f'Call-ID: {uuid.uuid4()}\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n')
            t.sendall(msg.encode())
            self.assertEqual(t.recv(4096), b'')
        finally:
            t.close()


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


class MediaAndRouting(unittest.TestCase):
    """Step 6 changes that need a dialog or a carrier to run for real."""

    def test_rtpengine_routes_share_one_test(self):
        # OFFER/ANSWER/DELETE must agree, or a call gets an answer without an
        # offer (or a delete for a session that was never made)
        for role, text in (('LCR', LCR), ('SBC', SBC)):
            for name in ('RTPENGINEOFFER', 'RTPENGINEANSWER', 'RTPENGINEDELETE'):
                route = extract_route(text, name)
                with self.subTest(role=role, route=name):
                    self.assertEqual(route.count('FLD_USE_RTPE'), 2)
                    self.assertIn(RTPE_GATE, route)
                    # the gate comes first
                    self.assertLess(route.index(RTPE_GATE), route.index('xlog('))

    def test_every_media_mode_sets_the_dlg_var(self):
        for role, text in (('LCR', LCR), ('SBC', SBC)):
            route = extract_route(text, 'SET_DST_MEDIA')
            cases = re.split(r'\n\t\t(?:case "[^"]+"|default):', route)[1:]
            with self.subTest(role=role):
                self.assertGreater(len(cases), 10)
            for case in cases:
                with self.subTest(role=role, case=case.strip().split('\n')[0]):
                    if 'dlg_setflag(FLD_USE_RTPE);' in case:
                        self.assertIn('$dlg_var(FLD_USE_RTPE) = "1";', case)
                    else:
                        self.assertIn('$dlg_var(FLD_USE_RTPE) = "0";', case)

    def test_media_mode_set_without_sdp(self):
        # a late-offer INVITE still gets FLD_USE_RTPE; only sdp_transport()
        # needs the body
        route = extract_route(RAW, 'SET_DST_MEDIA')
        head = route[:route.index('switch (')]
        self.assertIn('else if (!is_method("INVITE") || has_totag()) {', head)
        calls = route.count('sdp_transport("$avp(src_media_tp)");')
        self.assertEqual(calls, 10)
        self.assertEqual(route.count('if ($var(has_sdp)) {\n\t\t\t\tsdp_transport('), calls)

    def test_answer_only_after_an_offer(self):
        # a late-offer INVITE gets no offer from the branch; the reply SDP is
        # then relayed untouched instead of rtpengine_answer() failing (503)
        marker, check = '$dlg_var(rtpe_offered) = "1";', 'if ($dlg_var(rtpe_offered) != "1") {'
        for role, text in (('LCR', LCR), ('SBC', SBC)):
            with self.subTest(role=role):
                offer = extract_route(text, 'RTPENGINEOFFER')
                self.assertLess(offer.index('if (!rtpengine_offer('), offer.index(marker))
                answer = extract_route(text, 'RTPENGINEANSWER')
                self.assertLess(answer.index(RTPE_GATE), answer.index(check))
                self.assertLess(answer.index(check), answer.index('if (!rtpengine_answer('))
                delete = extract_route(text, 'RTPENGINEDELETE')
                self.assertLess(delete.index(RTPE_GATE), delete.index(check))
                self.assertLess(delete.index(check), delete.index('rtpengine_delete('))

    def test_sbc_media_transport_never_null(self):
        route = extract_route(SBC, 'SET_DST_MEDIA')
        self.assertLess(route.index('if ($avp(src_media_tp) == $null) {'),
                        route.index('$dlg_var(src_media_tp) = $avp(src_media_tp);'))

    def test_late_cancel_does_not_delete_media(self):
        # only a CANCEL with no INVITE transaction reaches the end of
        # HANDLE_CANCEL (RELAY exits): an answered call's media must stay
        for role, text in (('LCR', LCR), ('SBC', SBC)):
            with self.subTest(role=role):
                route = extract_route(text, 'HANDLE_CANCEL')
                code = re.sub(r'(?m)^\s*#(?!!).*$', '', route)
                self.assertNotIn('route(RTPENGINEDELETE)', code)

    def test_media_transport_never_from_script_var(self):
        # sdp_transport() only fills an $avp; $var(src_media_tp) is always empty
        route = extract_route(RAW, 'SET_DST_MEDIA')
        code = re.sub(r'(?m)^\s*#(?!!).*$', '', route)
        self.assertNotIn('$var(src_media_tp)', code)

    def test_aliases_quote_host_only(self):
        lines = [l for l in RAW.split('\n') if re.match(r'alias\s*=', l)]
        self.assertGreater(len(lines), 10)
        for l in lines:
            with self.subTest(l):
                self.assertRegex(l, r'^alias = "[A-Za-z_]+":[A-Z]+_PORT$')
        self.assertNotRegex(RAW, r'(?m)^auto_aliases\s*=\s*(false|no|0)')

    def test_reply_no_connect_off_by_default(self):
        self.assertIn('##!define WITH_REPLY_NO_CONNECT', RAW)
        self.assertNotRegex(RAW, r'(?m)^#!define WITH_REPLY_NO_CONNECT')
        route = extract_route(LCR, 'REQINIT')
        i = route.index('set_reply_no_connect();')
        start = route.index('#!ifdef WITH_REPLY_NO_CONNECT')
        self.assertEqual(route.rindex('#!ifdef', 0, i), start)
        self.assertNotIn('#!endif', route[start:i])
        self.assertNotIn('#!else', route[start:i])

    def test_outbound_carrier_uris(self):
        # unified outbound path (LCR_DO_ROUTING): the From display name (CNAM) is
        # kept, and To carries the dialed number from before any carrier tech prefix
        block = extract_route(RAW, 'LCR_DO_ROUTING')
        self.assertIn('uac_replace_from("$fn", "$rz:$fU@$rd:$rp");', block)
        self.assertIn('uac_replace_to("\\"$tU\\"", "$rz:$dlg_var(orig_dst_user)@$rd:$rp");', block)
        self.assertNotIn('$rz:$rU@', RAW)


if __name__ == '__main__':
    unittest.main()
