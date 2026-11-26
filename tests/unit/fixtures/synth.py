"""Synthetic SIP data shaped like the live traffic in live_profile_*.json.

Every value is fictional: NANP numbers use the 555-0100..0199 range,
international numbers the Ofcom drama range (+44 20 7946 0xxx), hosts are
example.net. Nothing here comes from a real call.
"""
import base64
import json
import uuid

# ---------------------------------------------------------------- numbers
def nanp(n=0, npa='206'):
    """10-digit fictional NANP number, e.g. 2065550100."""
    return f'{npa}55501{n:02d}'


CALLER_FORMATS = {
    # class name (as in the live profile)  ->  builder
    '+1NPANXXXXXX': lambda n=0: '+1' + nanp(n),
    '1NPANXXXXXX': lambda n=0: '1' + nanp(n),
    'NPANXXXXXX': lambda n=0: nanp(n),
    'intl-11-digit': lambda n=0: f'4420794600{n:01d}'[:11],
    'intl-12-digit': lambda n=0: f'44207946{n:04d}',
    'intl-13-digit': lambda n=0: f'442079460{n:04d}',
    'anonymous': lambda n=0: 'anonymous',
}

# Hostile shapes that never appear live but must be handled safely.
HOSTILE_USERS = [
    "2065550100' OR '1'='1",
    '2065550100\\',
    '2065550100&id=stolen',
    '2065550100;rn=+12065550199',
    '+1206555 0100',
]

# ---------------------------------------------------------------- call-ids
def callid(kind='uuid', n=0):
    if kind == 'uuid':
        return str(uuid.UUID(int=0x1234_5678_9abc_4def_8123_4567_89ab_cd00 + n))
    if kind == 'token@host':
        return f'{n:08x}deadbeef{n:04x}@pbx.example.net'
    raise ValueError(kind)


CALLID_KINDS = ['uuid', 'token@host']

HOSTILE_CALLIDS = [
    "abc'); DROP TABLE acc; --@pbx.example.net",
    'abc\\\'"@pbx.example.net',
    "x' OR sleep(5) OR '@pbx.example.net",
]

# ---------------------------------------------------------------- STIR/SHAKEN
def _b64url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip('=')


def identity_header(attest='A', orig='12065550100', dest='12065550101',
                    x5u='https://certs.example.net/abc123', origid_n=0,
                    payload_len_mod_4=3, sig_len=64):
    """PASSporT Identity header shaped like live traffic: three unpadded
    base64url segments and ;info=<x5u>;alg=ES256;ppt=shaken."""
    hdr = {'alg': 'ES256', 'ppt': 'shaken', 'typ': 'passport', 'x5u': x5u}
    pad = ''
    for _ in range(8):
        payload = {'attest': attest, 'dest': {'tn': [dest]}, 'iat': 1795730000,
                   'orig': {'tn': orig},
                   'origid': str(uuid.UUID(int=origid_n + 1)), 'x': pad}
        seg = _b64url(json.dumps(payload, separators=(',', ':')).encode())
        if len(seg) % 4 == payload_len_mod_4:
            break
        pad += 'a'
    else:
        raise AssertionError('could not hit requested payload length class')
    sig = _b64url(bytes(range(sig_len)))
    jwt = '.'.join([_b64url(json.dumps(hdr, separators=(',', ':')).encode()), seg, sig])
    return f'{jwt};info=<{x5u}>;alg=ES256;ppt=shaken'


# ---------------------------------------------------------------- SDP
RTPMAP = {
    'opus': (111, 'opus/48000/2'), 'AMR-WB': (96, 'AMR-WB/16000'),
    'G722': (9, None), 'PCMU': (0, None), 'PCMA': (8, None), 'G729': (18, None),
    'telephone-event': (101, 'telephone-event/8000'), 'CN': (13, None),
}


def sdp_offer(codecs, omit_rtpmap=(), port=40000):
    """Audio SDP offering `codecs` in order. Static payload types get no
    a=rtpmap line (as most live offers), dynamic ones do unless listed in
    omit_rtpmap."""
    pts, lines = [], []
    for c in codecs:
        pt, rtpmap = RTPMAP[c]
        pts.append(str(pt))
        if rtpmap and c not in omit_rtpmap:
            lines.append(f'a=rtpmap:{pt} {rtpmap}')
    return '\r\n'.join([
        'v=0', 'o=- 1 1 IN IP4 192.0.2.10', 's=-', 'c=IN IP4 192.0.2.10', 't=0 0',
        f'm=audio {port} RTP/AVP ' + ' '.join(pts),
        *lines, 'a=sendrecv', ''])


# Offers seen live on lcr (all opus-first; 711/711 took the reorder path),
# plus the branches the route has but traffic hasn't exercised yet.
SDP_CASES = {
    'opus-first-full':  (['opus', 'PCMU', 'PCMA', 'G722', 'telephone-event'], ()),
    'opus-first-short': (['opus', 'PCMU', 'telephone-event'], ()),
    'opus-only':        (['opus', 'telephone-event'], ()),
    'pcmu-first':       (['PCMU', 'opus', 'telephone-event'], ()),
    'opus-unknown-pt':  (['opus', 'AMR-WB', 'PCMU'], ('AMR-WB',)),
    'opus-cn':          (['opus', 'PCMU', 'CN', 'telephone-event'], ()),
}

# ---------------------------------------------------------------- LNP replies
def lnp_reply(lrn='+12065550199', ocn='0001', spid='0001', lata='674'):
    """BulkVS-style LNP JSON (field names as consumed by LCR_LNP_REPLY)."""
    return json.dumps({'lrn': lrn, 'ocn': ocn, 'spid': spid, 'lata': lata})
