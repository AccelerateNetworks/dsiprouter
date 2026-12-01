#!/usr/bin/env python3
"""Build a STIR "div" PASSporT (RFC 8946 / ATIS-1000085) and print the value
of the SIP Identity header that carries it.

Called from kamailio.cfg (route STIRSHAKEN_DIV_SIGN) through exec_avp:

    stir-div-passport KEY_PEM X5U ORIG_TN NEW_DEST_TN DIV_TN [IAT]

  KEY_PEM      EC P-256 private key (PEM; a leading "EC PARAMETERS" block is ok)
  X5U          URL of the certificate that verifies the signature
  ORIG_TN      "orig" claim, copied unchanged from the original PASSporT
  NEW_DEST_TN  "dest" claim, the number the call is now going to
  DIV_TN       "div" claim, the original called number being diverted from
  IAT          optional, defaults to now

Output (one line): <jwt>;info=<x5u>;alg=ES256;ppt="div"
On any problem nothing is printed and the exit status is non-zero, so the
caller falls back to its normal signing.  Deployed as
/usr/local/bin/stir-div-passport (needs python3-cryptography).
"""
import base64
import json
import re
import sys
import time

TN_RE = re.compile(r'^[0-9]{7,15}$')
X5U_RE = re.compile(r'^https://[A-Za-z0-9._~:/?#@!$&()*+,=%-]{1,500}$')
KEY_RE = re.compile(r'-----BEGIN (?:EC )?PRIVATE KEY-----.+?-----END (?:EC )?PRIVATE KEY-----', re.S)


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')


def build_signing_input(x5u, orig, dest, div, iat):
    """Header and claims in full form with a stable (sorted, compact) encoding."""
    header = {'alg': 'ES256', 'ppt': 'div', 'typ': 'passport', 'x5u': x5u}
    claims = {'dest': {'tn': [dest]}, 'div': {'tn': div}, 'iat': int(iat),
              'orig': {'tn': orig}}
    enc = lambda o: b64u(json.dumps(o, sort_keys=True, separators=(',', ':')).encode())
    return enc(header) + '.' + enc(claims)


def validate(x5u, orig, dest, div):
    if not X5U_RE.match(x5u):
        raise ValueError('bad x5u')
    for name, tn in (('orig', orig), ('dest', dest), ('div', div)):
        if not TN_RE.match(tn):
            raise ValueError('bad %s tn' % name)
    # RFC 8946: a div PASSporT is only produced when dest changes
    if dest == div:
        raise ValueError('dest unchanged')


def sign(signing_input, key_pem):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    m = KEY_RE.search(key_pem)
    if not m:
        raise ValueError('no private key block')
    key = serialization.load_pem_private_key(m.group(0).encode(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != 'secp256r1':
        raise ValueError('key is not P-256')
    r, s = decode_dss_signature(key.sign(signing_input.encode('ascii'), ec.ECDSA(hashes.SHA256())))
    return b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))


def make_identity(key_pem, x5u, orig, dest, div, iat=None):
    x5u = x5u.strip()
    validate(x5u, orig, dest, div)
    signing_input = build_signing_input(x5u, orig, dest, div, time.time() if iat is None else iat)
    return '%s.%s;info=<%s>;alg=ES256;ppt="div"' % (signing_input, sign(signing_input, key_pem), x5u)


def main(argv):
    if len(argv) not in (6, 7):
        return 2
    try:
        with open(argv[1]) as fh:
            key_pem = fh.read()
        iat = int(argv[6]) if len(argv) == 7 else None
        print(make_identity(key_pem, argv[2], argv[3], argv[4], argv[5], iat))
    except Exception as exc:  # never print key material, only the reason
        sys.stderr.write('stir-div-passport: %s\n' % type(exc).__name__)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
