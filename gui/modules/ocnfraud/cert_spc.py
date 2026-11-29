"""
Extracts the real OCN from the certificate a call's Identity header points
to via x5u -- specifically the Service Provider Code (SPC) carried in the
certificate's TNAuthList X.509v3 extension (RFC 8226, OID 1.3.6.1.5.5.7.1.26).

This is the standards-based source of truth for "which OCN signed this
call": the SPC is cryptographically bound into the certificate itself. The
earlier approach (dsip_ocn_cert_map, a hand-curated x5u -> OCN table) only
ever worked for Carrier X, because they happened to name their cert file
after their own OCN ("123L.crt") -- that's an operational convenience one
carrier chose, not something every signer does, and it's why every call
signed by an unrecognized cert (e.g. the shared cr-partner.ccid.neustar.biz
host) was showing up as "unmapped" with no way to resolve it. Pulling the
SPC out of the cert itself works for any correctly-issued STIR cert,
regardless of what the URL/filename looks like.

resolve_spc() feeds a resolved OCN back into dsip_ocn_cert_map automatically
(see enrich.py), so once a cert has been resolved once, future calls signed
by that same cert hit Kamailio's fast in-memory htable lookup and never need
this fetch again.

Deliberately NOT called from the Kamailio route: fetching a certificate over
HTTPS and parsing ASN.1 has real latency and failure modes that don't belong
in the SIP call-setup hot path. This runs out-of-band from the ingest cron
job -- Kamailio's own stirshaken_check_identity() already fetches x5u once
per call as part of normal signature verification; this just fetches it
again, off to the side, purely to read the SPC out of the cert.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import requests
from cryptography import x509
from cryptography.x509.oid import NameOID, ObjectIdentifier

from .db import connection

TN_AUTH_LIST_OID = ObjectIdentifier("1.3.6.1.5.5.7.1.26")
FETCH_TIMEOUT_SECS = 5
CACHE_MAX_AGE_DAYS = 30

GET_CACHED_SQL = """
    SELECT ocn_code, subject_name, fetch_error FROM dsip_cert_spc_cache
    WHERE x5u = %(x5u)s AND fetched_at >= NOW() - INTERVAL %(max_age_days)s DAY
"""

UPSERT_CACHE_SQL = """
    INSERT INTO dsip_cert_spc_cache (x5u, ocn_code, subject_name, fetched_at, fetch_error)
    VALUES (%(x5u)s, %(ocn_code)s, %(subject_name)s, NOW(), %(fetch_error)s)
    ON DUPLICATE KEY UPDATE ocn_code = VALUES(ocn_code), subject_name = VALUES(subject_name),
        fetched_at = NOW(), fetch_error = VALUES(fetch_error)
"""


def _der_length(data, offset):
    """Decode a DER TLV length field at `offset`. Returns (length, offset_of_value)."""
    first = data[offset]
    if first < 0x80:
        return first, offset + 1
    num_bytes = first & 0x7F
    length = int.from_bytes(data[offset + 1:offset + 1 + num_bytes], 'big')
    return length, offset + 1 + num_bytes


def _extract_spc_from_tnauthlist(der_bytes):
    """
    TNAuthList ::= SEQUENCE SIZE (1..MAX) OF TNEntry
    TNEntry ::= CHOICE { spc [0] ServiceProviderCode, range [1] TNRange, one [2] TelephoneNumber }
    ServiceProviderCode ::= IA5String (RFC 8226 section 9).

    Returns the first spc-choice entry's string value, or None if the cert
    only authorizes specific TN ranges/numbers rather than a whole SPC.

    Real-world certs (confirmed against Carrier X/Carrier Y/Onvoy certs) use
    EXPLICIT tagging: [0] is a constructed tag (0xA0) wrapping an inner
    UNIVERSAL IA5String TLV (tag 0x16), not the string bytes directly. Also
    handle IMPLICIT (0x80, string bytes directly) in case another CA encodes
    it that way -- the ASN.1 module's tagging default isn't pinned down by
    the RFC text alone, so support both rather than assume one.
    """
    if not der_bytes or der_bytes[0] != 0x30:  # outer SEQUENCE tag
        return None
    _, offset = _der_length(der_bytes, 1)
    end = len(der_bytes)
    while offset < end:
        tag = der_bytes[offset]
        length, value_offset = _der_length(der_bytes, offset + 1)
        entry = der_bytes[value_offset:value_offset + length]

        if tag == 0xA0 and entry and entry[0] == 0x16:  # [0] EXPLICIT wrapping IA5String
            inner_len, inner_value_offset = _der_length(entry, 1)
            return entry[inner_value_offset:inner_value_offset + inner_len].decode('ascii', errors='replace')
        elif tag == 0x80:  # [0] IMPLICIT IA5String
            return entry.decode('ascii', errors='replace')

        offset = value_offset + length
    return None


def _extract_subject_name(cert):
    """
    Human-readable carrier name straight from the cert's Subject -- prefers
    Organization (O=), falls back to Common Name (CN=). Used to label
    signers that don't (yet) resolve to a known OCN/registry entry, since
    the SPC alone is just a code with no carrier name attached.
    """
    for oid in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME):
        attrs = cert.subject.get_attributes_for_oid(oid)
        if attrs:
            return attrs[0].value
    return ''


def _fetch_and_extract(x5u):
    resp = requests.get(x5u, timeout=FETCH_TIMEOUT_SECS)
    resp.raise_for_status()
    content = resp.content

    if content.lstrip().startswith(b'-----BEGIN'):
        cert = x509.load_pem_x509_certificate(content)
    else:
        cert = x509.load_der_x509_certificate(content)

    subject_name = _extract_subject_name(cert)

    try:
        ext = cert.extensions.get_extension_for_oid(TN_AUTH_LIST_OID)
        ocn_code = _extract_spc_from_tnauthlist(ext.value.value)
    except x509.ExtensionNotFound:
        ocn_code = None

    return ocn_code, subject_name


def _resolve(x5u, max_age_days=CACHE_MAX_AGE_DAYS):
    """
    Returns (ocn_code, subject_name) for this x5u (cached if resolved
    recently, otherwise fetches + parses the cert now, once, for both).
    Either half may be None/'' if the cert doesn't carry it or the fetch
    failed -- check dsip_cert_spc_cache.fetch_error for why.
    """
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(GET_CACHED_SQL, {'x5u': x5u, 'max_age_days': max_age_days})
            cached = cur.fetchone()
            if cached is not None:
                return cached['ocn_code'] or None, cached['subject_name'] or ''

    ocn_code = None
    subject_name = ''
    fetch_error = ''
    try:
        ocn_code, subject_name = _fetch_and_extract(x5u)
    except Exception as ex:
        fetch_error = str(ex)[:255]

    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(UPSERT_CACHE_SQL, {
                'x5u': x5u, 'ocn_code': ocn_code or '', 'subject_name': subject_name or '',
                'fetch_error': fetch_error,
            })

    return ocn_code, subject_name


def get_cached_subject_name(x5u):
    """
    Read-only cache lookup, no network fetch -- for callers on a page-render
    path (e.g. the signer drill-down page) that want a best-effort carrier
    name without risking a live HTTPS/ASN.1 round-trip on every request.
    Returns '' if nothing's cached yet (a background enrich.py run will
    populate it -- see backfill_subject_names()).
    """
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT subject_name FROM dsip_cert_spc_cache WHERE x5u = %(x5u)s", {'x5u': x5u})
            row = cur.fetchone()
            return (row['subject_name'] or '') if row else ''


def resolve_spc(x5u, max_age_days=CACHE_MAX_AGE_DAYS):
    """
    Returns the SPC/OCN for this x5u (cached if resolved recently, otherwise
    fetches + parses the cert now). Returns None if the cert has no SPC (e.g.
    it authorizes specific TN ranges instead) or couldn't be fetched/parsed --
    check dsip_cert_spc_cache.fetch_error for why.
    """
    ocn_code, _subject_name = _resolve(x5u, max_age_days)
    return ocn_code


def resolve_subject_name(x5u, max_age_days=CACHE_MAX_AGE_DAYS):
    """Returns the cert's Subject Organization/Common Name (see _extract_subject_name), or ''."""
    _ocn_code, subject_name = _resolve(x5u, max_age_days)
    return subject_name


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('x5u')
    args = parser.parse_args()
    ocn_code, subject_name = _resolve(args.x5u)
    print(f"SPC/OCN: {ocn_code or '(none found)'}")
    print(f"Subject: {subject_name or '(none found)'}")
