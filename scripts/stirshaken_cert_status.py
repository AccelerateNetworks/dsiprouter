#!/usr/bin/env python3
"""
Judge the STIR/SHAKEN signing certificates callers present, so Kamailio can
refuse calls signed with a bad one.

For every certificate in Kamailio's cache (kept warm by
stirshaken_cert_cache.py, one file per x5u URL) this decides a state:

  ok                current, chains to a trusted STI-CA root, not revoked or banned
  bad:revoked       its serial number is on the STI-PA certificate revocation
                    list (how a provider the FCC removes loses its certificates)
  bad:fcc_banned    its subject or SPC matches an enforced row of
                    dsip_fcc_banned (providers removed from the Robocall
                    Mitigation Database by FCC order)
  bad:expired       expired for more than 24 hours
  expiring          expired within the last 24 hours, or not yet valid: the
                    cache may simply not have the replacement yet
  ca_revoked        the certificate is fine but a CA above it is on the revocation
                    list: reported, not refused (one CA can cover much traffic)
  untrusted         does not chain to a root in the STI-CA directory. NOT bad:
                    Canadian carriers sign under their own governance authority,
                    whose roots are not on the US list; such a call is
                    unverifiable, not fraudulent.

Kamailio refuses only the bad:* states. The rest are information: "ok" lets it
tell a wrong signature from a certificate it could not get.

and writes it to dsip_stir_cert_status, which Kamailio loads as the stircert
htable (key = x5u). The revocation list is downloaded here (hourly), not by
Kamailio: it is an indirect CRL, and handing OpenSSL a stale or unmatched CRL
fails every verification. When the download fails the last list is kept, so a
network problem never changes a verdict.

A URL with no cached certificate gets no row: Kamailio then knows nothing
about it and only its own verification applies.

Also prints, once a day, filers that dropped out of the FCC database
(fcc_rmd_cache rows the nightly sync no longer sees) whose name matches a
certificate subject: candidates for dsip_fcc_banned, for a person to decide
(a merger looks the same as a ban).

Run as root every 10 minutes, after the cache job:
  */10 * * * *  nice -n 19 /usr/bin/python3 /opt/dsiprouter/scripts/stirshaken_cert_status.py
"""
import argparse
import collections
import datetime
import glob
import importlib.util
import os
import re
import subprocess
import sys
import time
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE_DIR = os.environ.get('STIRSHAKEN_CACHE_DIR', '/var/cache/kamailio/stirshaken')
CA_DIR = os.environ.get('STIRSHAKEN_CA_DIR', '/etc/dsiprouter/certs/sti-ca')
CRL_URL = os.environ.get('STIRSHAKEN_CRL_URL', 'https://authenticate-api.iconectiv.com/download/v1/crl')
CRL_STATE = os.environ.get('STIRSHAKEN_CRL_STATE', '/var/lib/dsiprouter/stipa.crl')
CRL_REFRESH_S = 3600
CRL_STALE_S = 48 * 3600
LOOKBACK_DAYS = 30
# A carrier that replaces its certificate at the same URL can leave the old copy in
# our cache for a while; the cache job retries every 10 minutes once a file is 12 h
# old and only ever stores an unexpired certificate, so a copy still expired a day
# later means the URL no longer serves a valid one.
EXPIRED_GRACE = datetime.timedelta(hours=24)
PEM_RE = re.compile(rb'-----BEGIN CERTIFICATE-----\r?\n.+?-----END CERTIFICATE-----', re.S)
TNAUTH_OID = '1.3.6.1.5.5.7.1.26'
SUFFIXES = re.compile(r'\b(inc|llc|ltd|llp|lp|corp|corporation|co|company|incorporated|limited|the|dba)\b')


def _cache_name():
    spec = importlib.util.spec_from_file_location('stirshaken_cert_cache', os.path.join(HERE, 'stirshaken_cert_cache.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.cache_name


def norm_name(name):
    """Company name reduced for matching: lower case, no suffixes or punctuation."""
    name = SUFFIXES.sub('', (name or '').lower())
    return re.sub(r'[^a-z0-9]', '', name)


def serial_hex(n):
    return format(n, 'x')


def mysql(sql):
    res = subprocess.run(['mysql', '-N', '-B', 'kamailio'], input=sql, text=True, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError('mysql: ' + res.stderr.strip()[:300])
    return [l.split('\t') for l in res.stdout.splitlines() if l]


def sql_str(v):
    return "'" + str(v).replace('\\', '\\\\').replace("'", "\\'").replace('\n', ' ').replace('\r', ' ') + "'"


# ----------------------------------------------------------------- revocation
def load_crl(data):
    return x509.load_pem_x509_crl(data) if b'BEGIN X509 CRL' in data else x509.load_der_x509_crl(data)


def crl_entries(crl):
    """[(serial_hex, issuer_or_'', revoked_at)] ; an indirect CRL names the
    certificate issuer per entry and it stays in force for the entries after it."""
    out, issuer = [], ''
    for rc in crl:
        try:
            ext = rc.extensions.get_extension_for_class(x509.CertificateIssuer)
            names = [n.value.rfc4514_string() for n in ext.value if isinstance(n, x509.DirectoryName)]
            if names:
                issuer = names[0]
        except x509.ExtensionNotFound:
            pass
        when = getattr(rc, 'revocation_date_utc', None) or rc.revocation_date
        out.append((serial_hex(rc.serial_number), issuer, when))
    return out


def refresh_crl(now, fetch=None):
    """Download the CRL when the saved copy is over an hour old. Returns
    (entries or None, age_seconds_of_saved_copy)."""
    age = now - os.path.getmtime(CRL_STATE) if os.path.exists(CRL_STATE) else None
    if age is None or age > CRL_REFRESH_S:
        try:
            if fetch is None:
                req = urllib.request.Request(CRL_URL, headers={'User-Agent': 'stirshaken-cert-status'})
                data = urllib.request.urlopen(req, timeout=30).read(4 * 1024 * 1024)
            else:
                data = fetch()
            load_crl(data)                      # must parse before it replaces the saved copy
            os.makedirs(os.path.dirname(CRL_STATE), exist_ok=True)
            with open(CRL_STATE + '.tmp', 'wb') as f:
                f.write(data)
            os.replace(CRL_STATE + '.tmp', CRL_STATE)
            age = 0
        except Exception as ex:
            print(f'cert_status: CRL download failed, keeping the saved list: {ex}', file=sys.stderr)
    if not os.path.exists(CRL_STATE):
        return None, None
    with open(CRL_STATE, 'rb') as f:
        return crl_entries(load_crl(f.read())), age


# --------------------------------------------------------------- certificates
def read_chain(path):
    with open(path, 'rb') as f:
        return [x509.load_pem_x509_certificate(p) for p in PEM_RE.findall(f.read())]


def spc_of(cert):
    """The SPC (OCN) in the TNAuthList extension, or ''. The extension is a small
    DER structure; the SPC is its only IA5String."""
    for ext in cert.extensions:
        if ext.oid.dotted_string == TNAUTH_OID:
            m = re.search(rb'\x16([\x01-\x10])([0-9A-Za-z]{1,16})', ext.value.value)
            if m and len(m.group(2)) >= m.group(1)[0]:
                return m.group(2)[:m.group(1)[0]].decode()
    return ''


def subject_names(cert):
    return [a.value for a in cert.subject
            if a.oid in (x509.NameOID.ORGANIZATION_NAME, x509.NameOID.COMMON_NAME)]


def chain_trusted(path, ca_dir=CA_DIR):
    """openssl verify of the leaf against the STI-CA roots, with the rest of the
    file as intermediates: the same check Kamailio's stirshaken module makes."""
    with open(path, 'rb') as f:
        pems = PEM_RE.findall(f.read())
    if not pems:
        return False
    leaf = subprocess.run(['openssl', 'x509'], input=pems[0], capture_output=True).stdout
    args = ['openssl', 'verify', '-CApath', ca_dir]
    inter = b'\n'.join(pems[1:])
    tmp = os.path.join('/run', 'stir_chain_%d.pem' % os.getpid())
    if inter:
        with open(tmp, 'wb') as f:
            f.write(inter)
        args += ['-untrusted', tmp]
    try:
        res = subprocess.run(args, input=leaf, capture_output=True, timeout=20)
        return res.returncode == 0
    finally:
        if inter:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def judge(cert, trusted, revoked, banned_names, banned_spcs, now, chain=()):
    """state for one signing certificate. revoked: {(serial, issuer)} with
    issuer '' meaning any; banned_*: normalised names / SPCs."""
    serial = serial_hex(cert.serial_number)
    issuer = cert.issuer.rfc4514_string()
    if (serial, issuer) in revoked or (serial, '') in revoked or \
            any(s == serial and norm_name(i) == norm_name(issuer) for s, i in revoked if i):
        return 'bad:revoked'
    not_after = getattr(cert, 'not_valid_after_utc', None) or cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    not_before = getattr(cert, 'not_valid_before_utc', None) or cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    spc = spc_of(cert)
    if (spc and spc.upper() in banned_spcs) or any(norm_name(n) in banned_names for n in subject_names(cert)):
        return 'bad:fcc_banned'
    if now > not_after + EXPIRED_GRACE:
        return 'bad:expired'
    if not (not_before <= now <= not_after):
        return 'expiring'
    if not trusted:
        return 'untrusted'
    # A revoked issuing CA takes every certificate under it with it, possibly a
    # large share of traffic at once: reported for a person to decide, not refused.
    for ca in chain:
        s, i = serial_hex(ca.serial_number), ca.issuer.rfc4514_string()
        if (s, i) in revoked or (s, '') in revoked:
            return 'ca_revoked'
    return 'ok'


def recent_urls():
    rows = mysql("SELECT x5u FROM dsip_shaken_log WHERE created > NOW() - INTERVAL %d DAY "
                 "AND x5u LIKE 'https://%%' GROUP BY x5u;" % LOOKBACK_DAYS)
    return [r[0] for r in rows]


def dropout_candidates(subject_norms):
    rows = mysql("SELECT rmd_number, business_name FROM fcc_rmd_cache WHERE synced_at < NOW() - INTERVAL 3 DAY;")
    known = {r[0] for r in mysql("SELECT rmd_number FROM dsip_fcc_banned;")}
    return [(n, b) for n, b in rows if n not in known and norm_name(b) in subject_norms]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--dry-run', action='store_true', help='print the states, write nothing')
    ap.add_argument('--dropouts', action='store_true', help='also list FCC database drop-outs matching a certificate')
    args = ap.parse_args()
    now_s = time.time()
    now = datetime.datetime.now(datetime.timezone.utc)
    cache_name = _cache_name()

    entries, crl_age = refresh_crl(now_s)
    if entries is None:
        print('cert_status: no revocation list yet; judging without it', file=sys.stderr)
        entries = []
    elif crl_age is not None and crl_age > CRL_STALE_S:
        print(f'cert_status: WARNING revocation list is {int(crl_age / 3600)} h old', file=sys.stderr)
    revoked = {(s, i) for s, i, _ in entries}

    banned = mysql("SELECT business_name, spc FROM dsip_fcc_banned WHERE enforce = 1;")
    banned_names = {norm_name(b) for b, _ in banned if norm_name(b)}
    banned_spcs = {s.upper() for _, s in banned if s}

    states, subject_norms = {}, set()
    for url in recent_urls():
        path = os.path.join(CACHE_DIR, cache_name(url))
        if not os.path.exists(path):
            continue
        try:
            chain = read_chain(path)
            cert = chain[0]
        except Exception:
            continue
        subject_norms.update(norm_name(n) for n in subject_names(cert))
        state = judge(cert, chain_trusted(path), revoked, banned_names, banned_spcs, now, chain[1:])
        not_after = getattr(cert, 'not_valid_after_utc', None) or cert.not_valid_after
        states[url] = (state, serial_hex(cert.serial_number), cert.issuer.rfc4514_string()[:255],
                       '; '.join(subject_names(cert))[:255], spc_of(cert), not_after.strftime('%Y-%m-%d %H:%M:%S'))

    bad = {u: s for u, s in states.items() if s[0].startswith('bad:')}
    if args.dry_run:
        other = collections.Counter(s[0] for s in states.values())
        print(f'cert_status: {len(states)} certificates {dict(other)}, {len(revoked)} revoked serials on the list')
        for u, s in states.items():
            if s[0] != 'ok':
                print(f'  {s[0]}  {s[3]}  {u}')
    else:
        old = {r[0]: r[1] for r in mysql("SELECT x5u, state FROM dsip_stir_cert_status;")}
        stmts = ['START TRANSACTION;']
        if entries:
            for s, i, at in entries:
                stmts.append("INSERT INTO dsip_stir_crl (serial, issuer, revoked_at) VALUES (%s, %s, %s) "
                             "ON DUPLICATE KEY UPDATE last_seen = NOW();"
                             % (sql_str(s), sql_str(i[:255]), sql_str(at.strftime('%Y-%m-%d %H:%M:%S'))))
            stmts.append("DELETE FROM dsip_stir_crl WHERE last_seen < NOW() - INTERVAL 7 DAY;")
        for u, s in states.items():
            stmts.append("INSERT INTO dsip_stir_cert_status (x5u, state, serial, issuer, subject, spc, not_after, checked_at) "
                         "VALUES (%s, %s, %s, %s, %s, %s, %s, NOW()) ON DUPLICATE KEY UPDATE state = VALUES(state), "
                         "serial = VALUES(serial), issuer = VALUES(issuer), subject = VALUES(subject), spc = VALUES(spc), "
                         "not_after = VALUES(not_after), checked_at = NOW();" % tuple(sql_str(x) for x in (u[:512],) + s))
        stmts.append("DELETE FROM dsip_stir_cert_status WHERE checked_at < NOW() - INTERVAL %d DAY;" % (LOOKBACK_DAYS + 5))
        stmts.append('COMMIT;')
        mysql('\n'.join(stmts) + '\n')
        changed = {u for u, s in states.items() if old.get(u) != s[0]}
        if changed:
            subprocess.run(['kamcmd', 'htable.reload', 'stircert'], capture_output=True)
        newly_bad = [u for u in changed if states[u][0].startswith('bad:') or states[u][0] == 'ca_revoked']
        for u in newly_bad:
            print(f'cert_status: {states[u][0]} {states[u][3]} {u}')
        print(f'cert_status: {len(states)} certificates, {len(bad)} bad, {len(changed)} changed, '
              f'{len(revoked)} revoked serials on the list')

    if args.dropouts:
        for n, b in dropout_candidates(subject_norms):
            print(f'cert_status: FCC database drop-out matching a certificate subject (review): {n} {b}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
