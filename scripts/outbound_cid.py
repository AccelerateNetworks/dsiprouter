#!/usr/bin/env python3
"""
Outbound caller-ID sanitization: the data behind route[OUTBOUND_CID_CHECK].

A customer call whose caller ID cannot exist is refused (outbound_cid.action 2)
or logged (1) by Kamailio. Kamailio judges the format and the public numbering
data itself (nanp htable); this script keeps the per-number verdicts it cannot
work out alone, in dsip_cid_routing (htable ocidblk = the invalid ones):

  * Canadian exchanges: the CNAC CO code status file (NANPA's exchange data
    has no Canadian codes). An exchange CNAC lists as Available is unassigned.
  * Routing lookups imported from a number portability / LERG lookup tool
    (CSV export or JSON lines; columns telephone number, SPID, status, service
    provider, OCN, LATA, LATA name, state, rate center, LRN, last modified).

Verdicts (judge()):
  invalid       the public numbering data says the number cannot exist, or the
                lookup has no record at all for its exchange (no OCN, no LATA)
                and the public data does not say the exchange is assigned
  valid         the lookup returned an Active, Pooled or Working record
  unverifiable  the lookup has no record but the exchange is assigned. This is
                what EVERY Canadian number looks like in a US NPAC lookup
                ("Not active", LATA 888), and what a US number that was never
                ported or pooled looks like: never blocked.
Numbers with no lookup yet are allowed by Kamailio and queued here.

Run as root on the router (mysql over the unix socket):
  outbound_cid.py refresh            queue new caller IDs from the last
                                     --minutes of outbound call records, store
                                     public-data verdicts, reload the htables
                                     when the views changed, write metrics
                                     (cron */5)
  outbound_cid.py import FILE...     load routing lookup results (CSV or JSONL)
  outbound_cid.py queue-export       queued numbers, 10 digits, one per line
  outbound_cid.py replay --days 30   which recent customer caller IDs the
                                     current rules would refuse (read only)
  outbound_cid.py check NUMBER...    verdict and data for numbers
  outbound_cid.py allow NUMBER REASON / unallow NUMBER
  outbound_cid.py hiya-export --in FILE --out FILE
                                     reputation redress list: only numbers with
                                     a fresh Active lookup that a customer trunk
                                     used as caller ID; refuses everything else
  outbound_cid.py hiya-validate FILE exit 1 when any number in FILE would be
                                     refused by hiya-export
Metrics: /var/lib/dsiprouter/metrics/outbound_cid.prom (node textfile format).
"""
import argparse
import csv
import io
import json
import os
import re
import socket
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from datetime import datetime, timedelta

# cron's PATH has no /usr/sbin, where kamcmd lives
KAMCMD = shutil.which('kamcmd') or '/usr/sbin/kamcmd'

CNAC_URL = 'https://www.cnac.ca/data/COCodeStatus_ALL.zip'
CNAC_CACHE = os.environ.get('OUTBOUND_CID_CNAC', '/var/lib/dsiprouter/cnac_cocodes.csv')
CNAC_MAX_AGE_S = 86400
CNAC_MIN_ROWS = 20000          # ~46,000 codes in December 2026
METRICS = os.environ.get('OUTBOUND_CID_METRICS', '/var/lib/dsiprouter/metrics/outbound_cid.prom')
STATE = os.environ.get('OUTBOUND_CID_STATE', '/var/lib/dsiprouter/outbound_cid.state')
LOOKUP_SOURCE = os.environ.get('OUTBOUND_CID_LOOKUP_SOURCE', 'routing lookup')
ACTIVE = ('active',)
ASSIGNED = ('active', 'pooled', 'working')
TOLLFREE = {'800', '833', '844', '855', '866', '877', '888'}


# ------------------------------------------------------------------ verdict logic
def normalize(raw):
    """(key, kind) for a caller ID as sent. kind: nanp | short | intl | none.
    Same rules as route[OUTBOUND_CID_CHECK]."""
    raw = raw or ''
    digits = re.sub(r'[^0-9]', '', raw)
    if not digits:
        return '', 'none'
    if raw.startswith('+') and not raw.startswith('+1'):
        return digits, 'intl'
    if re.fullmatch(r'[0-9]{10}', digits):
        return '1' + digits, 'nanp'
    if re.fullmatch(r'1[0-9]{10}', digits):
        return digits, 'nanp'
    if raw.startswith('+1'):
        return digits, 'short'
    if raw.startswith('+') or len(digits) >= 11:
        return digits, 'intl'
    return digits, 'short'


# toll-free area codes in service and reserved for it (8YY): a 976 exchange in them is
# an ordinary toll-free number, not a premium one
TOLLFREE_NPAS = frozenset(['800', '822', '833', '844', '855', '866', '877'] + ['88%d' % d for d in range(10)])


def format_reason(key, kind, nanp):
    """Reason the number cannot exist from its digits and NANPA data, or ''.
    Mirrors route[OUTBOUND_CID_CHECK] exactly (Kamailio applies this inline)."""
    if kind == 'short':
        return 'length'
    if kind != 'nanp':
        return ''
    npa, nxx, line = key[1:4], key[4:7], key[7:]
    if npa[0] in '01' or nxx[0] in '01':
        return 'area code or exchange starts with 0 or 1'
    if npa[1:] == '11' or nxx[1:] == '11':
        return 'N11'
    if npa == '900' or (nxx == '976' and npa not in TOLLFREE_NPAS):
        return 'premium'
    if nxx == '555' and (line.startswith('01') or line == '1212'):
        return '555 fictional or directory'
    if nanp and '000' in nanp:
        if npa not in nanp:
            return 'area code not in service'
        m = nanp[npa]
        if m != '-' and m[int(nxx) - 200] == '0':
            return 'exchange not assigned'
    return ''


def exchange_status(key, nanp, cnac):
    """assigned | unassigned | unknown, from NANPA (US) or CNAC (Canada)."""
    npa, nxx = key[1:4], key[4:7]
    m = (nanp or {}).get(npa)
    if m and m != '-':
        return 'assigned' if m[int(nxx) - 200] == '1' else 'unassigned'
    st = (cnac or {}).get((npa, nxx))
    if st is not None:
        return 'unassigned' if st == 'available' else 'assigned'
    return 'unknown'


def judge(key, kind, nanp, cnac, lookup=None):
    """(verdict, reason, exch_status). verdict: invalid | valid | unverifiable | unknown | intl."""
    if kind in ('intl', 'none'):
        return kind if kind == 'intl' else 'unknown', '', ''
    why = format_reason(key, kind, nanp)
    if why:
        return 'invalid', why, ''
    exch = exchange_status(key, nanp, cnac)
    if exch == 'unassigned' and key[1:4] not in TOLLFREE:
        return 'invalid', 'exchange not assigned', exch
    if lookup is None:
        return 'unknown', '', exch
    status = (lookup.get('status') or '').strip().lower()
    rc = (lookup.get('rate_center') or '').strip().lower()
    if status in ASSIGNED:
        return 'valid', '', exch
    if 'directory assistance' in rc:
        return 'invalid', '555 directory', exch
    if status == 'not active' and not (lookup.get('ocn') or '').strip() and not (lookup.get('lata') or '').strip():
        if exch == 'assigned':
            return 'unverifiable', 'no routing record, exchange assigned', exch
        return 'invalid', 'no routing record for the exchange', exch
    if status == 'not active':
        return 'unverifiable', 'no portability record', exch
    return 'unverifiable', ('status ' + status)[:64], exch


# ------------------------------------------------------------------ data sources
def mysql(sql, db='kamailio'):
    res = subprocess.run(['mysql', '-N', '-B', '--raw', db], input=sql, text=True, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError('mysql: ' + res.stderr.strip()[:300])
    return [l.split('\t') for l in res.stdout.splitlines() if l]


def q(value):
    return "'" + str(value).replace('\\', '\\\\').replace("'", "\\'").replace('\0', '') + "'"


def load_nanp():
    return {r[0]: r[1] for r in mysql('SELECT npa, nxxmap FROM dsip_nanp_npa;')}


def parse_cnac(text):
    out, npas = {}, set()
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 3 or not (row[0].isdigit() and len(row[0]) == 3 and row[1].isdigit()):
            continue
        out[(row[0], row[1])] = row[2].strip().lower()
        npas.add(row[0])
    out['_npas'] = npas
    return out


def load_cnac(refresh=True):
    """CNAC CO code status, cached on disk; a failed or short download keeps the old file."""
    fresh = os.path.exists(CNAC_CACHE) and time.time() - os.path.getmtime(CNAC_CACHE) < CNAC_MAX_AGE_S
    if refresh and not fresh:
        try:
            req = urllib.request.Request(CNAC_URL, headers={'User-Agent': 'Mozilla/5.0 (outbound-cid)'})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read()
            zf = zipfile.ZipFile(io.BytesIO(data))
            name = next(n for n in zf.namelist() if n.lower().endswith('.csv'))
            text = zf.read(name).decode('latin-1')
            if len(parse_cnac(text)) - 1 >= CNAC_MIN_ROWS:
                fd, tmp = tempfile.mkstemp(dir=os.path.dirname(CNAC_CACHE) or '.')
                with os.fdopen(fd, 'w') as f:
                    f.write(text)
                os.chmod(tmp, 0o644)
                os.replace(tmp, CNAC_CACHE)
            else:
                print('outbound_cid: CNAC file too short, keeping the previous copy', file=sys.stderr)
        except Exception as ex:
            print(f'outbound_cid: CNAC download failed, keeping the previous copy: {ex}', file=sys.stderr)
    if not os.path.exists(CNAC_CACHE):
        return {}
    with open(CNAC_CACHE, encoding='latin-1') as f:
        return parse_cnac(f.read())


def cached(keys):
    """{tn: row dict} from dsip_cid_routing."""
    out = {}
    keys = sorted(set(keys))
    cols = ['tn', 'status', 'spid', 'sp_name', 'ocn', 'lata', 'lata_name', 'state', 'rate_center', 'lrn',
            'last_modified', 'exch_status', 'verdict', 'reason', 'source', 'looked_up_at']
    for i in range(0, len(keys), 500):
        part = keys[i:i + 500]
        if not part:
            continue
        for r in mysql(f"SELECT {','.join(cols)} FROM dsip_cid_routing WHERE tn IN ({','.join(q(k) for k in part)});"):
            out[r[0]] = dict(zip(cols, r))
    return out


def allowed():
    return {r[0]: r[1] for r in mysql('SELECT tn, reason FROM dsip_outbound_cid_allow_h;')}


# ------------------------------------------------------------------ commands
def upsert_verdict(key, verdict, reason, exch, lookup=None, source='numbering'):
    lk = lookup or {}
    fields = {k: (lk.get(k) or '')[:96] for k in ('status', 'spid', 'sp_name', 'ocn', 'lata', 'lata_name',
                                                    'state', 'rate_center', 'lrn', 'last_modified')}
    looked = "NOW()" if lookup is not None else 'NULL'
    cols = ['tn'] + list(fields) + ['exch_status', 'verdict', 'reason', 'source', 'looked_up_at']
    vals = [q(key)] + [q(v) for v in fields.values()] + [q(exch), q(verdict), q(reason[:64]), q(source), looked]
    upd = ','.join(f'{c}=VALUES({c})' for c in cols[1:])
    if lookup is None:
        # public data only: never overwrite what a lookup stored
        upd = 'exch_status=VALUES(exch_status), verdict=IF(looked_up_at IS NULL, VALUES(verdict), verdict), ' \
              'reason=IF(looked_up_at IS NULL, VALUES(reason), reason)'
    return f"INSERT INTO dsip_cid_routing ({','.join(cols)}) VALUES ({','.join(vals)}) ON DUPLICATE KEY UPDATE {upd};"


def recent_callers(minutes, node, days=None):
    """[(gwgroupid, src_username, calls, answered, first, last)] of outbound calls on this node."""
    span = f'INTERVAL {int(days)} DAY' if days else f'INTERVAL {int(minutes)} MINUTE'
    sql = ("SET STATEMENT max_statement_time=120 FOR "
           "SELECT src_gwgroupid, src_username, COUNT(*), SUM(sip_code='200'), MIN(call_start_time), "
           "MAX(call_start_time) FROM cdrs FORCE INDEX (dsip_node_start) "
           f"WHERE dsip_node={q(node)} AND call_start_time >= NOW() - {span} AND calltype='outbound' "
           "AND dst_username NOT REGEXP '^[+]?1?(911|933)$' AND dst_username NOT REGEXP '^[2-9]11$' "
           "GROUP BY 1, 2;")
    return [(r[0], r[1], int(r[2]), int(r[3] or 0), r[4], r[5]) for r in mysql(sql)]


def view_sums():
    out = {}
    for view in ('dsip_outbound_cid_block_h', 'dsip_outbound_cid_allow_h'):
        r = mysql(f"SELECT COUNT(*), COALESCE(BIT_XOR(CRC32(CONCAT(tn, '|', reason))), 0) FROM {view};")
        out[view] = f'{r[0][0]}:{r[0][1]}'
    return out


def reload_if_changed():
    now = view_sums()
    try:
        with open(STATE) as f:
            old = json.load(f)
    except (OSError, ValueError):
        old = {}
    changed = []
    for view, ht in (('dsip_outbound_cid_block_h', 'ocidblk'), ('dsip_outbound_cid_allow_h', 'ocidallow')):
        if old.get(view) != now[view]:
            res = subprocess.run([KAMCMD, 'htable.reload', ht], capture_output=True, text=True)
            if res.returncode == 0 and 'error' not in (res.stdout + res.stderr).lower():
                changed.append(ht)
            else:
                now[view] = old.get(view, '')     # try again next run
    with open(STATE, 'w') as f:
        json.dump(now, f)
    return changed


def cmd_refresh(args):
    nanp = load_nanp()
    cnac = load_cnac()
    rows = recent_callers(args.minutes, args.node)
    by_key = {}
    for gw, raw, calls, _ans, first, last in rows:
        key, kind = normalize(raw)
        if kind != 'nanp' and kind != 'short':
            continue
        e = by_key.setdefault(key, {'kind': kind, 'gw': gw, 'calls': 0, 'first': first, 'last': last})
        e['calls'] += calls
        e['first'] = min(e['first'], first)
        e['last'] = max(e['last'], last)
    have = cached([k for k, e in by_key.items() if e['kind'] == 'nanp'])
    stmts, queued, invalid = [], 0, 0
    for key, e in by_key.items():
        if e['kind'] != 'nanp':
            continue              # Kamailio judges short ones inline; nothing to look up
        verdict, reason, exch = judge(key, 'nanp', nanp, cnac)
        if verdict == 'invalid':
            invalid += 1
            if have.get(key, {}).get('verdict') != 'invalid':
                stmts.append(upsert_verdict(key, verdict, reason, exch))
        elif key not in have or not have[key].get('looked_up_at') or have[key]['looked_up_at'] == 'NULL':
            queued += 1
            stmts.append("INSERT INTO dsip_cid_lookup_queue (tn, gwgroupid, calls, first_seen, last_seen) VALUES "
                         f"({q(key)}, {q(e['gw'])}, {e['calls']}, {q(e['first'])}, {q(e['last'])}) "
                         "ON DUPLICATE KEY UPDATE calls=calls+VALUES(calls), last_seen=GREATEST(last_seen, VALUES(last_seen));")
    # re-judge stored public-data verdicts against today's data (exchanges get assigned)
    for r in mysql("SELECT tn FROM dsip_cid_routing WHERE verdict='invalid' AND looked_up_at IS NULL;"):
        v, reason, exch = judge(r[0], 'nanp', nanp, cnac)
        if v != 'invalid':
            stmts.append(f"DELETE FROM dsip_cid_routing WHERE tn={q(r[0])} AND looked_up_at IS NULL;")
    for i in range(0, len(stmts), 200):
        mysql('\n'.join(stmts[i:i + 200]))
    changed = reload_if_changed()
    write_metrics()
    print(f'outbound_cid: {len(by_key)} caller IDs in the last {args.minutes} min, {invalid} invalid, '
          f'{queued} queued for lookup' + (f', reloaded {",".join(changed)}' if changed else ''))
    return 0


LOOKUP_KEYS = ['tn', 'spid', 'status', 'sp_name', 'ocn', 'region', 'lata', 'lata_name', 'state',
               'rate_center', 'lrn', 'last_modified']


def read_lookup_file(path):
    """Rows (dicts with LOOKUP_KEYS) from a JSONL file or the lookup tool's CSV export."""
    out = []
    with open(path, encoding='utf-8-sig', errors='replace') as f:
        text = f.read()
    if text.lstrip().startswith('{'):
        for line in text.splitlines():
            if line.strip():
                out.append(json.loads(line))
        return out
    rdr = csv.reader(io.StringIO(text))
    header = None
    for row in rdr:
        if not row:
            continue
        if header is None and any('telephone' in c.lower() for c in row):
            header = [c.strip().lower() for c in row]
            continue
        if header:
            d = {}
            for name, val in zip(header, row):
                if 'telephone' in name:
                    d['tn'] = val
                elif 'spid' in name:
                    d['spid'] = val
                elif name == 'status':
                    d['status'] = val
                elif 'service provider' in name:
                    d['sp_name'] = val
                elif name == 'ocn':
                    d['ocn'] = val
                elif name == 'region':
                    d['region'] = val
                elif name == 'lata':
                    d['lata'] = val
                elif 'lata name' in name:
                    d['lata_name'] = val
                elif name == 'state':
                    d['state'] = val
                elif 'rate center' in name:
                    d['rate_center'] = val
                elif name == 'lrn':
                    d['lrn'] = val
                elif 'modified' in name:
                    d['last_modified'] = val
        else:
            out.append(dict(zip(LOOKUP_KEYS, row)))
            continue
        out.append(d)
    return out


def cmd_import(args):
    nanp = load_nanp()
    cnac = load_cnac()
    stmts, counts = [], {}
    for path in args.files:
        for lk in read_lookup_file(path):
            key, kind = normalize(lk.get('tn', ''))
            if kind != 'nanp':
                continue
            lk = {k: (str(v).strip() if v is not None else '') for k, v in lk.items()}
            verdict, reason, exch = judge(key, kind, nanp, cnac, lk)
            counts[verdict] = counts.get(verdict, 0) + 1
            stmts.append(upsert_verdict(key, verdict, reason, exch, lk, args.source))
            stmts.append(f'DELETE FROM dsip_cid_lookup_queue WHERE tn={q(key)};')
    for i in range(0, len(stmts), 400):
        mysql('\n'.join(stmts[i:i + 400]))
    changed = reload_if_changed()
    print('outbound_cid import: ' + ', '.join(f'{k} {v}' for k, v in sorted(counts.items()))
          + (f'; reloaded {",".join(changed)}' if changed else ''))
    return 0


def cmd_queue_export(args):
    for r in mysql(f'SELECT tn FROM dsip_cid_lookup_queue ORDER BY last_seen DESC LIMIT {int(args.limit)};'):
        print(r[0][1:])
    return 0


def cmd_replay(args):
    """Offline proof: which caller IDs of the last --days would the current rules refuse?"""
    nanp = load_nanp()
    cnac = load_cnac(refresh=False)
    allow = allowed()
    rows = recent_callers(0, args.node, days=args.days)
    keys = [normalize(r[1])[0] for r in rows if normalize(r[1])[1] == 'nanp']
    have = cached(keys)
    hits = {}
    for gw, raw, calls, ans, first, last in rows:
        key, kind = normalize(raw)
        why = format_reason(key, kind, nanp)
        if not why and kind == 'nanp' and have.get(key, {}).get('verdict') == 'invalid':
            why = have[key]['reason']
        if not why:
            continue
        h = hits.setdefault((gw, key), {'raw': set(), 'calls': 0, 'ans': 0, 'first': first, 'last': last,
                                        'why': why, 'allow': key in allow})
        h['raw'].add(raw)
        h['calls'] += calls
        h['ans'] += ans
        h['first'] = min(h['first'], first)
        h['last'] = max(h['last'], last)
    w = csv.writer(sys.stdout, delimiter='\t')
    w.writerow(['gwgroupid', 'caller_id', 'as_sent', 'reason', 'calls', 'answered', 'first', 'last', 'allowlisted'])
    for (gw, key), h in sorted(hits.items(), key=lambda x: (x[0][0], -x[1]['calls'])):
        w.writerow([gw, key, ','.join(sorted(h['raw']))[:60], h['why'], h['calls'], h['ans'], h['first'],
                    h['last'], 'yes' if h['allow'] else 'no'])
    blocked = [h for h in hits.values() if not h['allow']]
    print(f'# {len(rows)} caller-ID/trunk pairs in {args.days} days; would refuse {len(blocked)} '
          f'({sum(h["calls"] for h in blocked)} calls, {sum(h["ans"] for h in blocked)} answered)',
          file=sys.stderr)
    return 0


def cmd_check(args):
    nanp = load_nanp()
    cnac = load_cnac(refresh=False)
    allow = allowed()
    keys = [normalize(n) for n in args.numbers]
    have = cached([k for k, kind in keys if kind == 'nanp'])
    for (key, kind), raw in zip(keys, args.numbers):
        row = have.get(key)
        verdict, reason, exch = judge(key, kind, nanp, cnac,
                                      row if row and row.get('looked_up_at') not in (None, '', 'NULL') else None)
        print(json.dumps({'input': raw, 'tn': key, 'kind': kind, 'verdict': verdict, 'reason': reason,
                          'exchange': exch, 'allowlisted': key in allow, 'cached': row}, default=str))
    return 0


def cmd_allow(args):
    key, kind = normalize(args.number)
    mysql(f"INSERT INTO dsip_outbound_cid_allow (tn, reason) VALUES ({q(key)}, {q(args.reason)}) "
          "ON DUPLICATE KEY UPDATE reason=VALUES(reason);")
    print('reloaded ' + ','.join(reload_if_changed()))
    return 0


def cmd_unallow(args):
    key, kind = normalize(args.number)
    mysql(f'DELETE FROM dsip_outbound_cid_allow WHERE tn={q(key)};')
    print('reloaded ' + ','.join(reload_if_changed()))
    return 0


# ------------------------------------------------------------------ reputation redress list
def read_numbers(path):
    out = []
    with open(path, encoding='utf-8-sig', errors='replace') as f:
        for line in f:
            cell = line.split(',')[0].strip()
            if cell:
                out.append(cell)
    return out


def hiya_screen(numbers, max_age_days, customer_days, node, allow_pooled=False):
    """[(input, tn10, ok, why)] for each number. ok only for a number whose routing lookup
    is Active (Pooled too with allow_pooled), looked up within max_age_days, valid by the
    public data, and used as caller ID by a customer trunk in the last customer_days days
    (or on the allow list)."""
    nanp = load_nanp()
    cnac = load_cnac(refresh=False)
    allow = allowed()
    norm = [normalize(n) for n in numbers]
    have = cached([k for k, kind in norm if kind == 'nanp'])
    used = {}
    for gw, raw, calls, _ans, _f, last in recent_callers(0, node, days=customer_days):
        key, kind = normalize(raw)
        if kind == 'nanp' and gw:
            used.setdefault(key, set()).add(gw)
    cutoff = datetime.now() - timedelta(days=max_age_days)
    ok_status = ('active', 'pooled') if allow_pooled else ACTIVE
    out = []
    for raw, (key, kind) in zip(numbers, norm):
        why = ''
        row = have.get(key)
        if kind != 'nanp':
            why = 'not a 10-digit NANP number'
        elif format_reason(key, kind, nanp):
            why = 'invalid: ' + format_reason(key, kind, nanp)
        elif not row or row.get('looked_up_at') in (None, '', 'NULL'):
            why = 'no routing lookup'
        else:
            verdict, reason, _exch = judge(key, kind, nanp, cnac, row)
            looked = datetime.strptime(row['looked_up_at'], '%Y-%m-%d %H:%M:%S')
            if verdict != 'valid':
                why = f'{verdict}: {reason or row.get("status")}'
            elif (row.get('status') or '').lower() not in ok_status:
                why = f'status {row.get("status")} is not Active'
            elif looked < cutoff:
                why = f'routing lookup older than {max_age_days} days ({row["looked_up_at"]})'
            elif key not in used and key not in allow:
                why = f'not used as caller ID by a customer trunk in {customer_days} days'
        out.append((raw, key[1:] if kind == 'nanp' else raw, not why, why))
    return out


def cmd_hiya_export(args):
    numbers = read_numbers(args.infile)
    res = hiya_screen(numbers, args.max_age_days, args.customer_days, args.node, args.allow_pooled)
    seen, keep = set(), []
    for raw, tn, ok, why in res:
        if ok and tn not in seen:
            seen.add(tn)
            keep.append(tn)
    with open(args.out, 'w') as f:
        for tn in keep:
            f.write(tn + '\n')
    if args.report:
        with open(args.report, 'w', newline='') as f:
            w = csv.writer(f)
            w.writerow(['input', 'number', 'included', 'reason_excluded'])
            for raw, tn, ok, why in res:
                w.writerow([raw, tn, 'yes' if ok else 'no', why])
    refused = sum(1 for r in res if not r[2])
    print(f'hiya-export: {len(keep)} numbers written to {args.out}; {refused} refused')
    return 0


def cmd_hiya_validate(args):
    numbers = read_numbers(args.file)
    res = hiya_screen(numbers, args.max_age_days, args.customer_days, args.node, args.allow_pooled)
    bad = [r for r in res if not r[2]]
    for raw, tn, ok, why in bad:
        print(f'REFUSED {raw}: {why}')
    print(f'hiya-validate: {len(res) - len(bad)} confirmed, {len(bad)} refused')
    return 1 if bad else 0


# ------------------------------------------------------------------ metrics
def kamcmd_action():
    res = subprocess.run([KAMCMD, 'cfg.get', 'outbound_cid', 'action'], capture_output=True, text=True)
    try:
        return int(res.stdout.strip())
    except ValueError:
        return -1


def write_metrics():
    lines = []

    def metric(name, help_, typ, samples):
        lines.append(f'# HELP {name} {help_}')
        lines.append(f'# TYPE {name} {typ}')
        for labels, value in samples:
            lab = ','.join(f'{k}="{v}"' for k, v in labels.items())
            lines.append(f'{name}{{{lab}}} {value}' if lab else f'{name} {value}')

    for window, minutes in (('15m', 15), ('24h', 1440)):
        rows = mysql("SELECT action, dest_kind, COUNT(*) FROM dsip_call_decision FORCE INDEX (idx_event_time) "
                     f"WHERE event_time >= NOW() - INTERVAL {minutes} MINUTE AND kind='ocid' GROUP BY 1, 2;")
        samples = [({'action': r[0] or 'none', 'gwgroupid': r[1] or 'none'}, int(r[2])) for r in rows]
        for act in ('603', 'log', 'allowlisted'):
            if not any(s[0]['action'] == act for s in samples):
                samples.append(({'action': act, 'gwgroupid': 'none'}, 0))
        metric(f'callpipe_outbound_cid_events_{window}',
               f'Customer calls with an invalid caller ID in the last {window}, by action (603 refused, log '
               'would-refuse, allowlisted) and source gwgroup', 'gauge', samples)
    metric('callpipe_outbound_cid_action', 'outbound_cid.action in the running Kamailio (0 off, 1 log, 2 refuse, '
           '-1 unreadable)', 'gauge', [({}, kamcmd_action())])
    rows = mysql('SELECT verdict, COUNT(*) FROM dsip_cid_routing GROUP BY 1;')
    metric('callpipe_outbound_cid_cache_numbers', 'Caller IDs with a stored verdict', 'gauge',
           [({'verdict': r[0]}, int(r[1])) for r in rows] or [({'verdict': 'none'}, 0)])
    rows = mysql('SELECT COUNT(*) FROM dsip_cid_lookup_queue;')
    metric('callpipe_outbound_cid_queue_numbers', 'Caller IDs waiting for a routing lookup', 'gauge',
           [({}, int(rows[0][0]))])
    metric('callpipe_outbound_cid_refresh_timestamp_seconds', 'Last successful refresh', 'gauge',
           [({}, int(time.time()))])
    os.makedirs(os.path.dirname(METRICS), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(METRICS))
    with os.fdopen(fd, 'w') as f:
        f.write('\n'.join(lines) + '\n')
    os.chmod(tmp, 0o644)
    os.replace(tmp, METRICS)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--node', default=socket.gethostname().split('.')[0],
                    help='cdrs.dsip_node of this host (default: short host name)')
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('refresh')
    p.add_argument('--minutes', type=int, default=15)
    p.set_defaults(fn=cmd_refresh)
    p = sub.add_parser('import')
    p.add_argument('files', nargs='+')
    p.add_argument('--source', default=LOOKUP_SOURCE)
    p.set_defaults(fn=cmd_import)
    p = sub.add_parser('queue-export')
    p.add_argument('--limit', type=int, default=1000)
    p.set_defaults(fn=cmd_queue_export)
    p = sub.add_parser('replay')
    p.add_argument('--days', type=int, default=30)
    p.set_defaults(fn=cmd_replay)
    p = sub.add_parser('check')
    p.add_argument('numbers', nargs='+')
    p.set_defaults(fn=cmd_check)
    p = sub.add_parser('allow')
    p.add_argument('number')
    p.add_argument('reason')
    p.set_defaults(fn=cmd_allow)
    p = sub.add_parser('unallow')
    p.add_argument('number')
    p.set_defaults(fn=cmd_unallow)
    for name, fn in (('hiya-export', cmd_hiya_export), ('hiya-validate', cmd_hiya_validate)):
        p = sub.add_parser(name)
        if name == 'hiya-export':
            p.add_argument('--in', dest='infile', required=True)
            p.add_argument('--out', required=True)
            p.add_argument('--report')
        else:
            p.add_argument('file')
        p.add_argument('--max-age-days', type=int, default=14)
        p.add_argument('--customer-days', type=int, default=30)
        p.add_argument('--allow-pooled', action='store_true',
                       help='also accept Pooled (assigned block, never ported) records')
        p.set_defaults(fn=fn)
    p = sub.add_parser('metrics')
    p.set_defaults(fn=lambda a: write_metrics() or 0)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == '__main__':
    sys.exit(main())
