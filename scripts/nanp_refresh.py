#!/usr/bin/env python3
"""
Refresh the table Kamailio uses to reject caller IDs that cannot exist.

47 CFR 64.1200(o) has voice providers block calls whose caller ID is invalid,
unallocated or unused. NANPA publishes, daily and for free:
  * the area code report (which NPAs are in service), and
  * every central office code (NPA-NXX) assigned in the US and its territories.
This script turns both into dsip_nanp_npa: one row per in-service area code,
with an 800-character map of its exchanges (200..999, '1' = assigned), or '-'
where NANPA's file has no exchange data for that area code (Canada, the
Caribbean, toll-free and other non-geographic codes: those are checked at
area-code level only). Row '000' marks the table as loaded; without it
Kamailio only applies the format checks.

A refresh is refused, leaving the previous data in place, when a download
fails or the new data looks wrong (too few area codes or exchanges, or a
large drop from what is stored): a bad file must never start blocking real
callers.

Run nightly as root:
  nice -n 19 /usr/bin/python3 /opt/dsiprouter/scripts/nanp_refresh.py
Options: --dry-run (download, validate and print the summary only).
"""
import argparse
import csv
import io
import shutil
import subprocess
import sys
import urllib.request
import zipfile

# cron's PATH has no /usr/sbin, where kamcmd lives
KAMCMD = shutil.which('kamcmd') or '/usr/sbin/kamcmd'

NPA_URL = 'https://reports.nanpa.com/public/npa_report.csv'
NXX_URL = 'https://reports.nanpa.com/public/CoCodeAssignment_Utilized_AllStates_Public.zip'
TIMEOUT_S = 120
MIN_NPAS = 400          # 486 in service in December 2026
MIN_NXX = 150000        # ~199,000 assigned
MAX_DROP = 0.03         # refuse if more than 3% of stored area codes or exchanges vanish


def fetch(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (nanp-refresh)'})
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
        return resp.read()


def parse_npas(data):
    """In-service area codes from the NPA report (first line is a file date)."""
    text = data.decode('utf-8-sig', errors='replace')
    lines = text.splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith('NPA_ID'))
    npas = set()
    for row in csv.DictReader(io.StringIO('\n'.join(lines[start:]))):
        npa = (row.get('NPA_ID') or '').strip()
        if len(npa) == 3 and npa.isdigit() and (row.get('IN_SERVICE') or '').strip().upper() == 'Y':
            npas.add(npa)
    return npas


def parse_nxx(data):
    """{npa: set(nxx)} of assigned exchanges from the utilized-codes zip (tab separated)."""
    zf = zipfile.ZipFile(io.BytesIO(data))
    name = next(n for n in zf.namelist() if n.lower().endswith('.txt'))
    text = zf.read(name).decode('latin-1')
    lines = text.splitlines()
    header = [h.strip() for h in lines[0].split('\t')]
    i_code, i_use = header.index('NPA-NXX'), header.index('Use')
    out = {}
    for line in lines[1:]:
        cols = line.split('\t')
        if len(cols) <= max(i_code, i_use):
            continue
        code, use = cols[i_code].strip(), cols[i_use].strip().upper()
        if use != 'AS' or len(code) != 7 or code[3] != '-':
            continue
        npa, nxx = code[:3], code[4:]
        if npa.isdigit() and nxx.isdigit():
            out.setdefault(npa, set()).add(nxx)
    return out


def build_rows(npas, nxx_by_npa):
    """{npa: map}: 800-char exchange map, or '-' when the area code has no exchange data."""
    rows = {}
    for npa in sorted(npas):
        nxxs = nxx_by_npa.get(npa)
        if not nxxs:
            rows[npa] = '-'
            continue
        bits = ['0'] * 800
        for nxx in nxxs:
            n = int(nxx)
            if 200 <= n <= 999:
                bits[n - 200] = '1'
        rows[npa] = ''.join(bits)
    return rows


def summary(rows):
    return (len(rows), sum(m.count('1') for m in rows.values() if m != '-'),
            sum(1 for m in rows.values() if m == '-'))


def problems(rows, old_rows):
    """Reasons to refuse this refresh ([] = fine)."""
    out = []
    n_npa, n_nxx, _ = summary(rows)
    if n_npa < MIN_NPAS:
        out.append(f'only {n_npa} area codes in service (expected at least {MIN_NPAS})')
    if n_nxx < MIN_NXX:
        out.append(f'only {n_nxx} assigned exchanges (expected at least {MIN_NXX})')
    if old_rows:
        o_npa, o_nxx, _ = summary(old_rows)
        if o_npa and (o_npa - n_npa) / o_npa > MAX_DROP:
            out.append(f'area codes fell from {o_npa} to {n_npa}')
        if o_nxx and (o_nxx - n_nxx) / o_nxx > MAX_DROP:
            out.append(f'assigned exchanges fell from {o_nxx} to {n_nxx}')
        lost_data = [n for n, m in old_rows.items() if m != '-' and rows.get(n) == '-']
        if len(lost_data) > 5:
            out.append(f'{len(lost_data)} area codes lost their exchange data')
    return out


def mysql(sql):
    res = subprocess.run(['mysql', '-N', '-B', 'kamailio'], input=sql, text=True, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError('mysql: ' + res.stderr.strip()[:300])
    return [l.split('\t') for l in res.stdout.splitlines() if l]


def stored_rows():
    return {r[0]: r[1] for r in mysql("SELECT npa, nxxmap FROM dsip_nanp_npa WHERE npa <> '000';")}


def store(rows):
    values = ",\n".join(f"('{npa}','{m}',NOW())" for npa, m in rows.items())
    mysql("START TRANSACTION;\nDELETE FROM dsip_nanp_npa;\n"
          f"INSERT INTO dsip_nanp_npa (npa, nxxmap, updated_at) VALUES\n{values},\n('000','-',NOW());\nCOMMIT;\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--dry-run', action='store_true')
    args = ap.parse_args()
    try:
        rows = build_rows(parse_npas(fetch(NPA_URL)), parse_nxx(fetch(NXX_URL)))
    except Exception as ex:
        print(f'nanp_refresh: download or parse failed, keeping current data: {ex}', file=sys.stderr)
        return 1
    try:
        old = stored_rows()
    except RuntimeError as ex:
        print(f'nanp_refresh: {ex}', file=sys.stderr)
        return 1
    bad = problems(rows, old)
    n_npa, n_nxx, n_plain = summary(rows)
    if bad:
        print('nanp_refresh: REFUSED, keeping current data: ' + '; '.join(bad), file=sys.stderr)
        return 1
    changed = sum(1 for n, m in rows.items() if old.get(n) != m) + sum(1 for n in old if n not in rows)
    print(f'nanp_refresh: {n_npa} area codes ({n_plain} without exchange data), {n_nxx} assigned exchanges, '
          f'{changed} area code(s) changed')
    if args.dry_run or (old and not changed):
        return 0
    store(rows)
    subprocess.run([KAMCMD, 'htable.reload', 'nanp'], capture_output=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
