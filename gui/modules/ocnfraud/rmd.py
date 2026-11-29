"""
Syncs and searches the FCC Robocall Mitigation Database (RMD).

IMPORTANT: the RMD has no OCN field at all -- it's keyed by FRN (FCC
Registration Number) and business name, a completely separate identifier
system from OCN, and there's no public OCN->RMD crosswalk. So "look up an
OCN's contact in the RMD" really means: take the carrier name a human
already associated with that OCN in ocn_registry, and fuzzy-search this
cache's business_name/other_dba_names/previous_dba_names for candidates.
Treat results as candidates for a human to confirm, not a certain match --
see search_by_business_name's docstring for why (e.g. "Drop" also matches
"Pindrop Security", an unrelated company).

Two data sources, deliberately handled differently:
  - The bulk CSV export (/api/x_g_fmc_rmd/rmd/csv_download) has name, title,
    phone, and mailing address -- but NOT email (confirmed against its
    column headers). This is synced daily in full (refresh_cache()).
  - Each individual filing's public Service Portal page
    (/api/now/sp/page?id=rmd_form&table=...&sys_id=...) DOES expose a
    "Contact Email" field the bulk CSV omits. Fetched lazily, one record at
    a time, only for whatever a search actually surfaces (a handful of
    rows) -- fetching this for all ~11k records just to populate a cache
    nobody's asked for yet would be needlessly hard on the FCC's server.
    Cached back into fcc_rmd_cache.contact_email once fetched (keyed by the
    stable rmd_number, which survives the daily bulk resync) so a repeat
    search for the same business doesn't refetch it.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import csv
import io
import re
from datetime import datetime, timedelta
from urllib.parse import urlparse, parse_qs

import requests

from .db import connection

RMD_CSV_URL = "https://fccprod.servicenowservices.com/api/x_g_fmc_rmd/rmd/csv_download"
RECORD_PAGE_URL = "https://fccprod.servicenowservices.com/api/now/sp/page"
FETCH_TIMEOUT_SECS = 60
RECORD_FETCH_TIMEOUT_SECS = 15
EMAIL_CACHE_MAX_AGE_DAYS = 90

# contact_email/email_fetched_at are deliberately excluded from the update
# clause -- they come from a separate, lazier fetch (see fetch_contact_email)
# and must survive a bulk CSV resync
UPSERT_SQL = """
    INSERT INTO fcc_rmd_cache
        (rmd_number, frn, business_name, business_address, other_dba_names, previous_dba_names,
         contact_name, contact_title, contact_department, contact_address, contact_phone,
         contact_phone_ext, implementation, last_updated, filing_url)
    VALUES
        (%(number)s, %(frn)s, %(business_name)s, %(business_address)s, %(other_dba_names)s, %(previous_dba_names)s,
         %(robocall_mitigation_contact_name)s, %(contact_title)s, %(contact_department)s, %(contact_business_address)s,
         %(contact_telephone_number)s, %(contact_phone_extension)s, %(implementation)s, %(last_updated)s, %(filing_url)s)
    ON DUPLICATE KEY UPDATE
        frn = VALUES(frn), business_name = VALUES(business_name), business_address = VALUES(business_address),
        other_dba_names = VALUES(other_dba_names), previous_dba_names = VALUES(previous_dba_names),
        contact_name = VALUES(contact_name), contact_title = VALUES(contact_title),
        contact_department = VALUES(contact_department), contact_address = VALUES(contact_address),
        contact_phone = VALUES(contact_phone), contact_phone_ext = VALUES(contact_phone_ext),
        implementation = VALUES(implementation), last_updated = VALUES(last_updated),
        filing_url = VALUES(filing_url), synced_at = NOW()
"""

SEARCH_SQL = """
    SELECT * FROM fcc_rmd_cache
    WHERE business_name LIKE %(pattern)s
       OR other_dba_names LIKE %(pattern)s
       OR previous_dba_names LIKE %(pattern)s
       OR rmd_number LIKE %(pattern)s
    ORDER BY
        (rmd_number = %(exact)s) DESC,
        (business_name = %(exact)s) DESC,
        CHAR_LENGTH(business_name) ASC
    LIMIT %(limit)s
"""

UPDATE_EMAIL_SQL = """
    UPDATE fcc_rmd_cache SET contact_email = %(contact_email)s, email_fetched_at = NOW()
    WHERE id = %(id)s
"""


def refresh_cache():
    """Downloads the current RMD CSV and upserts it into fcc_rmd_cache (keyed on rmd_number). Returns row count."""
    resp = requests.get(RMD_CSV_URL, timeout=FETCH_TIMEOUT_SECS)
    resp.raise_for_status()

    reader = csv.DictReader(io.StringIO(resp.content.decode('utf-8-sig')))
    rows = list(reader)

    if rows:
        with connection() as conn:
            with conn.cursor() as cur:
                cur.executemany(UPSERT_SQL, rows)

    return len(rows)


def _sys_id_from_filing_url(filing_url):
    qs = parse_qs(urlparse(filing_url).query)
    return (qs.get('sys_id') or [None])[0]


def _find_field(obj, field_name):
    """Recursively search a parsed JSON tree for a dict with name == field_name, return its displayValue."""
    if isinstance(obj, dict):
        if obj.get('name') == field_name and 'displayValue' in obj:
            return obj.get('displayValue') or obj.get('value')
        for value in obj.values():
            found = _find_field(value, field_name)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _find_field(item, field_name)
            if found is not None:
                return found
    return None


def fetch_contact_email(filing_url, timeout=RECORD_FETCH_TIMEOUT_SECS):
    """
    Fetches one record's public Service Portal page and pulls out its
    "Contact Email" field -- not present in the bulk CSV. Returns None if
    the URL has no sys_id, the fetch fails, or the field isn't found.
    """
    sys_id = _sys_id_from_filing_url(filing_url)
    if not sys_id:
        return None

    resp = requests.get(
        RECORD_PAGE_URL,
        params={'id': 'rmd_form', 'table': 'x_g_fmc_rmd_robocall_mitigation_database', 'sys_id': sys_id},
        timeout=timeout,
    )
    resp.raise_for_status()
    email = _find_field(resp.json(), 'contact_email')
    return email if email and re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email) else None


def search_by_business_name(name, limit=10, fetch_emails=True):
    """
    Fuzzy substring search against business_name/other_dba_names/previous_dba_names,
    OR the RMD filer ID itself (rmd_number, e.g. "RMD0001750") -- added after a
    search for a filer ID typed directly (a natural thing to try, since RMD IDs
    show up in FCC correspondence) returned nothing, since this used to only
    ever match business names. An exact rmd_number match is ranked above an
    exact business_name match, since a filer ID search is inherently a lookup
    for one specific record, not a fuzzy name guess.

    Ranked with exact matches first, then shortest business_name (a rough proxy
    for "most specific" -- "Acme Inc" ranks above "Acmetel Security, Inc." for
    a search of "Drop"). Still just a ranked candidate list -- a short/generic
    carrier name (like "Drop") can match unrelated companies, so always show
    enough of the record (address, phone) for a human to tell them apart
    rather than auto-applying the top hit.

    fetch_emails=True (the default, used by the GUI) additionally fetches
    each result's contact_email on demand if it isn't already cached --
    only for the rows actually being shown, never the whole table.
    """
    if not name or not name.strip():
        return []
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(SEARCH_SQL, {'pattern': f'%{name.strip()}%', 'exact': name.strip(), 'limit': limit})
            results = cur.fetchall()

    if fetch_emails:
        stale_cutoff = datetime.now() - timedelta(days=EMAIL_CACHE_MAX_AGE_DAYS)
        for row in results:
            # skip if we already have an email, OR we already tried recently and
            # came up empty -- avoids re-hitting the FCC's server on every search
            # for a business whose record genuinely has no contact_email set
            already_tried_recently = row['email_fetched_at'] and row['email_fetched_at'] >= stale_cutoff
            if row['contact_email'] or already_tried_recently:
                continue
            try:
                email = fetch_contact_email(row['filing_url'])
            except Exception:
                email = None
            if email:
                row['contact_email'] = email
            with connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(UPDATE_EMAIL_SQL, {'contact_email': email or '', 'id': row['id']})

    return results


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='cmd', required=True)
    sub.add_parser('sync', help='Download and upsert the local RMD cache')
    p_search = sub.add_parser('search', help='Search the cached RMD by business name')
    p_search.add_argument('name')

    args = parser.parse_args()
    if args.cmd == 'sync':
        n = refresh_cache()
        print(f"synced {n} RMD record(s)")
    elif args.cmd == 'search':
        for row in search_by_business_name(args.name):
            print(f"{row['business_name']} | {row['contact_name']} ({row['contact_title']}) | "
                  f"{row['contact_email']} | {row['contact_phone']} | {row['contact_address']!r}")
