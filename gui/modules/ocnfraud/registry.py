"""
Read/write helpers for ocn_registry, dsip_ocn_cert_map, and read-only access
to ocn_blocklist -- backs the /ocnfraud GUI page. Kept separate from
detect.py/report.py/escalation.py since those are the fraud-analysis pieces;
this module is just CRUD on the reference tables.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from .db import connection
from .htable_reload import reload_htable

# OCNs excluded from escalation/draft entirely, regardless of what their call
# stats look like -- checked by report.py and escalation.py so this holds
# for every entry point (GUI route, CLI, cron), not just the page's buttons.
# 224C (Onvoy, LLC) is Accelerate Networks' own upstream Feature Group D
# (FGD) tandem: it re-signs every TDM-originated call handed to us, so its
# volume/attestation stats look nothing like a normal signer and it must
# never be blocked -- doing so would cut off all TDM-originated inbound
# traffic, not just one carrier's. See ocn_registry.notes for the same
# context. Added 2026-08-15.
EXEMPT_OCNS = {'224C'}


def reload_cert_map_htable():
    """
    dsip_ocn_cert_map is only loaded into the "ocncertmap" htable at kamailio
    startup / on explicit reload -- new mappings need this to take effect on
    live calls immediately, same as ocn_block.py does for the blocklist.
    """
    try:
        return reload_htable('ocncertmap')
    except Exception as ex:
        raise RuntimeError(f"cert map saved but htable reload failed: {ex}")

LIST_REGISTRY_SQL = "SELECT * FROM ocn_registry ORDER BY ocn_code"

GET_REGISTRY_SQL = "SELECT * FROM ocn_registry WHERE ocn_code = %(ocn_code)s"

UPSERT_REGISTRY_SQL = """
    INSERT INTO ocn_registry (ocn_code, carrier_name, robocall_mitigation_contact_name,
                               robocall_mitigation_contact_email, robocall_mitigation_contact_phone,
                               robocall_mitigation_contact_address, registered_agent_email, notes)
    VALUES (%(ocn_code)s, %(carrier_name)s, %(contact_name)s, %(contact_email)s, %(contact_phone)s,
            %(contact_address)s, %(registered_agent_email)s, %(notes)s)
    ON DUPLICATE KEY UPDATE
        carrier_name = VALUES(carrier_name),
        robocall_mitigation_contact_name = VALUES(robocall_mitigation_contact_name),
        robocall_mitigation_contact_email = VALUES(robocall_mitigation_contact_email),
        -- phone/address aren't on the basic add/update form (only the dedicated
        -- "apply from RMD" action sets them) -- an empty submission here must not
        -- wipe out a phone/address that RMD lookup already filled in
        robocall_mitigation_contact_phone = COALESCE(NULLIF(VALUES(robocall_mitigation_contact_phone), ''), robocall_mitigation_contact_phone),
        robocall_mitigation_contact_address = COALESCE(NULLIF(VALUES(robocall_mitigation_contact_address), ''), robocall_mitigation_contact_address),
        registered_agent_email = VALUES(registered_agent_email),
        notes = VALUES(notes)
"""

# subject_name (cert's Subject Org/CN, see cert_spc.py) labels a x5u with its
# real carrier name -- the same data already used to label unmapped signers
# elsewhere. last_seen (MAX(dsip_shaken_log.created) for this x5u) shows
# whether a mapping is still-active traffic or long dormant.
LIST_CERT_MAP_SQL = """
    SELECT m.*, spc.subject_name, seen.last_seen
    FROM dsip_ocn_cert_map m
    LEFT JOIN dsip_cert_spc_cache spc ON spc.x5u = m.x5u
    LEFT JOIN (
        SELECT x5u, MAX(created) AS last_seen FROM dsip_shaken_log GROUP BY x5u
    ) seen ON seen.x5u = m.x5u
    ORDER BY m.ocn_code
"""

INSERT_CERT_MAP_SQL = """
    INSERT INTO dsip_ocn_cert_map (x5u, ocn_code)
    VALUES (%(x5u)s, %(ocn_code)s)
    ON DUPLICATE KEY UPDATE ocn_code = VALUES(ocn_code)
"""

DELETE_CERT_MAP_SQL = "DELETE FROM dsip_ocn_cert_map WHERE x5u = %(x5u)s"

LIST_BLOCKLIST_SQL = "SELECT * FROM ocn_blocklist ORDER BY blocked_at DESC"

UNBLOCK_SQL = "DELETE FROM ocn_blocklist WHERE ocn_code = %(ocn_code)s"


def list_registry():
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(LIST_REGISTRY_SQL)
            return cur.fetchall()


def get_registry(ocn_code):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(GET_REGISTRY_SQL, {'ocn_code': ocn_code})
            return cur.fetchone()


def add_or_update_registry(ocn_code, carrier_name, contact_name='', contact_email='',
                            contact_phone='', contact_address='', registered_agent_email='', notes=''):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(UPSERT_REGISTRY_SQL, {
                'ocn_code': ocn_code, 'carrier_name': carrier_name,
                'contact_name': contact_name, 'contact_email': contact_email,
                'contact_phone': contact_phone, 'contact_address': contact_address,
                'registered_agent_email': registered_agent_email, 'notes': notes,
            })


def list_cert_map():
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(LIST_CERT_MAP_SQL)
            return cur.fetchall()


def count_cert_map():
    """Just the count, for /ocnfraud's collapsed header -- the full list (with
    its last-seen lookup) is only fetched when the section is opened."""
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM dsip_ocn_cert_map")
            return cur.fetchone()['n']


def add_cert_map(x5u, ocn_code):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(INSERT_CERT_MAP_SQL, {'x5u': x5u, 'ocn_code': ocn_code})


def remove_cert_map(x5u):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(DELETE_CERT_MAP_SQL, {'x5u': x5u})


def list_blocklist():
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(LIST_BLOCKLIST_SQL)
            return cur.fetchall()
