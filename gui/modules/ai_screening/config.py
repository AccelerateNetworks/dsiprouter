"""
CRUD for route_filter_config / route_caller_list / unassigned_numbers --
backs the AI-screening CLI (cli.py). Same upsert-via-ON-DUPLICATE-KEY-UPDATE
style as modules/ocnfraud/registry.py.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from .db import connection
from .htable_reload import reload_htable

VALID_FILTER_MODES = {'none', 'all_unknown', 'caller_list'}
VALID_LIST_TYPES = {'allow', 'deny'}

LIST_FILTER_CONFIG_SQL = "SELECT * FROM route_filter_config ORDER BY CAST(gwid AS UNSIGNED)"

UPSERT_FILTER_CONFIG_SQL = """
    INSERT INTO route_filter_config (gwid, filter_mode, notes)
    VALUES (%(gwid)s, %(filter_mode)s, %(notes)s)
    ON DUPLICATE KEY UPDATE
        filter_mode = VALUES(filter_mode),
        notes = COALESCE(NULLIF(VALUES(notes), ''), notes)
"""

UPSERT_ROUTE_ESCALATION_SQL = """
    INSERT INTO route_filter_config (gwid, escalation_enabled)
    VALUES (%(gwid)s, %(escalation_enabled)s)
    ON DUPLICATE KEY UPDATE escalation_enabled = VALUES(escalation_enabled)
"""

LIST_CALLER_LIST_SQL = "SELECT * FROM route_caller_list WHERE gwid = %(gwid)s ORDER BY id"

INSERT_CALLER_LIST_SQL = """
    INSERT INTO route_caller_list (gwid, e164_pattern, list_type)
    VALUES (%(gwid)s, %(e164_pattern)s, %(list_type)s)
    ON DUPLICATE KEY UPDATE list_type = VALUES(list_type)
"""

DELETE_CALLER_LIST_SQL = "DELETE FROM route_caller_list WHERE gwid = %(gwid)s AND e164_pattern = %(e164_pattern)s"

LIST_UNASSIGNED_SQL = "SELECT * FROM unassigned_numbers ORDER BY e164"

UPSERT_UNASSIGNED_SQL = """
    INSERT INTO unassigned_numbers (e164, notes)
    VALUES (%(e164)s, %(notes)s)
    ON DUPLICATE KEY UPDATE notes = VALUES(notes)
"""

DELETE_UNASSIGNED_SQL = "DELETE FROM unassigned_numbers WHERE e164 = %(e164)s"


def list_filter_config():
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(LIST_FILTER_CONFIG_SQL)
            return cur.fetchall()


def set_filter_mode(gwid, filter_mode, notes=''):
    if filter_mode not in VALID_FILTER_MODES:
        raise ValueError(f"filter_mode must be one of {sorted(VALID_FILTER_MODES)}, got {filter_mode!r}")
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(UPSERT_FILTER_CONFIG_SQL, {
                'gwid': str(gwid), 'filter_mode': filter_mode, 'notes': notes,
            })
    reload_filter_htables()


def set_route_escalation(gwid, enabled):
    """
    Per-gwid escalation gate (route_filter_config.escalation_enabled) --
    distinct from the global ai_screening_settings.escalation_enabled
    master switch. Both must be on for AI_TRIAGE to actually redirect an
    AMBIGUOUS call to the GPU VM -- see route[AI_TRIAGE]'s two-level gate.
    """
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(UPSERT_ROUTE_ESCALATION_SQL, {
                'gwid': str(gwid), 'escalation_enabled': 1 if enabled else 0,
            })
    reload_filter_htables()


def list_caller_list(gwid):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(LIST_CALLER_LIST_SQL, {'gwid': str(gwid)})
            return cur.fetchall()


def add_caller_list_entry(gwid, e164_pattern, list_type):
    if list_type not in VALID_LIST_TYPES:
        raise ValueError(f"list_type must be one of {sorted(VALID_LIST_TYPES)}, got {list_type!r}")
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(INSERT_CALLER_LIST_SQL, {
                'gwid': str(gwid), 'e164_pattern': e164_pattern, 'list_type': list_type,
            })
    reload_filter_htables()


def remove_caller_list_entry(gwid, e164_pattern):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(DELETE_CALLER_LIST_SQL, {'gwid': str(gwid), 'e164_pattern': e164_pattern})
    reload_filter_htables()


def list_unassigned_numbers():
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(LIST_UNASSIGNED_SQL)
            return cur.fetchall()


def add_unassigned_number(e164, notes=''):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(UPSERT_UNASSIGNED_SQL, {'e164': e164, 'notes': notes})
    reload_htable('unassigned_numbers')


def remove_unassigned_number(e164):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(DELETE_UNASSIGNED_SQL, {'e164': e164})
    reload_htable('unassigned_numbers')


SET_SETTING_SQL = """
    INSERT INTO ai_screening_settings (setting_key, setting_value)
    VALUES (%(key)s, %(value)s)
    ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)
"""


def set_setting(key, value):
    """
    Generic single-key set for ai_screening_settings (escalation_enabled,
    gpu_target_host, gpu_slots_url, ...) -- writes the DB row (source of
    truth, survives a kamailio restart) then pushes the live htable key so
    it takes effect immediately, same reload-after-write pattern as the
    filter config above.
    """
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(SET_SETTING_SQL, {'key': key, 'value': str(value)})
    from .htable_reload import set_htable_key
    set_htable_key('ai_screening_settings', key, value)


def list_settings():
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM ai_screening_settings ORDER BY setting_key")
            return cur.fetchall()


def reload_filter_htables():
    """
    route_filter_config and route_caller_list are DB-backed htables
    (route_filter_flag / route_caller_list in kamailio.cfg) -- a write here
    needs this to take effect on live calls immediately, same as ocnfraud's
    registry.py does for its own htables.
    """
    reload_htable('route_filter_flag')
    reload_htable('route_caller_list')
