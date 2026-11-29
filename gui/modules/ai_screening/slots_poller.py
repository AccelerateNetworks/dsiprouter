#!/usr/bin/env python3
"""
Polls the GPU orchestrator's GET /slots endpoint (gpu.example.net)
and pushes the result into this box's local ai_screening_settings htable via
the existing loopback JSON-RPC mechanism (htable_reload.py:set_htable_key).

Why this exists, not a direct push from the GPU box: Kamailio's JSON-RPC/
xhttp endpoint is hardcoded loopback-only (kamailio.cfg's
event_route[xhttp:request] only dispatches jsonrpc_dispatch() when
dst_ip==127.0.0.1) -- a remote host calling htable.sets directly is not
possible without opening that control-plane RPC (arbitrary htable writes,
reloads, etc.) to the network, which is a real increase in attack surface
on a live multi-tenant SBC. This poller runs ON this box instead, so the
RPC call it makes really is loopback, and the only thing crossing the
network is a read-only GET to the GPU box.

Runs as a persistent loop (systemd unit), not cron -- "GPU just filled up"
needs to be reflected in well under a minute, not on cron's 1-minute-plus
granularity, since AI_TRIAGE's fail-open behavior only kicks in once this
value actually flips to something other than "1".

Fails toward "not available" on any error (bad response, timeout,
connection refused): AI_TRIAGE already treats anything other than
$sht(ai_screening_settings=>gpu_slots_available)=="1" as "no room, skip
escalation, call proceeds unscreened" -- safe for the call either way, and
correctly conservative about a GPU box we can't currently confirm has room.

gpu_slots_url is read from ai_screening_settings itself (same table this
script writes gpu_slots_available into) -- deliberately seeded to an
invalid placeholder (port 0) rather than a guessed real-looking port,
so a misconfiguration fails loudly/obviously instead of silently
connecting to the wrong thing. Confirm the real port with whoever runs
the GPU orchestrator and update it via:
    ai_screening_cli.py set-gpu-slots-url http://gpu.example.net:<port>/slots
"""
import sys
import time

if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import requests

from .db import connection
from .htable_reload import set_htable_key

POLL_INTERVAL_SECONDS = 5
REQUEST_TIMEOUT_SECONDS = 3

GET_SETTING_SQL = "SELECT setting_value FROM ai_screening_settings WHERE setting_key = %(key)s"


def _get_setting(key, default=None):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(GET_SETTING_SQL, {'key': key})
            row = cur.fetchone()
            return row['setting_value'] if row else default


def poll_once():
    url = _get_setting('gpu_slots_url')
    if not url:
        print("[slots_poller] gpu_slots_url not configured, treating as unavailable", flush=True)
        set_htable_key('ai_screening_settings', 'gpu_slots_available', '0')
        return

    try:
        resp = requests.get(url, timeout=REQUEST_TIMEOUT_SECONDS)
        resp.raise_for_status()
        data = resp.json()
        available = data.get('available')
        # "available" may be a boolean (room or not) or a remaining-count
        # integer, depending on the orchestrator's actual response shape --
        # handle either without guessing wrong in the unsafe direction.
        if isinstance(available, bool):
            has_room = available
        else:
            has_room = float(available) > 0
        set_htable_key('ai_screening_settings', 'gpu_slots_available', '1' if has_room else '0')
    except Exception as ex:
        print(f"[slots_poller] poll failed ({ex}), treating as unavailable", flush=True)
        set_htable_key('ai_screening_settings', 'gpu_slots_available', '0')


def main():
    while True:
        poll_once()
        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    main()
