"""
Reloads Kamailio's AI-screening htables from their DB-backed sources, live,
and sets individual keys for the (future) GPU-orchestrator result write-back.

Same JSONRPC-over-HTTP mechanism modules/ocnfraud/htable_reload.py already
uses -- the dsiprouter GUI process can't reach kamailio's control unix
socket (mode 0600, owned by the kamailio user), so this goes through
modules/api/kamailio/functions.py:sendJsonRpcCmd() instead, as the dsiprouter
user, exactly like ocnfraud's htable reload already does.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from modules.api.kamailio.functions import sendJsonRpcCmd


def reload_htable(name):
    return sendJsonRpcCmd('127.0.0.1', 'htable.reload', [name])


def set_htable_key(name, key, value):
    """
    Set a single htable key without reloading the whole table -- confirmed
    available in this kamailio build via `kamcmd system.listMethods`
    (htable.seti for integer values, htable.sets for strings). Exists so the
    GPU orchestrator (gpu.example.net), or any future Kamailio-
    side consumer of a live per-call result, can update one key at a time
    instead of a full htable.reload per call (which would be
    wasteful/racy at volume) -- no such htable is declared in kamailio.cfg
    yet since nothing currently reads one back mid-call; add one there first
    if/when that's needed, `name` just has to match it.
    """
    return sendJsonRpcCmd('127.0.0.1', 'htable.sets', [name, key, str(value)])
