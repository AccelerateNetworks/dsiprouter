"""
Reloads a Kamailio htable from its DB-backed source, live.

Originally shelled out to `kamcmd htable.reload <name>`, but that talks to
Kamailio's control unix socket (/var/run/kamailio/kamailio_ctl), which is
mode 0600 owned by the kamailio user -- the dsiprouter GUI process (running
as the dsiprouter user) can't connect to it, so every reload from a GUI
action (Block/Unblock/cert map add) would fail here even though the DB
write itself succeeded. Reusing the same JSONRPC-over-HTTP mechanism
modules/api/kamailio/functions.py:reloadKamailio() already uses successfully
as the dsiprouter user avoids the permission problem entirely.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from modules.api.kamailio.functions import sendJsonRpcCmd


def reload_htable(name):
    return sendJsonRpcCmd('127.0.0.1', 'htable.reload', [name])
