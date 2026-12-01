#!/opt/dsiprouter/venv/bin/python
#
# summary:
#   Local real-time caller-ID reputation lookup service for Kamailio.
# usage:
#   /opt/dsiprouter/gui/didrep_service.py      (run by resources/systemd/dsiprouter-didrep.service)
#
# Kamailio suspends a call from a never-seen caller ID and asks this service
# (route[DID_REPUTATION_LOOKUP] in stir-shaken.cfg) for its reputation:
#
#   GET /v1/reputation/<tn>      Authorization: Bearer <DSIP_API_TOKEN>
#   -> {"verdict": "dno|spam|clean|unknown", "name": "", "allowlisted": 0|1, "from_cache": 0|1}
#
# It is separate from the GUI on purpose: the GUI is single-threaded (bjoern), so
# a CallerAPI lookup there would freeze the GUI/API for its whole duration and
# queue concurrent first calls behind each other until Kamailio's timeout.
# Here every request gets its own thread, a bounded number run at once, and a
# request over that bound is refused immediately (503) -- Kamailio fails open on
# any error, which beats queueing a call behind a backlog.
#
# Binds 127.0.0.1 only (DID_REPUTATION_SERVICE_PORT in settings.py). The
# lookup itself (cache, allowlist, monthly budget, per-number lock, short
# CallerAPI timeout, no caching of transient failures) is
# modules.ocnfraud.did_reputation.realtime_lookup.

import hmac
import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_PORT = 5071
DEFAULT_MAX_INFLIGHT = 8
PATH_RE = re.compile(r'^/v1/reputation/(\+?[0-9]{7,15})$')


class ReputationServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, lookup, expected_token, max_inflight=DEFAULT_MAX_INFLIGHT):
        super().__init__(addr, Handler)
        self.lookup = lookup                    # lookup(tn) -> dict, raises ValueError for a non-NANP number
        self.expected_token = expected_token    # callable -> str
        self.slots = threading.BoundedSemaphore(max_inflight)


class Handler(BaseHTTPRequestHandler):
    server_version = 'didrep'
    sys_version = ''

    def log_message(self, fmt, *args):
        # status only: the request line carries a caller ID
        sys.stderr.write('didrep_service: %s\n' % ' '.join(str(a) for a in args[1:]))

    def _send(self, code, body=None):
        data = json.dumps(body if body is not None else {}, separators=(',', ':')).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(data)

    def _authorized(self):
        parts = (self.headers.get('Authorization') or '').split(' ')
        if len(parts) != 2 or parts[0] != 'Bearer' or not parts[1]:
            return False
        try:
            return hmac.compare_digest(str(self.server.expected_token()), parts[1])
        except Exception:
            return False

    def do_GET(self):
        if not self._authorized():
            return self._send(401, {'error': 'unauthorized'})
        m = PATH_RE.match(self.path)
        if not m:
            return self._send(404, {'error': 'not found'})
        if not self.server.slots.acquire(blocking=False):
            return self._send(503, {'error': 'busy'})
        try:
            try:
                result = self.server.lookup(m.group(1))
            except ValueError:
                return self._send(400, {'error': 'not a NANP number'})
            except Exception as ex:
                sys.stderr.write('didrep_service: lookup failed: %s\n' % type(ex).__name__)
                return self._send(500, {'error': 'lookup failed'})
            return self._send(200, result)
        finally:
            self.server.slots.release()

    do_POST = do_PUT = do_DELETE = do_HEAD = lambda self: self._send(405, {'error': 'method not allowed'})


def main():
    if sys.path[0] != '/etc/dsiprouter/gui':
        sys.path.insert(0, '/etc/dsiprouter/gui')
    import os
    gui_root = os.path.dirname(os.path.abspath(__file__))
    if gui_root not in sys.path:
        sys.path.append(gui_root)
    import settings
    from modules.ocnfraud import did_reputation

    def expected_token():
        if settings.DEBUG:
            return os.getenv('DSIP_API_TOKEN', settings.DSIP_API_TOKEN)
        token = settings.DSIP_API_TOKEN
        if isinstance(token, bytes):
            from util.security import AES_CTR
            token = AES_CTR.decrypt(token)
        return token

    port = int(getattr(settings, 'DID_REPUTATION_SERVICE_PORT', DEFAULT_PORT))
    inflight = int(getattr(settings, 'DID_REPUTATION_SERVICE_MAX_INFLIGHT', DEFAULT_MAX_INFLIGHT))
    srv = ReputationServer(('127.0.0.1', port), did_reputation.realtime_lookup, expected_token, inflight)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()


if __name__ == '__main__':
    main()
