#!/usr/bin/env python3
"""SIP OPTIONS to each SIP host from outside its network, over UDP and TCP.

Run on the monitoring server (not on the SIP hosts) from a timer. The hosts
answer OPTIONS from this server's address only when it is listed in
SIP_PROBE_SOURCES in their kamailio_local.cfg.

Usage:
  sip_outside_probe.py --out /var/lib/prometheus/node-exporter/sip_outside.prom \
      --target lcr=lcr.callpipe.com:5060:prod --target sbc=sbc.callpipe.com:5060:prod

Metrics (Prometheus textfile, written atomically):
  callpipe_sip_outside_up{sip_host,tier,proto}           1 = a SIP reply came back
  callpipe_sip_outside_status_code{sip_host,tier,proto}  reply status, 0 = none
  callpipe_sip_outside_rtt_seconds{sip_host,tier,proto}  request to reply
  callpipe_sip_outside_last_run_timestamp_seconds
"""
import argparse
import os
import random
import re
import socket
import sys
import tempfile
import time


def options_once(ip, port, proto, timeout):
    kind = socket.SOCK_DGRAM if proto == 'udp' else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as s:
        s.settimeout(timeout)
        t0 = time.monotonic()
        s.connect((ip, port))
        lip, lport = s.getsockname()[:2]
        branch = 'z9hG4bK%012x' % random.getrandbits(48)
        callid = 'probe-%016x' % random.getrandbits(64)
        msg = (f'OPTIONS sip:{ip}:{port} SIP/2.0\r\n'
               f'Via: SIP/2.0/{proto.upper()} {lip}:{lport};branch={branch};rport\r\n'
               'Max-Forwards: 70\r\n'
               f'From: <sip:probe@{lip}>;tag={branch[-8:]}\r\n'
               f'To: <sip:{ip}:{port}>\r\n'
               f'Call-ID: {callid}\r\n'
               'CSeq: 1 OPTIONS\r\n'
               'User-Agent: callpipe-outside-probe\r\n'
               'Content-Length: 0\r\n\r\n').encode()
        if proto == 'udp':
            s.send(msg)
        else:
            s.sendall(msg)
        deadline = t0 + timeout
        buf = ''
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return 0, None
            s.settimeout(left)
            data = s.recv(8192)
            if not data:
                return 0, None
            buf = data.decode(errors='replace') if proto == 'udp' else buf + data.decode(errors='replace')
            for m in re.finditer(r'SIP/2\.0 (\d{3})[^\r\n]*\r\n(.*?)\r\n\r\n', buf, re.S):
                if callid in m.group(2) and int(m.group(1)) >= 200:
                    return int(m.group(1)), time.monotonic() - t0


def probe(host, port, proto, timeout, attempts):
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        return 0, None
    for _ in range(attempts):
        try:
            code, rtt = options_once(ip, port, proto, timeout)
        except OSError:
            code, rtt = 0, None
        if code:
            return code, rtt
    return 0, None


def esc(v):
    return str(v).replace('\\', '\\\\').replace('"', '\\"')


def main():
    p = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    p.add_argument('--out', required=True)
    p.add_argument('--target', action='append', required=True,
                   help='name=host[:port[:tier]], repeatable')
    p.add_argument('--protos', default='udp,tcp')
    p.add_argument('--timeout', type=float, default=3.0)
    p.add_argument('--attempts', type=int, default=2)
    a = p.parse_args()

    rows = []
    for t in a.target:
        name, _, rest = t.partition('=')
        parts = rest.split(':')
        host = parts[0]
        port = int(parts[1]) if len(parts) > 1 and parts[1] else 5060
        tier = parts[2] if len(parts) > 2 and parts[2] else 'prod'
        if not name or not host:
            print(f'bad --target {t!r}', file=sys.stderr)
            return 2
        for proto in [x.strip() for x in a.protos.split(',') if x.strip()]:
            code, rtt = probe(host, port, proto, a.timeout, a.attempts)
            rows.append((name, tier, proto, code, rtt))

    out = ['# HELP callpipe_sip_outside_up SIP OPTIONS from outside got a final reply',
           '# TYPE callpipe_sip_outside_up gauge']
    for name, tier, proto, code, rtt in rows:
        out.append(f'callpipe_sip_outside_up{{sip_host="{esc(name)}",tier="{esc(tier)}",proto="{proto}"}} {1 if code else 0}')
    out += ['# HELP callpipe_sip_outside_status_code Status code of the reply, 0 = none',
            '# TYPE callpipe_sip_outside_status_code gauge']
    for name, tier, proto, code, rtt in rows:
        out.append(f'callpipe_sip_outside_status_code{{sip_host="{esc(name)}",tier="{esc(tier)}",proto="{proto}"}} {code}')
    out += ['# HELP callpipe_sip_outside_rtt_seconds Time from request to reply',
            '# TYPE callpipe_sip_outside_rtt_seconds gauge']
    for name, tier, proto, code, rtt in rows:
        if rtt is not None:
            out.append(f'callpipe_sip_outside_rtt_seconds{{sip_host="{esc(name)}",tier="{esc(tier)}",proto="{proto}"}} {rtt:.4f}')
    out += ['# TYPE callpipe_sip_outside_last_run_timestamp_seconds gauge',
            f'callpipe_sip_outside_last_run_timestamp_seconds {time.time():.0f}']

    d = os.path.dirname(os.path.abspath(a.out))
    fd, tmp = tempfile.mkstemp(dir=d, prefix='.sip_outside.')
    with os.fdopen(fd, 'w') as f:
        f.write('\n'.join(out) + '\n')
    os.chmod(tmp, 0o644)
    os.replace(tmp, a.out)
    return 0 if all(r[3] for r in rows) else 1


if __name__ == '__main__':
    sys.exit(main())
