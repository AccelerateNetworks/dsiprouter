"""Read the DBURL from a kamailio.cfg without ever printing the credentials.

    dburl.py sql <kamailio.cfg>    SQL (to pipe into the mariadb client) that creates
                                   or aligns the user the DBURL expects
    dburl.py check <kamailio.cfg>  prints "user@host/db" (no password) and whether the
                                   host is socket-reachable ("localhost")
"""
import os
import re
import sys

URL_RE = re.compile(r'^\s*#!(?:define|trydef)\s+DBURL\s+"(mysql://[^"]+)"', re.M)
USER_PW = r'([^:/@"\s]+):([^@"\s]*)'
ANY_RE = re.compile(r'mysql://' + USER_PW + r'@([^/:"\s]+)(?::(\d+))?/([A-Za-z0-9_]+)')


def find(cfg_text):
    m = URL_RE.search(cfg_text)
    if m:
        u = ANY_RE.match(m.group(1))
        if u:
            return u.groups()
    # fall back to the first mysql URL in a SQLCONN/DBURL define
    for line in cfg_text.splitlines():
        if "DBURL" in line or "SQLCONN" in line:
            u = ANY_RE.search(line)
            if u:
                return u.groups()
    return None


def q(s):
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def main():
    mode, path = sys.argv[1], sys.argv[2]
    # a host's kamailio_local.cfg (imported first by the unified template) wins
    texts = []
    local = os.path.join(os.path.dirname(os.path.abspath(path)), "kamailio_local.cfg")
    for p in (local, path):
        if os.path.exists(p):
            with open(p, encoding="utf-8", errors="replace") as f:
                texts.append(f.read())
    found = None
    for t in texts:
        found = find(t)
        if found:
            break
    if not found:
        sys.exit("dburl: no mysql DBURL found in " + path)
    user, pw, host, port, db = found
    if mode == "check":
        print(f"{user}@{host}{':' + port if port else ''}/{db} socket={'yes' if host == 'localhost' else 'NO'}")
        return
    if db != "kamailio":
        sys.exit(f"dburl: config expects database '{db}', lab instances hold 'kamailio'")
    for h in ("localhost", "127.0.0.1", "::1"):
        print(f"CREATE USER IF NOT EXISTS {q(user)}@{q(h)} IDENTIFIED BY {q(pw)};")
        print(f"ALTER USER {q(user)}@{q(h)} IDENTIFIED BY {q(pw)};")
        print(f"GRANT ALL PRIVILEGES ON `{db}`.* TO {q(user)}@{q(h)};")
    print("FLUSH PRIVILEGES;")


if __name__ == "__main__":
    main()
