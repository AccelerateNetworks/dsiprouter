"""Build the harness topology for one config + lab DB.

    topology.py <kamailio.cfg> <out.json>

Reads the preprocessed config (kamailio --cfg-print) for listen addresses and
FQDNs, and the running lab DB (address, dr_gateways, dispatcher, uacreg,
ai_screening_settings) for every peer the config may talk to. Every peer IP
becomes a local address in the harness namespace, served by the stub UA; every
peer hostname gets a stable synthetic address in 198.18.0.0/15 (RFC 2544
benchmarking range, never routed) derived from a hash of the name, so the same
name maps to the same address whatever DB or config is used.

Output JSON (written root-only, it contains PBX addresses):
  kamailio.ipv4/ipv6   addresses the config listens on
  kamailio.fqdns       names that must resolve to Kamailio itself
  endpoints[]          {ip, port, label, roles[], tcp, hostname?}
  dns                  hostname -> ip
  stub_ip              address of the HTTP(S)/HEP stub (also DNS catch-all)
"""
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys

SOCK = "/run/sipharness/mysqld/mysqld.sock"
STUB_IP = "198.18.255.1"
GROUP_ROLE = {"8": "carrier", "9": "pbx", "17": "msteams"}


def sql(q):
    try:
        out = subprocess.run(["mariadb", f"--socket={SOCK}", "-uroot", "-B", "-N", "kamailio", "-e", q],
                             check=True, capture_output=True, text=True).stdout
    except subprocess.CalledProcessError:
        return []
    return [line.split("\t") for line in out.splitlines() if line]


def synth_ip(name):
    h = hashlib.sha1(name.lower().encode()).digest()
    a, b = h[0] % 2, h[1]
    c = h[2] % 254 + 1
    if a == 1 and b == 255:
        b = 254
    if a == 0 and b == 255:  # 198.18.255.x is reserved for harness stubs
        b = 254
    return f"198.{18 + a}.{b}.{c}"


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def cfg_print(cfg):
    """kamailio --cfg-print; a kamailio_local.cfg next to the config replaces the
    template's import of /etc/dsiprouter/kamailio/kamailio_local.cfg"""
    import shutil
    import tempfile
    cwd = os.path.dirname(os.path.abspath(cfg))
    local = os.path.join(cwd, "kamailio_local.cfg")
    with tempfile.TemporaryDirectory() as tmp:
        for f in os.listdir(cwd):
            if f.endswith(".cfg"):
                shutil.copy(os.path.join(cwd, f), tmp)
        main = os.path.join(tmp, os.path.basename(cfg))
        text = open(main, errors="replace").read()
        if os.path.exists(local):
            text = text.replace("/etc/dsiprouter/kamailio/kamailio_local.cfg", os.path.join(tmp, "kamailio_local.cfg"))
        open(main, "w").write(text)
        r = subprocess.run(["kamailio", "--cfg-print", "-f", os.path.basename(cfg)], cwd=tmp,
                           capture_output=True, text=True)
    return r.stdout


def parse_cfg(cfg):
    text = cfg_print(cfg)
    subst = {}
    for m in re.finditer(r'^\s*#!subst(?:def)?\s+"!([A-Za-z0-9_]+)!([^!]*)!', text, re.M):
        subst.setdefault(m.group(1), m.group(2))
    for m in re.finditer(r'^\s*#!define\s+([A-Za-z0-9_]+)\s+"?([^"\s]*)"?\s*$', text, re.M):
        subst.setdefault(m.group(1), m.group(2))

    def expand(s):
        for _ in range(3):
            for k, v in subst.items():
                s = re.sub(r"\b" + re.escape(k) + r"\b", v, s)
        return s

    v4, v6, fqdns = set(), set(), set()
    for m in re.finditer(r'^\s*listen\s*=\s*(.+)$', text, re.M):
        line = expand(m.group(1))
        hm = re.match(r'\s*(?:udp|tcp|tls|sctp|ws|wss):(\[[^\]]+\]|[^:\s]+)', line)
        if hm:
            host = hm.group(1).strip("[]")
            if is_ip(host):
                (v6 if ":" in host else v4).add(host)
        am = re.search(r'advertise\s+"?([^":\s]+)"?', line)
        if am and not is_ip(am.group(1)):
            fqdns.add(am.group(1))
    for key in ("INTERNAL_FQDN", "EXTERNAL_FQDN", "INBOUND_NLB_FQDN", "OUTBOUND_NLB_FQDN"):
        if subst.get(key):
            fqdns.add(subst[key])
    v4.discard("127.0.0.1")
    v6.discard("::1")
    return {
        "ipv4": sorted(v4), "ipv6": sorted(v6), "fqdns": sorted(fqdns),
        "internal_ip": subst.get("INTERNAL_IP_ADDR", ""),
        "external_ip": subst.get("EXTERNAL_IP_ADDR", ""),
        "homer_host": subst.get("HOMER_HOST", ""),
    }


def main():
    cfg, out = sys.argv[1], sys.argv[2]
    kam = parse_cfg(cfg)
    kam_ips = set(kam["ipv4"]) | set(kam["ipv6"])

    eps = {}   # (host) -> endpoint dict
    dns = {}

    def add(host, port=5060, role=None, tcp=False):
        host = host.strip()
        if not host:
            return
        if is_ip(host):
            ip, hostname = host, None
            if ":" in ip:
                return  # IPv6 peers: none configured today
        else:
            hostname = host.lower()
            ip = dns.setdefault(hostname, synth_ip(hostname))
        if ip in kam_ips or ip.startswith("127."):
            return
        e = eps.setdefault(ip, {"ip": ip, "ports": set(), "roles": set(), "tcp": False, "hostnames": set()})
        e["ports"].add(int(port or 5060))
        if role:
            e["roles"].add(role)
        if hostname:
            e["hostnames"].add(hostname)
        e["tcp"] = e["tcp"] or tcp

    for ip, mask, grp in sql("SELECT ip_addr, mask, grp FROM address"):
        if is_ip(ip) and int(mask or 32) < 32:
            continue  # subnet entries; the hosts in them are listed separately
        add(ip, 5060, GROUP_ROLE.get(grp, "grp" + grp))
    for addr, gwtype, attrs in sql("SELECT address, type, attrs FROM dr_gateways"):
        host, _, port = addr.partition(":")
        sig = (attrs.split(",") + ["", "", "", ""])[3]
        if sig == "sips_tls":
            continue  # TLS peers are not stubbed (no lab client cert trust on their side)
        add(host, port or 5060, GROUP_ROLE.get(gwtype, "gw" + gwtype), tcp=(sig == "sip_tcp"))
    for (dest,) in sql("SELECT destination FROM dispatcher"):
        m = re.match(r"sips?:(?:[^@]+@)?(\[[^\]]+\]|[^:;>]+)(?::(\d+))?", dest)
        if m:
            add(m.group(1), m.group(2) or 5060, None, tcp=("transport=tcp" in dest))
    for row in sql("SELECT r_domain, realm FROM uacreg"):
        for h in row:
            if h:
                add(h.split(":")[0], 5060, "registrar")
    for (host,) in sql("SELECT setting_value FROM ai_screening_settings WHERE setting_key='gpu_target_host'"):
        add(host, 5060, "ai-gpu")

    endpoints = []
    for ip in sorted(eps, key=lambda s: tuple(int(x) for x in s.split("."))):
        e = eps[ip]
        roles = sorted(e["roles"]) or ["peer"]
        label = (sorted(e["hostnames"])[0] if e["hostnames"] else ip)
        endpoints.append({"ip": ip, "ports": sorted(e["ports"]), "roles": roles, "tcp": e["tcp"],
                          "hostnames": sorted(e["hostnames"]), "label": f"{roles[0]}:{label}"})

    topo = {"kamailio": kam, "endpoints": endpoints, "dns": dict(sorted(dns.items())), "stub_ip": STUB_IP}
    old = os.umask(0o077)
    with open(out, "w") as f:
        json.dump(topo, f, indent=1)
    os.umask(old)
    print(f"[topology] kamailio v4={kam['ipv4']} v6={len(kam['ipv6'])} endpoints={len(endpoints)} "
          f"hostnames={len(dns)}")


if __name__ == "__main__":
    main()
