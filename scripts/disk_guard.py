#!/usr/bin/env python3
"""
Emergency disk-space safeguard for the root filesystem.

Built 2026-10-27: a single dsiprouter process stuck in bjoern's EPIPE busy-retry
loop (see the bjoern single-threaded WSGI server risk noted the same day) ran
undetected for over 24 hours, flooding /var/log/syslog and /var/log/daemon.log
(40GB each) plus systemd journal archives (3.7GB) -- ~83GB from one process.
Root hit 100%/0 bytes free, which broke basic shell command execution on the
box itself (even capturing a command's own stdout requires scratch disk space).

daemon.log already had logrotate's own `maxsize 500M` configured -- useless
here, because logrotate only runs once a day (systemd's logrotate.timer), and
a runaway process can out-write that in minutes to hours. This script closes
that gap with a tight interval instead of a size directive logrotate can't
check often enough.

This is a stopgap, not a fix for the underlying issue: it only prevents the
DISK from filling again. It does nothing about bjoern itself getting stuck.

Intended to run every 5 minutes via cron:
  */5 * * * *  /usr/bin/python3 /opt/dsiprouter/scripts/disk_guard.py
"""
import os
import shutil
import subprocess
from datetime import datetime

LOG_FILE = "/var/log/dsiprouter_disk_guard.log"
ROOT_PATH = "/"
SCAN_DIRS = ["/var/log"]

WARN_PCT = 80
CRITICAL_PCT = 90

# Large enough that no normal log legitimately crosses this between two
# 5-minute checks -- only a runaway write pattern does. Scoped to /var/log
# only: logs are disposable by nature, nothing precious should live there.
SINGLE_FILE_THRESHOLD_BYTES = 2 * 1024 ** 3  # 2GB


def _log(msg):
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}"
    print(line, flush=True)
    try:
        with open(LOG_FILE, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


def _disk_pct():
    usage = shutil.disk_usage(ROOT_PATH)
    return usage.used / usage.total * 100


def _find_oversized_files():
    out = []
    for base in SCAN_DIRS:
        for root, _dirs, files in os.walk(base):
            for name in files:
                path = os.path.join(root, name)
                try:
                    size = os.path.getsize(path)
                except OSError:
                    continue
                if size >= SINGLE_FILE_THRESHOLD_BYTES:
                    out.append((path, size))
    return sorted(out, key=lambda x: -x[1])


def _truncate_in_place(path):
    """Zero the file's contents without touching its inode -- safe for a file
    a process (rsyslog, kamailio, etc.) still has open for writing. Unlike
    deleting it, the writer keeps working and space is reclaimed immediately,
    not just whenever the writer next happens to close/reopen it. Confirmed
    safe 2026-10-27 doing this by hand on live syslog/daemon.log mid-incident."""
    try:
        with open(path, "w"):
            pass
        return True
    except OSError as ex:
        _log(f"  failed to truncate {path}: {ex}")
        return False


def main():
    pct = _disk_pct()
    if pct < WARN_PCT:
        return  # healthy -- runs every 5 min, stay silent rather than spam the log

    if pct < CRITICAL_PCT:
        _log(f"WARNING root filesystem at {pct:.1f}% (below {CRITICAL_PCT}% action threshold)")
        return

    _log(f"CRITICAL root filesystem at {pct:.1f}% -- taking emergency action")

    oversized = _find_oversized_files()
    if oversized:
        for path, size in oversized:
            _log(f"  truncating {path} ({size / 1024 ** 3:.1f}GB)")
            _truncate_in_place(path)
    else:
        _log(f"  no single file over {SINGLE_FILE_THRESHOLD_BYTES / 1024 ** 3:.0f}GB found under {SCAN_DIRS}")

    try:
        subprocess.run(
            ["journalctl", "--vacuum-size=200M"],
            capture_output=True, text=True, timeout=60,
        )
        _log("  vacuumed systemd journal to 200M")
    except Exception as ex:
        _log(f"  journal vacuum failed: {ex}")

    _log(f"  root filesystem now at {_disk_pct():.1f}%")


if __name__ == "__main__":
    main()
