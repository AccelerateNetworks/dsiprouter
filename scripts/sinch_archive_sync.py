#!/opt/dsiprouter/venv/bin/python
"""
Mirrors all files from the Sinch SFTP file-exchange server to local disk.

Sinch only retains CDR/EMI/TSA/OSA files on their SFTP server for a limited
window (observed: ~40 days for CDR). Files that roll off before anyone looks
at them are gone for good, since the carrier_email reconciliation job only
persists aggregate stats, not the raw per-call records. This script keeps a
permanent local copy so historical data stays searchable.

Idempotent: skips any filename already present locally, so it's safe to run
daily and only fetches what's new since the last run.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import os
import paramiko
import settings

ARCHIVE_ROOT = '/var/lib/dsiprouter/carrier_archive/sinch'

# Remote top-level folders on the Sinch SFTP server (from a live directory listing).
FOLDERS = [
    'CDR', 'INT_CDR', 'Invoice', 'TSA', 'OSA', 'INT_EMI', 'LD_EMI', 'LTS',
    'HYTF_EMI', 'HYLD_EMI', '8XX_EMI', 'ESGW', 'SS7', '8XX', 'MCD_DAILY',
    'MCD_MONTHLY', 'IPC', 'IPC_MONTHLY', 'DID',
]


def sftp_connect():
    ssh = paramiko.SSHClient()
    # Pin the server's host key. AutoAddPolicy trusted any key, so anyone on
    # the path could pose as the server and collect the SFTP password.
    # Create the pin once:  see SINCH_SFTP_KNOWN_HOSTS in settings.py
    ssh.load_system_host_keys()
    known_hosts = getattr(settings, 'SINCH_SFTP_KNOWN_HOSTS', '/etc/dsiprouter/sinch_known_hosts')
    if os.path.exists(known_hosts):
        ssh.load_host_keys(known_hosts)
    ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
    ssh.connect(
        settings.SINCH_SFTP_HOST,
        port=settings.SINCH_SFTP_PORT,
        username=settings.SINCH_SFTP_USER,
        password=settings.SINCH_SFTP_PASS,
        timeout=30,
    )
    return ssh, ssh.open_sftp()


def sync_folder(sftp, folder):
    local_dir = os.path.join(ARCHIVE_ROOT, folder)
    os.makedirs(local_dir, exist_ok=True)

    try:
        remote_entries = sftp.listdir_attr(folder)
    except FileNotFoundError:
        return 0, 0

    fetched = 0
    for attr in remote_entries:
        filename = attr.filename
        local_path = os.path.join(local_dir, filename)
        if os.path.exists(local_path) and os.path.getsize(local_path) == attr.st_size:
            continue  # already archived
        remote_path = f'{folder}/{filename}'
        tmp_path = local_path + '.part'
        try:
            sftp.get(remote_path, tmp_path)
            os.replace(tmp_path, local_path)
            fetched += 1
            print(f"  [{folder}] fetched {filename} ({attr.st_size} bytes)")
        except Exception as ex:
            print(f"  [{folder}] FAILED {filename}: {ex}")
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
    return len(remote_entries), fetched


def main():
    os.makedirs(ARCHIVE_ROOT, exist_ok=True)
    ssh, sftp = sftp_connect()
    total_seen = 0
    total_fetched = 0
    try:
        for folder in FOLDERS:
            seen, fetched = sync_folder(sftp, folder)
            total_seen += seen
            total_fetched += fetched
    finally:
        sftp.close()
        ssh.close()
    print(f"Sinch archive sync complete: {total_fetched} new file(s) fetched, "
          f"{total_seen} remote file(s) seen across {len(FOLDERS)} folders.")


if __name__ == '__main__':
    main()
