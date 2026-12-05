"""The GUI's own MariaDB account, separate from Kamailio's.

The dsiprouter service unit names the account and hands the GUI its password
as a systemd credential (resources/systemd/dsiprouter-gui-db-user.conf):

    Environment=DSIP_GUI_DB_USER=<account>
    LoadCredential=gui_db_pass:/etc/credstore/dsiprouter-gui-db-pass

The password file is root-only at rest; systemd exposes a copy readable by
the service user under $CREDENTIALS_DIRECTORY for the life of the service.
Only the GUI service has that environment, so cron jobs and helper scripts
that import the database module keep using KAM_DB_USER, and so does
Kamailio, which has its own db_url.

Why: Kamailio and the GUI used to share one account, so a slow GUI query
could not be told apart from Kamailio's own in information_schema.processlist
(see sip_health_check.py check gui_db). Stdlib only.
"""
import os

USER_ENV = 'DSIP_GUI_DB_USER'
PASS_CREDENTIAL = 'gui_db_pass'


def guiDbCredentials(environ=None):
    """(user, password) when this process was started with the GUI account,
    else None (then the caller uses KAM_DB_USER as before)."""
    env = os.environ if environ is None else environ
    user = (env.get(USER_ENV) or '').strip()
    cred_dir = env.get('CREDENTIALS_DIRECTORY') or ''
    if not user or not cred_dir:
        return None
    try:
        with open(os.path.join(cred_dir, PASS_CREDENTIAL)) as f:
            password = f.read().strip()
    except OSError:
        return None
    return (user, password) if password else None
