#!/bin/sh
# Forced command for the stirshaken_fetch_sync SSH keys of sbc3/sbc
# (in ~dsippeer/.ssh/authorized_keys on lcr). Narrows peer_records.py export
# to the one table those hosts need: dsip_stirshaken_fetches, read by id.
# Anything else is refused before peer_records runs.
case "$SSH_ORIGINAL_COMMAND" in
    *"
"*) echo "refused: multi-line request" >&2; exit 2 ;;
esac
if ! printf '%s\n' "$SSH_ORIGINAL_COMMAND" | grep -Eqx 'start dsip_stirshaken_fetches|rows dsip_stirshaken_fetches id [0-9]{1,19} [0-9]{1,4}'; then
    echo "refused: only dsip_stirshaken_fetches rows" >&2
    exit 2
fi
exec /opt/dsiprouter/venv/bin/python /opt/dsiprouter/scripts/peer_records.py export
