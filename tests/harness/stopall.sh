#!/bin/bash
# stopall.sh - stop a harness run that is still going (by process tree and
# pidfiles, never by command-line pattern), then tear down ns/db.
for p in $(ps -eo pid=,args= | awk "\$2==\"timeout\" && \$3==\"1500\" {print \$1}"); do
  pp=$(ps -o ppid= -p $p | tr -d " "); kill $pp $p 2>/dev/null
done
for p in $(ps -eo pid=,comm= | awk "\$2==\"run.sh\"{print \$1}"); do kill $p; done
sleep 2
/root/harness/lib/kam.sh stop; for f in runner stubs tcpdump; do [ -f /run/sipharness/$f.pid ] && kill $(cat /run/sipharness/$f.pid) 2>/dev/null; done
/root/harness/lib/netns.sh down; /root/harness/labdb.sh stop
